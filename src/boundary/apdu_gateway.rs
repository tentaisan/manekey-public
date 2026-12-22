
use crate::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};
pub use trusted_boundary::operation as apdu_operation;
use trusted_boundary::{APDU_REQUEST_MAX, APDU_RESPONSE_MAX, operation, status};
use zeroize::Zeroize;



pub struct PrivateWorkspaceSized<const N: usize> {
    request: [u8; N],
}


pub type PrivateWorkspace = PrivateWorkspaceSized<{ APDU_REQUEST_MAX as usize }>;

impl<const N: usize> PrivateWorkspaceSized<N> {
    pub const fn new() -> Self {
        Self { request: [0; N] }
    }
    fn clear(&mut self) {
        self.request.zeroize();
    }


    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.request
    }
}
impl<const N: usize> Default for PrivateWorkspaceSized<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> Drop for PrivateWorkspaceSized<N> {
    fn drop(&mut self) {
        self.clear();
    }
}









pub unsafe fn dispatch_from_shared<H: ApduHandler<C>, C, const N: usize>(
    shared: trusted_boundary::SharedMemoryRegion,
    descriptor_ptr: u32,
    handler: &mut H,
    context: &mut C,
    scratch: &mut PrivateWorkspaceSized<N>,
) -> u32 {
    unsafe {
        dispatch_from_shared_with_admission(
            shared,
            descriptor_ptr,
            handler,
            context,
            scratch,
            |_| true,
        )
    }
}








pub unsafe fn dispatch_from_shared_with_admission<H: ApduHandler<C>, C, const N: usize>(
    shared: trusted_boundary::SharedMemoryRegion,
    descriptor_ptr: u32,
    handler: &mut H,
    context: &mut C,
    scratch: &mut PrivateWorkspaceSized<N>,
    admit: impl FnOnce(u32) -> bool,
) -> u32 {
    unsafe {
        dispatch_from_shared_bounded_with_admission(
            shared,
            descriptor_ptr,
            handler,
            context,
            scratch,
            APDU_REQUEST_MAX,
            APDU_RESPONSE_MAX,
            admit,
        )
    }
}






pub unsafe fn dispatch_from_shared_bounded_with_admission<H: ApduHandler<C>, C, const N: usize>(
    shared: trusted_boundary::SharedMemoryRegion,
    descriptor_ptr: u32,
    handler: &mut H,
    context: &mut C,
    scratch: &mut PrivateWorkspaceSized<N>,
    request_limit: u32,
    response_capacity: u32,
    admit: impl FnOnce(u32) -> bool,
) -> u32 {
    scratch.clear();
    if !crate::security::descriptor_pointer_is_in_shared(shared, descriptor_ptr) {
        return status::INVALID_DESCRIPTOR;
    }
    let descriptor = unsafe {
        core::ptr::read_volatile(descriptor_ptr as *const trusted_boundary::TrustedCallDescriptor)
    };
    let validated = match trusted_boundary::validate_apdu_call_bounded(
        shared,
        descriptor_ptr,
        descriptor,
        request_limit,
        response_capacity,
    ) {
        Ok(value) => value,
        Err(error) => return crate::security::trusted_call_error_status(error),
    };
    let descriptor = validated.descriptor;
    if !admit(descriptor.status) {
        let output = descriptor_ptr as *mut trusted_boundary::TrustedCallDescriptor;
        unsafe {
            core::ptr::addr_of_mut!((*output).response_len).write_volatile(0);
            core::ptr::addr_of_mut!((*output).status).write_volatile(status::BUSY);
        }
        return status::BUSY;
    }
    if descriptor.request_len as usize > N {
        let output = descriptor_ptr as *mut trusted_boundary::TrustedCallDescriptor;
        unsafe {
            core::ptr::addr_of_mut!((*output).response_len).write_volatile(0);
            core::ptr::addr_of_mut!((*output).status).write_volatile(status::INVALID_REQUEST);
        }
        return status::INVALID_REQUEST;
    }
    for (index, byte) in scratch.request[..descriptor.request_len as usize]
        .iter_mut()
        .enumerate()
    {
        *byte =
            unsafe { core::ptr::read_volatile((descriptor.request_ptr as *const u8).add(index)) };
    }
    let (result, length) = dispatch_with_output(
        handler,
        context,
        descriptor.status,
        &scratch.request[..descriptor.request_len as usize],
        descriptor.response_capacity as usize,
        request_limit as usize,
        response_capacity as usize,
        |offset, data| {
            for (index, byte) in data.iter().enumerate() {
                unsafe {
                    core::ptr::write_volatile(
                        (descriptor.response_ptr as *mut u8).add(offset + index),
                        *byte,
                    )
                };
            }
        },
    );
    scratch.clear();
    let output = descriptor_ptr as *mut trusted_boundary::TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*output).response_len).write_volatile(length as u32);
        core::ptr::addr_of_mut!((*output).status).write_volatile(result);
    }
    result
}

fn reply(
    reply: ApduReply<'_>,
    capacity: usize,
    output: &mut impl FnMut(usize, &[u8]),
) -> (u32, usize) {
    let Some(length) = reply.data.len().checked_add(2).filter(|n| *n <= capacity) else {
        return (status::OUTPUT_TOO_SMALL, 0);
    };
    output(0, reply.data);
    output(length - 2, &reply.status_word.to_be_bytes());
    (status::OK, length)
}


pub fn dispatch<H: ApduHandler<C>, C>(
    handler: &mut H,
    context: &mut C,
    operation: u32,
    request: &[u8],
    output: &mut [u8],
) -> (u32, usize) {
    dispatch_bounded(
        handler,
        context,
        operation,
        request,
        output,
        APDU_REQUEST_MAX as usize,
        APDU_RESPONSE_MAX as usize,
    )
}


pub fn dispatch_bounded<H: ApduHandler<C>, C>(
    handler: &mut H,
    context: &mut C,
    operation: u32,
    request: &[u8],
    output: &mut [u8],
    request_limit: usize,
    response_capacity: usize,
) -> (u32, usize) {
    output.zeroize();
    if !(4..=APDU_REQUEST_MAX as usize).contains(&request_limit)
        || !(2..=APDU_RESPONSE_MAX as usize).contains(&response_capacity)
    {
        return (status::INVALID_REQUEST, 0);
    }
    dispatch_with_output(
        handler,
        context,
        operation,
        request,
        output.len(),
        request_limit,
        response_capacity,
        |offset, data| {
            output[offset..offset + data.len()].copy_from_slice(data);
        },
    )
}

fn dispatch_with_output<H: ApduHandler<C>, C>(
    handler: &mut H,
    context: &mut C,
    operation: u32,
    request: &[u8],
    capacity: usize,
    request_limit: usize,
    response_capacity: usize,
    mut output: impl FnMut(usize, &[u8]),
) -> (u32, usize) {
    match operation {
        operation::APDU_SUBMIT => {
            if !(4..=request_limit).contains(&request.len()) || capacity != response_capacity {
                return (status::INVALID_REQUEST, 0);
            }
            match handler.handle_apdu(context, request) {
                ApduOutcome::Reply(value) => {
                    let result = reply(value, capacity, &mut output);
                    handler.response_consumed(context);
                    result
                }
                ApduOutcome::Deferred => (status::USER_PRESENCE_PENDING, 0),
                ApduOutcome::Ignored => reply(
                    ApduReply {
                        data: &[],
                        status_word: 0x6a82,
                    },
                    capacity,
                    &mut output,
                ),
            }
        }
        operation::APDU_POLL => {
            if !request.is_empty() || capacity != response_capacity {
                return (status::INVALID_REQUEST, 0);
            }
            match handler.poll_deferred(context) {
                Some(value) => {
                    let result = reply(value, capacity, &mut output);
                    handler.response_consumed(context);
                    result
                }
                None => (status::USER_PRESENCE_PENDING, 0),
            }
        }
        operation::APDU_CANCEL | operation::APDU_STATE | operation::APDU_DISCONNECT => {
            if !request.is_empty() || capacity != 1 {
                return (status::INVALID_REQUEST, 0);
            }
            match operation {
                operation::APDU_CANCEL => handler.cancel_exchange(context),
                operation::APDU_DISCONNECT => handler.disconnect(context),
                _ => {}
            }
            handler.poll_cancel(context);
            output(0, &[u8::from(handler.owns_pending(context))]);
            (status::OK, 1)
        }
        _ => (status::INVALID_OPERATION, 0),
    }
}
