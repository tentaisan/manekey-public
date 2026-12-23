

use crate::ctaphid::trusted::TrustedBackend;
use crate::security::{
    NONSECURE_SHARED_MEMORY, SharedMemoryRegion, TrustedCallDescriptor, TrustedCallError,
    ValidatedTrustedCall, dispatch_validated_trusted_call, trusted_call_error_status,
};





#[derive(Clone, Copy)]

pub struct NonsecureMemoryRange {
    pub start: u32,
    pub end: u32,
}

impl NonsecureMemoryRange {

    pub const fn contains(self, address: u32, len: u32) -> bool {
        match address.checked_add(len) {
            Some(end) => address >= self.start && end <= self.end,
            None => false,
        }
    }
}






pub unsafe fn validate_nonsecure_readable(
    range: NonsecureMemoryRange,
    pointer: u32,
    len: usize,
) -> bool {
    validate_nonsecure_range(range, pointer, len, false)
}






pub unsafe fn validate_nonsecure_read_write(
    range: NonsecureMemoryRange,
    pointer: u32,
    len: usize,
) -> bool {
    validate_nonsecure_range(range, pointer, len, true)
}

fn validate_nonsecure_range(
    range: NonsecureMemoryRange,
    pointer: u32,
    len: usize,
    writable: bool,
) -> bool {
    use cortex_m::cmse::{AccessType, TestTarget};

    let Ok(len) = u32::try_from(len) else {
        return false;
    };
    if len == 0 || !range.contains(pointer, len) {
        return false;
    }
    let Some(target) =
        TestTarget::check_range(pointer as *mut u32, len as usize, AccessType::NonSecure)
    else {
        return false;
    };
    if writable {
        target.ns_read_and_writable()
    } else {
        target.ns_readable()
    }
}







pub unsafe fn read_trusted_call(
    descriptor_ptr: u32,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    unsafe { read_trusted_call_in(NONSECURE_SHARED_MEMORY, descriptor_ptr) }
}











pub unsafe fn read_trusted_call_in(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    unsafe {
        read_call_in(
            shared_memory,
            descriptor_ptr,
            trusted_boundary::validate_trusted_call,
        )
    }
}





pub unsafe fn read_apdu_call_in(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    unsafe {
        read_call_in(
            shared_memory,
            descriptor_ptr,
            trusted_boundary::validate_apdu_call,
        )
    }
}






pub unsafe fn read_apdu_call_bounded_in<const REQUEST: u32, const RESPONSE: u32>(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    fn validate<const REQUEST: u32, const RESPONSE: u32>(
        shared_memory: SharedMemoryRegion,
        descriptor_ptr: u32,
        descriptor: TrustedCallDescriptor,
    ) -> Result<ValidatedTrustedCall, TrustedCallError> {
        trusted_boundary::validate_apdu_call_bounded(
            shared_memory,
            descriptor_ptr,
            descriptor,
            REQUEST,
            RESPONSE,
        )
    }
    unsafe { read_call_in(shared_memory, descriptor_ptr, validate::<REQUEST, RESPONSE>) }
}






pub unsafe fn dispatch_apdu_call_in<H: crate::frontend::apdu::ApduHandler<C>, C>(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    handler: &mut H,
    context: &mut C,
) -> u32 {
    let validated = match unsafe { read_apdu_call_in(shared_memory, descriptor_ptr) } {
        Ok(value) => value,
        Err(error) => return trusted_call_error_status(error),
    };
    unsafe { dispatch_validated_apdu_call(descriptor_ptr, validated.descriptor, handler, context) }
}






pub unsafe fn dispatch_validated_apdu_call<H: crate::frontend::apdu::ApduHandler<C>, C>(
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
    handler: &mut H,
    context: &mut C,
) -> u32 {
    unsafe {
        dispatch_validated_apdu_call_bounded::<
            { trusted_boundary::APDU_REQUEST_MAX as usize },
            { trusted_boundary::APDU_RESPONSE_MAX as usize },
            _,
            _,
        >(descriptor_ptr, descriptor, handler, context)
    }
}






pub unsafe fn dispatch_validated_apdu_call_bounded<
    const REQUEST: usize,
    const RESPONSE: usize,
    H: crate::frontend::apdu::ApduHandler<C>,
    C,
>(
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
    handler: &mut H,
    context: &mut C,
) -> u32 {
    let mut request = zeroize::Zeroizing::new([0u8; REQUEST]);
    let mut response = zeroize::Zeroizing::new([0u8; RESPONSE]);
    for (index, byte) in request[..descriptor.request_len as usize]
        .iter_mut()
        .enumerate()
    {
        *byte =
            unsafe { core::ptr::read_volatile((descriptor.request_ptr as *const u8).add(index)) };
    }
    let (status, length) = super::apdu_gateway::dispatch_bounded(
        handler,
        context,
        descriptor.status,
        &request[..descriptor.request_len as usize],
        &mut response[..descriptor.response_capacity as usize],
        REQUEST,
        RESPONSE,
    );
    for (index, byte) in response[..length].iter().enumerate() {
        unsafe {
            core::ptr::write_volatile((descriptor.response_ptr as *mut u8).add(index), *byte)
        };
    }
    let output = descriptor_ptr as *mut TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*output).response_len).write_volatile(length as u32);
        core::ptr::addr_of_mut!((*output).status).write_volatile(status);
    }
    status
}

unsafe fn read_call_in(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    validate: fn(
        SharedMemoryRegion,
        u32,
        TrustedCallDescriptor,
    ) -> Result<ValidatedTrustedCall, TrustedCallError>,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    let descriptor_size = core::mem::size_of::<TrustedCallDescriptor>();
    let descriptor_end = descriptor_ptr
        .checked_add(descriptor_size as u32)
        .filter(|end| {
            descriptor_ptr & 3 == 0
                && descriptor_ptr >= shared_memory.start
                && *end <= shared_memory.end
        })
        .ok_or(TrustedCallError::InvalidDescriptor)?;
    if !unsafe {
        validate_nonsecure_read_write(
            NonsecureMemoryRange {
                start: shared_memory.start,
                end: shared_memory.end,
            },
            descriptor_ptr,
            (descriptor_end - descriptor_ptr) as usize,
        )
    } {
        return Err(TrustedCallError::InvalidDescriptor);
    }


    let descriptor =
        unsafe { core::ptr::read_volatile(descriptor_ptr as *const TrustedCallDescriptor) };
    let validated = validate(shared_memory, descriptor_ptr, descriptor)?;

    if descriptor.request_len != 0 {
        if !unsafe {
            validate_nonsecure_readable(
                NonsecureMemoryRange {
                    start: shared_memory.start,
                    end: shared_memory.end,
                },
                descriptor.request_ptr,
                descriptor.request_len as usize,
            )
        } {
            return Err(TrustedCallError::InvalidRequest);
        }
    }
    if !unsafe {
        validate_nonsecure_read_write(
            NonsecureMemoryRange {
                start: shared_memory.start,
                end: shared_memory.end,
            },
            descriptor.response_ptr,
            descriptor.response_capacity as usize,
        )
    } {
        return Err(TrustedCallError::InvalidResponse);
    }
    Ok(validated)
}








pub unsafe fn dispatch_trusted_call<T: TrustedBackend>(
    descriptor_ptr: u32,
    trusted: &mut T,
) -> u32 {
    unsafe { dispatch_trusted_call_in(NONSECURE_SHARED_MEMORY, descriptor_ptr, trusted) }
}








pub unsafe fn dispatch_trusted_call_in<T: TrustedBackend>(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    trusted: &mut T,
) -> u32 {
    let validated = match unsafe { read_trusted_call_in(shared_memory, descriptor_ptr) } {
        Ok(validated) => validated,
        Err(error) => return trusted_call_error_status(error),
    };
    unsafe { dispatch_validated_trusted_call(descriptor_ptr, validated.descriptor, trusted) }
}
