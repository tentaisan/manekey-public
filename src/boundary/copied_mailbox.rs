

use super::mailbox::{
    CompactMailboxEndpoint, MailboxClientTransport, MailboxEndpoint, MailboxError, MailboxState,
    WorkerMailbox, WorkerSession,
};
use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};
use core::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;



pub struct CopiedBackendWorker<B: TrustedBackend, const N: usize = TRUSTED_REQUEST_MAX> {
    backend: B,
    request: [u8; N],
    cancellation: Option<&'static AtomicBool>,
}
impl<B: TrustedBackend> CopiedBackendWorker<B> {
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            request: [0; TRUSTED_REQUEST_MAX],
            cancellation: None,
        }
    }
}
impl<B: TrustedBackend, const N: usize> CopiedBackendWorker<B, N> {

    pub const fn with_borrowed_request(backend: B) -> Self {
        Self {
            backend,
            request: [0; N],
            cancellation: None,
        }
    }
}
impl<B: TrustedBackend, const N: usize> CopiedBackendWorker<B, N> {

    pub const fn with_cancellation_signal(mut self, signal: &'static AtomicBool) -> Self {
        self.cancellation = Some(signal);
        self
    }


    pub fn idle_for_external(&self, endpoint: &impl WorkerMailbox) -> bool {
        endpoint.state() == Ok(MailboxState::Idle)
            && !self.backend.is_busy()
            && !self.backend.is_processing()
    }
    pub fn pump_once(&mut self, endpoint: &impl WorkerMailbox) -> Result<bool, MailboxError> {
        Self::pump_request(
            &mut self.backend,
            self.cancellation,
            &mut self.request,
            endpoint,
        )
    }

    pub fn pump_once_using(
        &mut self,
        endpoint: &impl WorkerMailbox,
        request: &mut [u8; TRUSTED_REQUEST_MAX],
    ) -> Result<bool, MailboxError> {
        Self::pump_request(&mut self.backend, self.cancellation, request, endpoint)
    }



    #[inline]
    pub fn pump_with_optional_scratch<const R: usize>(
        &mut self,
        endpoint: &impl WorkerMailbox,
        scratch: Option<&mut [u8; R]>,
    ) -> Result<bool, MailboxError> {
        if let Some(request) = scratch.and_then(|buffer| buffer.first_chunk_mut()) {
            return self.pump_once_using(endpoint, request);
        }
        self.pump_with_stack_scratch(endpoint)
    }

    #[inline(never)]
    fn pump_with_stack_scratch(
        &mut self,
        endpoint: &impl WorkerMailbox,
    ) -> Result<bool, MailboxError> {
        self.pump_once_using(endpoint, &mut [0; TRUSTED_REQUEST_MAX])
    }


    pub fn pump_borrowed(
        backend: &mut B,
        cancellation: Option<&'static AtomicBool>,
        request: &mut [u8],
        endpoint: &impl WorkerMailbox,
    ) -> Result<bool, MailboxError> {
        Self::pump_request(backend, cancellation, request, endpoint)
    }
    fn pump_request(
        backend: &mut B,
        cancellation: Option<&'static AtomicBool>,
        request: &mut [u8],
        endpoint: &impl WorkerMailbox,
    ) -> Result<bool, MailboxError> {
        if request.len() < TRUSTED_REQUEST_MAX {
            request.zeroize();
            return Err(MailboxError::InvalidTransition);
        }
        let result = (|| {
            if endpoint.state()? != MailboxState::RequestReady {
                return Ok(false);
            }
            let (session, len) = match endpoint.begin(request) {
                Ok(value) => value,
                Err(MailboxError::InvalidTransition)
                    if endpoint.state()? != MailboxState::RequestReady =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            };
            let operation = session.operation();
            if operation != trusted_operation::CANCEL
                && cancellation.is_some_and(|signal| signal.load(Ordering::Acquire))
            {
                backend.cancel();
                session.publish_status_response(trusted_status::INVALID_REQUEST, &[])?;
                return Ok(true);
            }
            let result = match operation {
                trusted_operation::SUBMIT_CBOR => backend.submit_cbor(&request[..len]),
                trusted_operation::SUBMIT_U2F => backend.submit_u2f(&request[..len]),
                trusted_operation::POLL => backend.poll().unwrap_or(TrustedResult::Busy),
                trusted_operation::CANCEL => {
                    backend.cancel();
                    if backend.is_busy() {
                        let _ = backend.poll();
                    }
                    let status = if backend.is_busy() {
                        trusted_status::USER_PRESENCE_PENDING
                    } else {
                        trusted_status::OK
                    };
                    session.publish_status_response(status, &[])?;
                    return Ok(true);
                }
                _ => {
                    session.publish_status_response(trusted_status::INVALID_OPERATION, &[])?;
                    return Ok(true);
                }
            };
            let published = if cancellation.is_some_and(|signal| signal.load(Ordering::Acquire)) {


                let _ = result;
                backend.cancel();
                session.publish_status_response(trusted_status::INVALID_REQUEST, &[])
            } else {
                match result {
                    TrustedResult::Response(bytes) if bytes.len() <= TRUSTED_RESPONSE_MAX => {
                        session.publish_status_response(trusted_status::OK, bytes)
                    }
                    TrustedResult::Response(_) => {
                        session.publish_status_response(trusted_status::OUTPUT_TOO_SMALL, &[])
                    }
                    TrustedResult::UserPresencePending => {
                        session.publish_status_response(trusted_status::USER_PRESENCE_PENDING, &[])
                    }
                    TrustedResult::Busy => {
                        session.publish_status_response(trusted_status::BUSY, &[])
                    }
                    TrustedResult::InvalidRequest => {
                        session.publish_status_response(trusted_status::INVALID_REQUEST, &[])
                    }
                }
            };
            published?;
            Ok(true)
        })();
        request.zeroize();
        result
    }
}
use crate::{
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
    security::{
        SharedMemoryRegion, TrustedCallDescriptor, descriptor_pointer_is_in_shared,
        trusted_operation, trusted_status,
    },
};

pub const NOT_READY: u32 = u32::MAX;

pub fn admit_fido_operation(operation: u32, apdu_pending: bool) -> bool {
    !apdu_pending
        || !matches!(
            operation,
            trusted_operation::SUBMIT_CBOR | trusted_operation::SUBMIT_U2F
        )
}


pub fn admit_apdu_operation(operation: u32, fido_idle: bool) -> bool {
    operation != trusted_operation::APDU_SUBMIT || fido_idle
}

/// Synchronous validated copy gate; adapters own pointer checks, exclusion and hardware attribution.
pub trait MailboxCopyGate {
    fn submit(&mut self, descriptor: u32) -> u32;
    fn receive(&mut self, descriptor: u32) -> u32;
}
/// 32-bit descriptor ABI; addresses must be representable and mapped into the permitted shared window.
pub struct CopiedMailboxTransport<G> {
    gate: G,
    descriptor: TrustedCallDescriptor,
    request: [u8; TRUSTED_REQUEST_MAX],
    placeholder: [u8; 1],
}
impl<G> CopiedMailboxTransport<G> {
    pub const fn new(gate: G) -> Self {
        Self {
            gate,
            descriptor: TrustedCallDescriptor {
                request_ptr: 0,
                request_len: 0,
                response_ptr: 0,
                response_capacity: 0,
                response_len: 0,
                status: 0,
            },
            request: [0; TRUSTED_REQUEST_MAX],
            placeholder: [0],
        }
    }


    pub fn init_in_place(destination: &mut core::mem::MaybeUninit<Self>, gate: G) -> &mut Self {
        let pointer = destination.as_mut_ptr();

        unsafe {
            core::ptr::addr_of_mut!((*pointer).gate).write(gate);
            core::ptr::addr_of_mut!((*pointer).descriptor).write(TrustedCallDescriptor {
                request_ptr: 0,
                request_len: 0,
                response_ptr: 0,
                response_capacity: 0,
                response_len: 0,
                status: 0,
            });
            core::ptr::addr_of_mut!((*pointer).request).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*pointer).placeholder).write([0]);
            destination.assume_init_mut()
        }
    }
}
impl<G: MailboxCopyGate> MailboxClientTransport for CopiedMailboxTransport<G> {
    fn submit_operation(&mut self, operation: u32, request: &[u8]) -> Result<(), MailboxError> {
        if request.len() > self.request.len() {
            return Err(MailboxError::InvalidTransition);
        }
        self.request[..request.len()].copy_from_slice(request);
        self.descriptor = TrustedCallDescriptor {
            request_ptr: self.request.as_ptr() as u32,
            request_len: request.len() as u32,
            response_ptr: self.placeholder.as_mut_ptr() as u32,
            response_capacity: 1,
            response_len: 0,
            status: operation,
        };
        let result = self
            .gate
            .submit(core::ptr::addr_of_mut!(self.descriptor) as u32);
        self.request[..request.len()].fill(0);
        if result == trusted_status::OK {
            Ok(())
        } else {
            Err(MailboxError::InvalidTransition)
        }
    }
    fn try_receive_response(
        &mut self,
        response: &mut [u8],
    ) -> Result<Option<(u32, usize)>, MailboxError> {
        if response.is_empty() || response.len() > TRUSTED_RESPONSE_MAX {
            return Err(MailboxError::InvalidTransition);
        }
        self.descriptor = TrustedCallDescriptor {
            request_ptr: 0,
            request_len: 0,
            response_ptr: response.as_mut_ptr() as u32,
            response_capacity: response.len() as u32,
            response_len: 0,
            status: trusted_operation::POLL,
        };
        let result = self
            .gate
            .receive(core::ptr::addr_of_mut!(self.descriptor) as u32);
        if result == NOT_READY {
            return Ok(None);
        }
        if result != trusted_status::OK || self.descriptor.response_len as usize > response.len() {
            return Err(MailboxError::InvalidTransition);
        }
        Ok(Some((
            self.descriptor.status,
            self.descriptor.response_len as usize,
        )))
    }
}

unsafe fn descriptor(shared: SharedMemoryRegion, pointer: u32) -> Option<TrustedCallDescriptor> {
    if !descriptor_pointer_is_in_shared(shared, pointer) {
        return None;
    }
    let descriptor = unsafe { (pointer as *const TrustedCallDescriptor).read_volatile() };
    trusted_boundary::validate_trusted_call(shared, pointer, descriptor)
        .ok()
        .map(|call| call.descriptor)
}



pub trait CopiedGateEndpoint: WorkerMailbox {
    fn submit_copy(&self, operation: u32, request: &[u8]) -> Result<(), MailboxError>;
    fn take_copy(&self, response: &mut [u8]) -> Result<(u32, usize), MailboxError>;
}
impl<const R: usize, const S: usize> CopiedGateEndpoint for MailboxEndpoint<R, S> {
    fn submit_copy(&self, operation: u32, request: &[u8]) -> Result<(), MailboxError> {
        self.submit_operation(operation, request)
    }
    fn take_copy(&self, response: &mut [u8]) -> Result<(u32, usize), MailboxError> {
        self.take_status_response(response)
    }
}
impl<const R: usize, const S: usize, const N: usize> CopiedGateEndpoint
    for CompactMailboxEndpoint<R, S, N>
{
    fn submit_copy(&self, operation: u32, request: &[u8]) -> Result<(), MailboxError> {
        self.submit_operation(operation, request)
    }
    fn take_copy(&self, response: &mut [u8]) -> Result<(u32, usize), MailboxError> {
        self.take_status_response(response)
    }
}


/// # Safety
/// Supply a private endpoint and valid stable shared memory while the caller is stopped.
/// Exclude DMA/other writers and invalid aliases; no U pointer may outlive the copy.
pub unsafe fn submit_from_shared(
    shared: SharedMemoryRegion,
    pointer: u32,
    endpoint: &impl CopiedGateEndpoint,
) -> u32 {
    unsafe { submit_from_shared_with_admission(shared, pointer, endpoint, |_| true) }
}





pub unsafe fn submit_from_shared_with_admission(
    shared: SharedMemoryRegion,
    pointer: u32,
    endpoint: &impl CopiedGateEndpoint,
    admit: impl FnOnce(u32) -> bool,
) -> u32 {
    let Some(d) = (unsafe { descriptor(shared, pointer) }) else {
        return trusted_status::INVALID_DESCRIPTOR;
    };
    if !matches!(
        d.status,
        trusted_operation::SUBMIT_CBOR
            | trusted_operation::SUBMIT_U2F
            | trusted_operation::POLL
            | trusted_operation::CANCEL
    ) {
        return trusted_status::INVALID_OPERATION;
    }
    if !admit(d.status) {
        return trusted_status::BUSY;
    }
    let request = if d.request_len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(d.request_ptr as *const u8, d.request_len as usize) }
    };
    if endpoint.submit_copy(d.status, request).is_ok() {
        trusted_status::OK
    } else {
        trusted_status::BUSY
    }
}


/// # Safety
/// Supply a private endpoint and exclusively writable shared descriptor/response while U is stopped.
/// Exclude DMA/other access and invalid aliases throughout the copy.
pub unsafe fn receive_to_shared(
    shared: SharedMemoryRegion,
    pointer: u32,
    endpoint: &impl CopiedGateEndpoint,
) -> u32 {
    let Some(d) = (unsafe { descriptor(shared, pointer) }) else {
        return trusted_status::INVALID_DESCRIPTOR;
    };
    if d.status != trusted_operation::POLL || d.request_len != 0 {
        return trusted_status::INVALID_OPERATION;
    }
    if endpoint.state() != Ok(MailboxState::ResponseReady) {
        return NOT_READY;
    }
    let response = unsafe {
        core::slice::from_raw_parts_mut(d.response_ptr as *mut u8, d.response_capacity as usize)
    };
    let Ok((status, len)) = endpoint.take_copy(response) else {
        return trusted_status::INVALID_RESPONSE;
    };
    let output = pointer as *mut TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*output).status).write_volatile(status);
        core::ptr::addr_of_mut!((*output).response_len).write_volatile(len as u32);
    }
    trusted_status::OK
}
