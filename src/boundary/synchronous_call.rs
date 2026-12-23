

use crate::ctaphid::trusted::TrustedResult;
use trusted_boundary::{TrustedCallDescriptor, status};

#[inline]
pub(super) fn invoke(
    operation: u32,
    input: &[u8],
    request: &mut [u8],
    response: &mut [u8],
    descriptor: &mut TrustedCallDescriptor,
    response_len: &mut usize,
    call: impl FnOnce(u32) -> u32,
) -> u32 {
    if input.len() > request.len() {
        return status::INVALID_REQUEST;
    }
    request[..input.len()].copy_from_slice(input);
    *descriptor = TrustedCallDescriptor {
        request_ptr: if input.is_empty() {
            0
        } else {
            request.as_ptr() as u32
        },
        request_len: input.len() as u32,
        response_ptr: response.as_mut_ptr() as u32,
        response_capacity: response.len() as u32,
        response_len: 0,
        status: operation,
    };
    let returned_status = call(core::ptr::from_mut(descriptor) as u32);
    request[..input.len()].fill(0);
    *response_len = usize::try_from(descriptor.response_len)
        .ok()
        .filter(|len| *len <= response.len())
        .unwrap_or(0);
    if returned_status == descriptor.status {
        returned_status
    } else {
        status::INVALID_DESCRIPTOR
    }
}

pub(super) fn result(call_status: u32, response: &[u8], response_len: usize) -> TrustedResult<'_> {
    match call_status {
        status::OK => TrustedResult::Response(&response[..response_len]),
        status::USER_PRESENCE_PENDING => TrustedResult::UserPresencePending,
        status::BUSY => TrustedResult::Busy,
        _ => TrustedResult::InvalidRequest,
    }
}
