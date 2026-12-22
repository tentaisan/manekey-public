

use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};
use trusted_boundary::{operation, status};


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GatewayResult {
    pub status: u32,
    pub response_len: u32,
}

impl GatewayResult {
    const fn new(status: u32, response_len: usize) -> Self {
        Self {
            status,
            response_len: response_len as u32,
        }
    }
}


pub fn dispatch<T: TrustedBackend>(
    trusted: &mut T,
    operation_code: u32,
    request: &[u8],
    response: &mut [u8],
) -> GatewayResult {
    dispatch_with_output(trusted, operation_code, request, response.len(), |data| {
        response[..data.len()].copy_from_slice(data);
    })
}

pub(crate) fn dispatch_with_output<T: TrustedBackend>(
    trusted: &mut T,
    operation_code: u32,
    request: &[u8],
    response_capacity: usize,
    copy_output: impl FnMut(&[u8]),
) -> GatewayResult {
    dispatch_with_output_mode(
        trusted,
        operation_code,
        request,
        response_capacity,
        copy_output,
        false,
    )
}

pub(crate) fn dispatch_with_output_mode<T: TrustedBackend>(
    trusted: &mut T,
    operation_code: u32,
    request: &[u8],
    response_capacity: usize,
    mut copy_output: impl FnMut(&[u8]),
    asynchronous: bool,
) -> GatewayResult {
    if asynchronous
        && matches!(
            operation_code,
            operation::SUBMIT_CBOR | operation::SUBMIT_U2F
        )
    {
        let result = if operation_code == operation::SUBMIT_CBOR {
            trusted.submit_cbor(request)
        } else {
            trusted.submit_u2f(request)
        };
        match result {
            TrustedResult::UserPresencePending => {}
            result => return publish(result, response_capacity, &mut copy_output),
        }
        return GatewayResult::new(
            if trusted.is_processing() {
                status::PROCESSING
            } else {
                status::USER_PRESENCE_PENDING
            },
            0,
        );
    }
    if asynchronous && operation_code == operation::CANCEL {
        trusted.cancel();
        return GatewayResult::new(
            if trusted.is_busy() {
                status::PROCESSING
            } else {
                status::OK
            },
            0,
        );
    }
    if asynchronous && operation_code == operation::POLL {
        let pending = match trusted.poll() {
            None => false,
            Some(TrustedResult::UserPresencePending) => true,
            Some(result) => return publish(result, response_capacity, &mut copy_output),
        };
        return GatewayResult::new(
            if pending && !trusted.is_processing() {
                status::USER_PRESENCE_PENDING
            } else if pending || trusted.is_busy() {
                status::PROCESSING
            } else {
                status::OK
            },
            0,
        );
    }
    let result = match operation_code {
        operation::SUBMIT_CBOR => trusted.submit_cbor(request),
        operation::SUBMIT_U2F => trusted.submit_u2f(request),
        operation::POLL => match trusted.poll() {
            Some(result) => result,
            None => return GatewayResult::new(status::BUSY, 0),
        },
        operation::CANCEL => {
            trusted.cancel();
            return GatewayResult::new(status::OK, 0);
        }
        _ => return GatewayResult::new(status::INVALID_OPERATION, 0),
    };

    publish(result, response_capacity, &mut copy_output)
}

fn publish(
    result: TrustedResult<'_>,
    response_capacity: usize,
    mut copy_output: impl FnMut(&[u8]),
) -> GatewayResult {
    match result {
        TrustedResult::Response(data) => {
            if data.len() > response_capacity {
                GatewayResult::new(status::OUTPUT_TOO_SMALL, 0)
            } else {
                copy_output(data);
                GatewayResult::new(status::OK, data.len())
            }
        }
        TrustedResult::UserPresencePending => GatewayResult::new(status::USER_PRESENCE_PENDING, 0),
        TrustedResult::Busy => GatewayResult::new(status::BUSY, 0),
        TrustedResult::InvalidRequest => GatewayResult::new(status::INVALID_REQUEST, 0),
    }
}
