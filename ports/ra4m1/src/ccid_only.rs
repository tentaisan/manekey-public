
use manekey::ctaphid::trusted::{TrustedBackend, TrustedResult};

pub struct NoFido;
impl TrustedBackend for NoFido {
    fn submit_cbor<'a>(&'a mut self, _: &[u8]) -> TrustedResult<'a> {
        TrustedResult::InvalidRequest
    }
    fn submit_u2f<'a>(&'a mut self, _: &[u8]) -> TrustedResult<'a> {
        TrustedResult::InvalidRequest
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        None
    }
    fn cancel(&mut self) -> bool {
        true
    }
    fn is_busy(&self) -> bool {
        false
    }
}
