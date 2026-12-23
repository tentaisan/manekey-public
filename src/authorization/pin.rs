

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{RequestScope, VerificationProvider, VerificationStatus};
use crate::application::ApplicationId;




pub trait LocalPinBackend<const N: usize> {
    type Error;
    fn application(&self) -> ApplicationId;
    fn verify_pin(
        &mut self,
        scope: RequestScope,
        input: &[u8; N],
    ) -> Result<PinAttempt, Self::Error>;
}


pub struct PinVerificationProvider<'a, B, const N: usize> {
    backend: &'a mut B,
    scope: RequestScope,
    input: Option<Zeroizing<[u8; N]>>,
}

impl<'a, B: LocalPinBackend<N>, const N: usize> PinVerificationProvider<'a, B, N> {
    pub fn new(backend: &'a mut B, scope: RequestScope, input: Zeroizing<[u8; N]>) -> Self {
        Self {
            backend,
            scope,
            input: Some(input),
        }
    }
}

impl<B: LocalPinBackend<N>, const N: usize> VerificationProvider
    for PinVerificationProvider<'_, B, N>
{
    fn begin(&mut self, scope: RequestScope) -> VerificationStatus {
        let Some(input) = self.input.take() else {
            return VerificationStatus::Denied;
        };
        if scope != self.scope || scope.application != self.backend.application() {
            return VerificationStatus::Denied;
        }
        match self.backend.verify_pin(scope, &input) {
            Ok(PinAttempt::Matched) => VerificationStatus::Verified,
            Ok(_) => VerificationStatus::Denied,
            Err(_) => VerificationStatus::Unavailable,
        }
    }

    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }

    fn cancel(&mut self) {
        self.input = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinAttempt {
    Blocked,
    Matched,
    Mismatched { remaining: u8 },
}



pub fn verifier_matches(stored: &[u8], candidate: &[u8]) -> bool {
    bool::from(stored.ct_eq(candidate))
}




pub fn attempt<E>(
    remaining: u8,
    verify: impl FnOnce() -> Result<bool, E>,
) -> Result<PinAttempt, E> {
    if remaining == 0 {
        return Ok(PinAttempt::Blocked);
    }
    Ok(if verify()? {
        PinAttempt::Matched
    } else {
        PinAttempt::Mismatched {
            remaining: remaining - 1,
        }
    })
}
