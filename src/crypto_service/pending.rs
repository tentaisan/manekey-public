

use super::CryptoError;
use crate::authorization::{AuthorizationSession, RequestScope};
use zeroize::{Zeroize, Zeroizing};

pub struct PendingResult<T: Zeroize> {
    pending: Option<(RequestScope, u64)>,
    result: Option<Zeroizing<T>>,
}
impl<T: Zeroize> Default for PendingResult<T> {
    fn default() -> Self {
        Self {
            pending: None,
            result: None,
        }
    }
}
impl<T: Zeroize> PendingResult<T> {
    pub fn begin(
        &mut self,
        scope: RequestScope,
        now: u64,
        timeout: u64,
    ) -> Result<(), CryptoError> {
        if self.pending.is_some() {
            return Err(CryptoError::Busy);
        }
        let expires = now
            .checked_add(timeout)
            .filter(|_| timeout != 0)
            .ok_or(CryptoError::Expired)?;
        self.pending = Some((scope, expires));
        Ok(())
    }
    pub fn stage(&mut self, scope: RequestScope, mut result: T) -> Result<(), CryptoError> {
        if self.pending.map(|v| v.0) != Some(scope) || self.result.is_some() {
            result.zeroize();
            return Err(CryptoError::Denied);
        }
        self.result = Some(Zeroizing::new(result));
        Ok(())
    }

    pub fn poll(
        &mut self,
        session: &AuthorizationSession,
        now: u64,
    ) -> Result<Option<Zeroizing<T>>, CryptoError> {
        let (scope, expires) = self.pending.ok_or(CryptoError::Missing)?;
        if session.current() != Some(scope) {
            self.cancel();
            return Err(CryptoError::Denied);
        }
        if now >= expires {
            self.cancel();
            return Err(CryptoError::Expired);
        }
        if self.result.is_some() {
            self.pending = None;
            Ok(self.result.take())
        } else {
            Ok(None)
        }
    }
    pub fn cancel(&mut self) {
        self.result = None;
        self.pending = None;
    }
}
