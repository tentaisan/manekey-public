

use super::AuthorizationError;
use zeroize::{Zeroize, Zeroizing};


pub struct OneShotChallenge<T: Zeroize> {
    value: Zeroizing<T>,
    issued: u64,
    expires: u64,
}

impl<T: Zeroize> OneShotChallenge<T> {
    pub fn new(mut value: T, now: u64, timeout: u64) -> Result<Self, AuthorizationError> {
        let Some(expires) = now.checked_add(timeout).filter(|_| timeout != 0) else {
            value.zeroize();
            return Err(AuthorizationError::Expired);
        };
        Ok(Self {
            value: Zeroizing::new(value),
            issued: now,
            expires,
        })
    }

    pub fn consume(self, now: u64) -> Result<Zeroizing<T>, AuthorizationError> {
        if now < self.issued || now >= self.expires {
            return Err(AuthorizationError::Expired);
        }
        Ok(self.value)
    }
}
