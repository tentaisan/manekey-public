




use super::*;









pub trait PersistentPinUvAuthTokenStorage {
    fn load_persistent_token(
        &mut self,
        _protocol: u8,
    ) -> Result<Option<[u8; 32]>, PinStorageError> {
        Err(PinStorageError::Unsupported)
    }
    fn store_persistent_token(
        &mut self,
        _protocol: u8,
        _token: &[u8; 32],
    ) -> Result<(), PinStorageError> {
        Err(PinStorageError::Unsupported)
    }
    fn invalidate_persistent_tokens(&mut self) -> Result<(), PinStorageError> {
        Err(PinStorageError::Unsupported)
    }
}


pub struct PersistentPinUvAuthProvider<P, S> {
    inner: P,
    storage: S,
    failed: bool,
    generations: [u64; 2],
}

impl<P: PinUvAuthProvider, S: PersistentPinUvAuthTokenStorage> PersistentPinUvAuthProvider<P, S> {
    pub const fn new(inner: P, storage: S) -> Self {
        Self {
            inner,
            storage,
            failed: false,
            generations: [0; 2],
        }
    }

    pub fn into_parts(self) -> (P, S) {
        (self.inner, self.storage)
    }

    fn check(&self) -> Result<(), PinStorageError> {
        if self.pin_uv_auth_state_failed() {
            Err(PinStorageError::ReadFailed)
        } else {
            Ok(())
        }
    }

    fn record<T>(&mut self, result: Result<T, PinStorageError>) -> Result<T, PinStorageError> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn invalidate(&mut self) -> Result<(), PinStorageError> {
        self.check()?;
        self.advance_generation(1)?;
        self.advance_generation(2)?;
        let result = self.storage.invalidate_persistent_tokens();
        self.record(result)
    }

    fn advance_generation(&mut self, protocol: u8) -> Result<(), PinStorageError> {
        let generation = &mut self.generations[usize::from(protocol - 1)];
        let Some(next) = generation.checked_add(1) else {
            self.failed = true;
            return Err(PinStorageError::WriteFailed);
        };
        *generation = next;
        Ok(())
    }
}

impl<P: PinUvAuthProvider, S: PersistentPinUvAuthTokenStorage> PinUvAuthProvider
    for PersistentPinUvAuthProvider<P, S>
{
    fn set_token_transport(&mut self, transport: super::TokenTransport) {
        self.inner.set_token_transport(transport);
    }

    fn pin_uv_auth_state_failed(&self) -> bool {
        self.failed || self.inner.pin_uv_auth_state_failed()
    }
    fn supports_persistent_pin_uv_auth_token(&self) -> bool {
        self.inner.supports_pin_setting()
    }
    fn persistent_token_generation(&self, protocol: u8) -> Option<u64> {
        if self.pin_uv_auth_state_failed()
            || !self.inner.supported_pin_protocols().contains(&protocol)
        {
            return None;
        }
        self.generations
            .get(usize::from(protocol.checked_sub(1)?))
            .copied()
    }
    fn load_persistent_token(&mut self, protocol: u8) -> Result<Option<[u8; 32]>, PinStorageError> {
        self.check()?;
        if !matches!(protocol, 1 | 2) || !self.inner.supported_pin_protocols().contains(&protocol) {
            return Err(PinStorageError::Unsupported);
        }
        let result = self.storage.load_persistent_token(protocol);
        self.record(result)
    }
    fn store_persistent_token(
        &mut self,
        protocol: u8,
        token: &[u8; 32],
    ) -> Result<(), PinStorageError> {
        self.check()?;
        if !matches!(protocol, 1 | 2) || !self.inner.supported_pin_protocols().contains(&protocol) {
            return Err(PinStorageError::Unsupported);
        }
        self.advance_generation(protocol)?;
        let result = self.storage.store_persistent_token(protocol, token);
        self.record(result)
    }
    fn supports_pin_policy(&self) -> bool {
        self.inner.supports_pin_policy()
    }
    fn supports_pin_complexity(&self) -> bool {
        self.inner.supports_pin_complexity()
    }
    fn policy_state(&mut self) -> Result<PinPolicyState, PinStorageError> {
        self.check()?;
        let result = self.inner.policy_state();
        self.record(result)
    }
    fn store_policy_state(&mut self, policy: PinPolicyState) -> Result<(), PinStorageError> {
        self.check()?;
        if policy.force_change {
            self.invalidate()?;
        }
        let result = self.inner.store_policy_state(policy);
        self.record(result)
    }
    fn validate_pin_policy(&mut self, pin: &str) -> Result<(), PinPolicyViolation> {
        if self.pin_uv_auth_state_failed() {
            return Err(PinPolicyViolation);
        }
        self.inner.validate_pin_policy(pin)
    }
    fn store_pin_hash_with_length(
        &mut self,
        hash: [u8; 16],
        length: u8,
    ) -> Result<(), PinStorageError> {
        self.invalidate()?;
        let result = self.inner.store_pin_hash_with_length(hash, length);
        self.record(result)
    }
    fn authorize_reset_request(&mut self) -> bool {
        !self.pin_uv_auth_state_failed() && self.inner.authorize_reset_request()
    }
    fn finish_reset_request(&mut self) {
        self.inner.finish_reset_request();
    }
    fn prepare_reset_pin_uv_auth_state(&mut self) -> Result<(), PinStorageError> {
        self.invalidate()?;
        let result = self.inner.prepare_reset_pin_uv_auth_state();
        self.record(result)
    }
    fn client_pin_crypto(&mut self) -> Option<&mut dyn ClientPinCrypto> {
        self.inner.client_pin_crypto()
    }
    fn supported_pin_protocols(&self) -> &'static [u8] {
        self.inner.supported_pin_protocols()
    }
    fn pin_retries(&mut self) -> u8 {
        self.inner.pin_retries()
    }
    fn store_key_agreement_private_key(&mut self, key: [u8; 32]) {
        self.inner.store_key_agreement_private_key(key);
    }
    fn take_key_agreement_private_key(&mut self) -> Option<[u8; 32]> {
        if self.pin_uv_auth_state_failed() {
            None
        } else {
            self.inner.take_key_agreement_private_key()
        }
    }
    fn store_backend_owned_key_agreement(&mut self) {
        self.inner.store_backend_owned_key_agreement();
    }
    fn take_backend_owned_key_agreement(&mut self) -> bool {
        !self.pin_uv_auth_state_failed() && self.inner.take_backend_owned_key_agreement()
    }
    fn supports_pin_setting(&self) -> bool {
        self.inner.supports_pin_setting()
    }
    fn pin_is_set(&mut self) -> bool {
        self.inner.pin_is_set()
    }
    fn store_pin_hash(&mut self, hash: [u8; 16]) -> Result<(), PinStorageError> {
        self.invalidate()?;
        let result = self.inner.store_pin_hash(hash);
        self.record(result)
    }
    fn verify_pin_hash(&mut self, hash: &[u8; 16]) -> Result<PinVerification, PinStorageError> {
        self.check()?;
        let result = self.inner.verify_pin_hash(hash);
        self.record(result)
    }
    fn pin_uv_auth_token_state(&mut self) -> Option<PinUvAuthTokenState> {
        if self.pin_uv_auth_state_failed() {
            None
        } else {
            self.inner.pin_uv_auth_token_state()
        }
    }
    fn pin_uv_auth_token_state_for_protocol(
        &mut self,
        protocol: u8,
    ) -> Option<PinUvAuthTokenState> {
        if self.pin_uv_auth_state_failed() {
            None
        } else {
            self.inner.pin_uv_auth_token_state_for_protocol(protocol)
        }
    }
    fn pin_uv_auth_token_expired(&mut self, protocol: u8) -> bool {
        self.inner.pin_uv_auth_token_expired(protocol)
    }
    fn mark_pin_uv_auth_token_used(&mut self, protocol: u8) -> bool {
        !self.pin_uv_auth_state_failed() && self.inner.mark_pin_uv_auth_token_used(protocol)
    }
    fn clear_pin_uv_auth_token_after_user_presence(&mut self, protocol: u8) {
        self.inner
            .clear_pin_uv_auth_token_after_user_presence(protocol);
    }
    fn store_pin_uv_auth_token(&mut self, token: [u8; 32], permissions: u8, rp: Option<[u8; 32]>) {
        if !self.pin_uv_auth_state_failed()
            && permissions & PERMISSION_PERSISTENT_CREDENTIAL_MANAGEMENT_READ_ONLY == 0
        {
            self.inner.store_pin_uv_auth_token(token, permissions, rp);
        }
    }
    fn store_pin_uv_auth_token_for_protocol(
        &mut self,
        protocol: u8,
        token: [u8; 32],
        permissions: u8,
        rp: Option<[u8; 32]>,
    ) -> Result<(), PinStorageError> {
        self.check()?;
        if permissions & PERMISSION_PERSISTENT_CREDENTIAL_MANAGEMENT_READ_ONLY != 0 {
            return Err(PinStorageError::Unsupported);
        }
        let result =
            self.inner
                .store_pin_uv_auth_token_for_protocol(protocol, token, permissions, rp);
        self.record(result)
    }
    fn reset_pin_uv_auth_state(&mut self) -> Result<(), PinStorageError> {
        self.invalidate()?;
        let result = self.inner.reset_pin_uv_auth_state();
        self.record(result)
    }
}
