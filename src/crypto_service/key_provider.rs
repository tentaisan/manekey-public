

use crate::application::key_storage::ManagedKeyError;

#[derive(Clone, PartialEq, Eq)]
pub struct Rsa2048PublicKey {
    pub spki_sha256: [u8; 32],
    pub modulus: [u8; 256],
    pub exponent: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLifecycleError {
    BackendFailure,
    InvalidHandle,
}




pub trait SlotKeyBackend {
    fn identity(&mut self) -> Result<[u8; 32], KeyLifecycleError>;
    fn generate(&mut self, slot: u16) -> Result<[u8; 64], KeyLifecycleError>;
    fn public_key(&mut self, slot: u16) -> Result<[u8; 64], KeyLifecycleError>;
    fn sign_digest(&mut self, slot: u16, digest: &[u8; 32]) -> Result<[u8; 64], KeyLifecycleError>;



    fn verify_digest(
        &mut self,
        public: &[u8; 64],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), KeyLifecycleError> {
        super::p256::verify_raw_prehash(public, digest, signature)
            .map(|_| ())
            .map_err(|_| KeyLifecycleError::BackendFailure)
    }
}



pub trait DerivedEs256Slot {

    fn binding(&self) -> Result<[u8; 32], ManagedKeyError>;
    fn public_key(&self, reference: &[u8; 12]) -> Result<[u8; 64], ManagedKeyError>;
    fn sign_digest(
        &self,
        reference: &[u8; 12],
        digest: &[u8; 32],
    ) -> Result<([u8; 64], [u8; 64]), ManagedKeyError>;
}

impl DerivedEs256Slot for core::convert::Infallible {
    fn binding(&self) -> Result<[u8; 32], ManagedKeyError> {
        match *self {}
    }

    fn public_key(&self, _: &[u8; 12]) -> Result<[u8; 64], ManagedKeyError> {
        match *self {}
    }

    fn sign_digest(
        &self,
        _: &[u8; 12],
        _: &[u8; 32],
    ) -> Result<([u8; 64], [u8; 64]), ManagedKeyError> {
        match *self {}
    }
}
