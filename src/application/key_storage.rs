
use zeroize::Zeroizing;
pub mod flash;

pub const LEGACY_RECORD_CAPACITY: usize = if cfg!(feature = "storage-page-512") {
    1
} else if cfg!(feature = "storage-page-1k") {
    3
} else {
    14
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedKeyError {
    Timeout,
    Hardware,
    ForeignAsset,
    MissingAsset,
    InvalidHandle,
    Entropy,
    Full,
    CorruptStorage,
    InvalidConfiguration,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPersistenceProtection {
    // Describes the medium only, not boundary isolation, debug protection or K3.
    Plaintext,
    HardwareAccessControlled,
    HardwareWrapped,
}








pub trait RamKeyStorage {
    // Single-owner synchronous storage with a final incarnation commit.
    // nonce returns None only for absent/uncommitted assets, never for I/O failures.
    // provision cannot replace a live asset. release is idempotent, invalidates
    // control before reclaiming material and cannot erase another owner's asset.
    // This interface requires legitimate RAM expansion; CPU-invisible keys need
    // a separate operation interface. Dispatcher/port owns authorization/isolation.
    fn capacity(&self) -> usize;
    fn protection(&self) -> KeyPersistenceProtection;
    fn nonce(&mut self, index: usize) -> Result<Option<[u8; 16]>, ManagedKeyError>;
    fn load_private(&mut self, index: usize) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError>;
    fn provision(
        &mut self,
        index: usize,
        private: &[u8; 32],
        nonce: &[u8; 16],
    ) -> Result<(), ManagedKeyError>;
    fn release(&mut self, index: usize) -> Result<(), ManagedKeyError>;
}
