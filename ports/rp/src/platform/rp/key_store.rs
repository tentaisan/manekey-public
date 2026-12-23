
use manekey::ctaphid::{
    crypto::SoftwareEs256,
    entropy::EntropySource,
    flash_key_storage::FlashKeyStorage,
    hash::{Sha256Backend, SoftwareSha256},
    managed_key_store::{ManagedKeyError, ManagedPrivateKeyStore},
    storage::{Storage, StorageBackend},
};

pub type ClassicalKeys<B, H = SoftwareSha256> =
    ManagedPrivateKeyStore<FlashKeyStorage<B>, SoftwareEs256, H>;


pub fn inspect_classical<B: StorageBackend, R: StorageBackend>(
    backend: B,
    records: &mut Storage<R>,
) -> Result<manekey::ctaphid::managed_key_open::SetupState, ManagedKeyError> {
    manekey::ctaphid::managed_key_open::inspect_setup(backend, records, *b"RP-FIDO1")
}



#[cfg_attr(feature = "rp2040-mpu-composite-experimental", inline(never))]
/// Caller owns serialized media/hash access; delegated media service must already be running.
/// Root setup is explicit and requires empty credential media; plaintext Flash is not a hardware key vault.
pub fn open_classical<B: StorageBackend, R: StorageBackend, E: EntropySource, H: Sha256Backend>(
    backend: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    setup: bool,
) -> Result<ClassicalKeys<B, H>, ManagedKeyError> {
    manekey::ctaphid::managed_key_open::open(
        backend,
        records,
        entropy,
        hash,
        manekey::ctaphid::managed_key_open::Profile {
            owner: *b"RP-FIDO1",
            handle_domain: b"manekey-rp2350-flash-handle-v1",
            prf_domain: b"manekey-rp2350-flash-prf-v1",
        },
        setup,
    )
}
