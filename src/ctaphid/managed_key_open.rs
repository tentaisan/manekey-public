
use core::convert::Infallible;

use super::{
    crypto::{Es256Backend, SoftwareEs256},
    entropy::EntropySource,
    flash_key_storage::FlashKeyStorage,
    hash::Sha256Backend,
    managed_key_store::{DerivedEs256Slot, ManagedKeyError, ManagedPrivateKeyStore},
    storage::{MAX_RECORDS, Storage, StorageBackend},
};


pub struct Profile {
    pub owner: [u8; 8],
    pub handle_domain: &'static [u8],
    pub prf_domain: &'static [u8],
}



#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupState {
    Existing,
    Blank,
}

pub fn inspect_setup<B: StorageBackend, R: StorageBackend>(
    pages: B,
    records: &mut Storage<R>,
    owner: [u8; 8],
) -> Result<SetupState, ManagedKeyError> {
    let mut empty = true;
    for index in 0..MAX_RECORDS {
        empty &= records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?
            .is_none();
    }
    let assets = FlashKeyStorage::open(pages, owner)?;
    match assets.load_root() {
        Ok(_) => Ok(SetupState::Existing),
        Err(ManagedKeyError::MissingAsset) if empty => Ok(SetupState::Blank),
        Err(ManagedKeyError::MissingAsset) => Err(ManagedKeyError::InvalidHandle),
        Err(error) => Err(error),
    }
}

pub fn open<B: StorageBackend, R: StorageBackend, E: EntropySource, H: Sha256Backend>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, SoftwareEs256, H>, ManagedKeyError> {
    open_with_setup_notice(pages, records, entropy, hash, profile, setup, || {})
}


pub fn open_with_setup_notice<
    B: StorageBackend,
    R: StorageBackend,
    E: EntropySource,
    H: Sha256Backend,
>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
    on_setup: impl FnOnce(),
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, SoftwareEs256, H>, ManagedKeyError> {
    open_with_signer(
        pages,
        records,
        entropy,
        hash,
        profile,
        setup,
        SoftwareEs256,
        on_setup,
    )
}


#[allow(clippy::too_many_arguments)]
pub fn open_with_signer<
    B: StorageBackend,
    R: StorageBackend,
    E: EntropySource,
    H: Sha256Backend,
    S: Es256Backend,
>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
    signature: S,
    on_setup: impl FnOnce(),
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, S, H>, ManagedKeyError> {
    open_with_device_keys(
        pages, records, entropy, hash, profile, setup, signature, on_setup, None,
    )
}



#[allow(clippy::too_many_arguments)]
pub fn open_with_device_keys<
    B: StorageBackend,
    R: StorageBackend,
    E: EntropySource,
    H: Sha256Backend,
    S: Es256Backend,
>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
    signature: S,
    on_setup: impl FnOnce(),
    device_keys: Option<&'static dyn DerivedEs256Slot>,
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, S, H>, ManagedKeyError> {
    open_with_provider(
        pages,
        records,
        entropy,
        hash,
        profile,
        setup,
        signature,
        on_setup,
        device_keys,
    )
}



pub fn open_classical<B: StorageBackend, R: StorageBackend, E: EntropySource, H: Sha256Backend>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
    on_setup: impl FnOnce(),
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, SoftwareEs256, H, Infallible>, ManagedKeyError>
{
    open_with_provider(
        pages,
        records,
        entropy,
        hash,
        profile,
        setup,
        SoftwareEs256,
        on_setup,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn open_with_provider<
    B: StorageBackend,
    R: StorageBackend,
    E: EntropySource,
    H: Sha256Backend,
    S: Es256Backend,
    D: DerivedEs256Slot + ?Sized + 'static,
>(
    pages: B,
    records: &mut Storage<R>,
    entropy: &mut E,
    hash: H,
    profile: Profile,
    setup: bool,
    signature: S,
    on_setup: impl FnOnce(),
    device_keys: Option<&'static D>,
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<B>, S, H, D>, ManagedKeyError> {
    let mut empty = true;
    for index in 0..MAX_RECORDS {
        empty &= records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?
            .is_none();
    }
    let mut assets = FlashKeyStorage::open(pages, profile.owner)?;
    if matches!(assets.load_root(), Err(ManagedKeyError::MissingAsset)) {
        if !setup {
            return Err(ManagedKeyError::MissingAsset);
        }
        on_setup();
        assets.initialize_root(entropy, empty)?;
    }
    let root = assets.load_root()?;
    let mut keys = ManagedPrivateKeyStore::new_with_hash_and_device_keys(
        assets,
        root,
        signature,
        profile.handle_domain,
        profile.prf_domain,
        hash,
        device_keys,
    )?;
    keys.reconcile(records)?;
    Ok(keys)
}
