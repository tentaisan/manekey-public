
use manekey::{
    application::{
        ApplicationId, ObjectError,
        snapshot::{
            ObjectSnapshot, required_capacity,
            wrapped::{Banks, WrappedSnapshot},
        },
        uid_storage::{Error, UidStorage},
    },
    crypto_service::key_wrap::OpaqueAes256Blocks,
    storage_region::FixedPageRegion,
};
use manekey_platform_support::object_media::{Flash, SnapshotBanks};

pub const SNAPSHOT_CONTEXT: [u8; 8] = *b"MGITS001";
pub type WrappedUids<B, K, const N: usize, const C: usize, const S: usize, const R: usize> =
    UidStorage<ObjectSnapshot<WrappedSnapshot<B, K, N>, C>, S, R>;



pub fn open_flash_wrapped<
    F: Flash,
    K: OpaqueAes256Blocks,
    const N: usize,
    const C: usize,
    const S: usize,
    const R: usize,
>(
    flash: F,
    region: FixedPageRegion,
    key: K,
    owner: ApplicationId,
) -> Result<WrappedUids<SnapshotBanks<F, N>, K, N, C, S, R>, Error> {
    open_wrapped(SnapshotBanks::new(flash, region)?, key, owner)
}




pub fn open_wrapped<
    B: Banks,
    K: OpaqueAes256Blocks,
    const N: usize,
    const C: usize,
    const S: usize,
    const R: usize,
>(
    banks: B,
    key: K,
    owner: ApplicationId,
) -> Result<WrappedUids<B, K, N, C, S, R>, Error> {
    validate_wrapped::<B, K, N, C, S, R>()?;
    let snapshot = ObjectSnapshot::open(WrappedSnapshot::new(banks, key, SNAPSHOT_CONTEXT), owner)?;
    UidStorage::new(snapshot, owner)
}

fn validate_wrapped<
    B: Banks,
    K: OpaqueAes256Blocks,
    const N: usize,
    const C: usize,
    const S: usize,
    const R: usize,
>() -> Result<(), Error> {
    if S == 0 || S > 65536 || R < 12 {
        return Err(Error::InvalidArgument);
    }
    if C > WrappedSnapshot::<B, K, N>::capacity() {
        return Err(ObjectError::Full.into());
    }
    if required_capacity(S, R).is_none_or(|required| required > C) {
        return Err(ObjectError::Full.into());
    }
    Ok(())
}


pub fn initialize_wrapped<
    B: Banks,
    K: OpaqueAes256Blocks,
    const N: usize,
    const C: usize,
    const S: usize,
    const R: usize,
>(
    destination: &mut core::mem::MaybeUninit<WrappedUids<B, K, N, C, S, R>>,
    banks: B,
    key: K,
    owner: ApplicationId,
) -> Result<&mut WrappedUids<B, K, N, C, S, R>, Error> {
    validate_wrapped::<B, K, N, C, S, R>()?;
    UidStorage::initialize_snapshot_in_place(
        destination,
        WrappedSnapshot::new(banks, key, SNAPSHOT_CONTEXT),
        owner,
    )
}
