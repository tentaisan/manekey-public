
use super::{Banks, WrappedSnapshot};
use crate::{
    application::{
        ObjectError,
        key_storage::{LEGACY_RECORD_CAPACITY, ManagedKeyError},
        pages::StorageBackend,
    },
    crypto_service::{
        entropy::EntropySource,
        kdf::hkdf_sha256,
        key_wrap::{OpaqueAes256Blocks, SoftwareKey},
    },
};
type FlashKeyStorage<B> =
    crate::application::key_storage::flash::FlashKeyStorage<B, LEGACY_RECORD_CAPACITY>;
use zeroize::Zeroizing;

pub struct Domains {
    pub root: [u8; 8],
    pub snapshot: [u8; 8],
    pub wrapping_salt: &'static [u8],
}



#[cfg_attr(feature = "object-snapshot-prepare-inline", inline(always))]
#[cfg_attr(not(feature = "object-snapshot-prepare-inline"), inline(never))]
pub fn prepare<R: StorageBackend, B: Banks, E: EntropySource, const N: usize>(
    roots: R,
    banks: B,
    entropy: &mut E,
    setup: bool,
    domains: Domains,
) -> Result<(WrappedSnapshot<B, SoftwareKey, N>, Zeroizing<[u8; 32]>), ObjectError> {
    prepare_with_key(roots, banks, entropy, setup, domains, |key| {
        Ok(SoftwareKey::new(&key))
    })
}


pub fn prepare_with_key<
    R: StorageBackend,
    B: Banks,
    E: EntropySource,
    K: OpaqueAes256Blocks,
    const N: usize,
>(
    roots: R,
    banks: B,
    entropy: &mut E,
    setup: bool,
    domains: Domains,
    make_key: impl FnOnce(Zeroizing<[u8; 32]>) -> Result<K, ObjectError>,
) -> Result<(WrappedSnapshot<B, K, N>, Zeroizing<[u8; 32]>), ObjectError> {
    let context = domains.snapshot;
    let (banks, key, root) = prepare_parts::<R, B, E, N>(roots, banks, entropy, setup, domains)?;
    Ok((WrappedSnapshot::new(banks, make_key(key)?, context), root))
}


#[cfg(feature = "object-snapshot-heap")]
pub fn prepare_compact<R: StorageBackend, B: Banks, E: EntropySource, const N: usize>(
    roots: R,
    banks: B,
    entropy: &mut E,
    setup: bool,
    domains: Domains,
) -> Result<
    (
        super::compact::Compact<B, SoftwareKey, N>,
        Zeroizing<[u8; 32]>,
    ),
    ObjectError,
> {
    let context = domains.snapshot;
    let (banks, key, root) = prepare_parts::<R, B, E, N>(roots, banks, entropy, setup, domains)?;
    Ok((
        super::compact::Compact::new(banks, SoftwareKey::new(&key), context),
        root,
    ))
}

fn prepare_parts<R: StorageBackend, B: Banks, E: EntropySource, const N: usize>(
    roots: R,
    mut banks: B,
    entropy: &mut E,
    setup: bool,
    domains: Domains,
) -> Result<(B, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), ObjectError> {
    WrappedSnapshot::<B, SoftwareKey, N>::geometry()?;
    let mut roots = FlashKeyStorage::open(roots, domains.root).map_err(|_| ObjectError::Corrupt)?;
    match roots.load_root() {
        Err(ManagedKeyError::MissingAsset) => {
            if !setup {
                return Err(ObjectError::Missing);
            }
            let mut bytes = Zeroizing::new([0; 256]);
            let mut blank = true;
            for bank in 0..2 {
                for at in (0..N).step_by(bytes.len()) {
                    let count = (N - at).min(bytes.len());
                    banks.read(bank, at, &mut bytes[..count])?;
                    blank &= bytes[..count].iter().all(|b| *b == 0xff);
                }
            }
            if !blank {
                return Err(ObjectError::Corrupt);
            }
            roots
                .initialize_root(entropy, true)
                .map_err(|_| ObjectError::Io)?;
        }
        Err(_) => return Err(ObjectError::Corrupt),
        Ok(_) => {}
    }
    let root = roots.load_root().map_err(|_| ObjectError::Corrupt)?;
    let mut wrapping = Zeroizing::new([0; 32]);
    hkdf_sha256(
        &root[..],
        domains.wrapping_salt,
        b"snapshot wrapping v1",
        &mut wrapping[..],
    )
    .map_err(|_| ObjectError::Io)?;
    Ok((banks, wrapping, root))
}
