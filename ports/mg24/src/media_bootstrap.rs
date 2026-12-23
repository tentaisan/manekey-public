

use crate::{its, pskey};
use manekey::storage_region::FixedPageRegion;
use manekey::{
    application::{ApplicationId, ObjectError, snapshot::wrapped::Banks, uid_storage::Error},
    crypto_service::{kdf::hkdf_sha256, key_wrap::SoftwareKey},
};
use manekey_platform_support::object_media::page_stride::PageSlots;
use manekey_platform_support::object_media::{Flash, SnapshotBanks, load_existing_root};
use zeroize::Zeroizing;










#[cfg(feature = "composite-tz-owner-offline")]
pub unsafe fn provision_relocated_blank_root<F, E, L>(
    raw: F,
    mut read_old: L,
    entropy: &mut E,
    profile: manekey_platform_support::object_media::profiles::Profile,
) -> Result<(), ObjectError>
where
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    L: FnMut(u32) -> Result<u32, ()>,
{
    let bytes = (crate::composite_layout::END - crate::media_layout::MEDIA_START) as usize;
    if raw.capacity() != bytes {
        return Err(ObjectError::Denied);
    }
    crate::composite_layout::legacy_media_blank(&mut read_old)
        .map_err(|_| ObjectError::Denied)?;
    let mut block = Zeroizing::new([0; 64]);
    for offset in (0..bytes).step_by(block.len()) {
        raw.read(offset as u32, &mut block[..])?;
        if block.iter().any(|&byte| byte != 0xff) {
            return Err(ObjectError::Denied);
        }
    }
    let fido = crate::composite_flash::Legacy::new(raw)?;
    provision_blank_root(fido.clone(), entropy, profile)?;


    let logical = PageSlots::<_, 8192, 4096>::new(fido)?;
    drop(load_existing_root(logical,
        crate::media_layout::logical_region(crate::media_layout::Domain::Root),
        profile.root_domain)?);
    Ok(())
}





pub fn provision_blank_root<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
>(
    raw: F,
    entropy: &mut E,
    profile: manekey_platform_support::object_media::profiles::Profile,
) -> Result<(), ObjectError> {
    use crate::media_layout::{self as layout, Domain};
    if profile.owner != ApplicationId::Fido
        || raw.capacity() != (layout::ITS_END - layout::MEDIA_START) as usize
    {
        return Err(ObjectError::Denied);
    }
    let logical = blank_candidate(&raw)?;
    let prepared = manekey_platform_support::object_media::prepare::<_, _, 4096>(
        logical,
        entropy,
        true,
        profile.layout(
            layout::logical_region(Domain::Root),
            layout::logical_region(Domain::Credentials),
        ),
    )?;
    drop(prepared);
    Ok(())
}

pub(crate) fn blank_candidate<F: Flash + Clone>(
    raw: &F,
) -> Result<PageSlots<F, 8192, 4096>, ObjectError> {
    use crate::media_layout as layout;
    if raw.capacity() != (layout::ITS_END - layout::MEDIA_START) as usize {
        return Err(ObjectError::Denied);
    }
    let logical = PageSlots::<_, 8192, 4096>::new(raw.clone())?;
    let mut block = Zeroizing::new([0; 64]);
    for offset in (0..raw.capacity()).step_by(block.len()) {
        raw.read(offset as u32, &mut block[..])?;
        if block.iter().any(|byte| *byte != 0xff) {
            return Err(ObjectError::Denied);
        }
    }
    Ok(logical)
}


pub fn credential_pages<F: Flash>(
    flash: PageSlots<F, 8192, 4096>,
) -> Result<
    manekey_platform_support::object_media::JournalPages<PageSlots<F, 8192, 4096>>,
    ObjectError,
> {
    manekey_platform_support::object_media::JournalPages::new(
        flash,
        crate::media_layout::logical_region(crate::media_layout::Domain::Credentials),
    )
}


pub fn pin_pages<F: Flash>(
    flash: PageSlots<F, 8192, 4096>,
) -> Result<
    manekey_platform_support::object_media::JournalPages<PageSlots<F, 8192, 4096>>,
    ObjectError,
> {
    manekey_platform_support::object_media::JournalPages::new(
        flash,
        crate::media_layout::logical_region(crate::media_layout::Domain::Pin),
    )
}

pub struct Owners<
    B,
    I,
    const N: usize,
    const C: usize,
    const U: usize,
    const V: usize,
    const S: usize,
    const R: usize,
> {
    pub pskeys: pskey::WrappedKeys<B, SoftwareKey, N, C>,
    pub its: its::WrappedUids<I, SoftwareKey, U, V, S, R>,
}

pub type FlashOwners<F, const C: usize, const V: usize, const S: usize, const R: usize> =
    Owners<SnapshotBanks<F, 4096>, SnapshotBanks<F, 4096>, 4096, C, 4096, V, S, R>;




pub fn open_flash_existing<
    F: Flash + Clone,
    const C: usize,
    const V: usize,
    const S: usize,
    const R: usize,
>(
    flash: PageSlots<F, 8192, 4096>,
    root_domain: [u8; 8],
    owner: ApplicationId,
) -> Result<FlashOwners<PageSlots<F, 8192, 4096>, C, V, S, R>, Error> {
    use crate::media_layout::{self as layout, Domain};
    let pskeys = SnapshotBanks::new(flash.clone(), layout::logical_region(Domain::Bond))?;
    let its = SnapshotBanks::new(flash.clone(), layout::its_logical_region())?;
    open_existing(
        flash,
        layout::logical_region(Domain::Root),
        root_domain,
        pskeys,
        its,
        owner,
    )
}




pub fn initialize_flash_existing<
    F: Flash + Clone,
    const C: usize,
    const V: usize,
    const S: usize,
    const R: usize,
>(
    destination: &mut core::mem::MaybeUninit<FlashOwners<PageSlots<F, 8192, 4096>, C, V, S, R>>,
    flash: PageSlots<F, 8192, 4096>,
    root_domain: [u8; 8],
    owner: ApplicationId,
) -> Result<&mut FlashOwners<PageSlots<F, 8192, 4096>, C, V, S, R>, Error> {
    use crate::media_layout::{self as layout, Domain};
    let pskeys = SnapshotBanks::new(flash.clone(), layout::logical_region(Domain::Bond))?;
    let its = SnapshotBanks::new(flash.clone(), layout::its_logical_region())?;
    let root = load_existing_root(flash, layout::logical_region(Domain::Root), root_domain)?;
    initialize(destination, pskeys, its, &root, owner)
}


pub fn initialize<
    'a,
    B: Banks,
    I: Banks,
    const N: usize,
    const C: usize,
    const U: usize,
    const V: usize,
    const S: usize,
    const R: usize,
>(
    destination: &'a mut core::mem::MaybeUninit<Owners<B, I, N, C, U, V, S, R>>,
    pskeys: B,
    its: I,
    root: &[u8; 32],
    owner: ApplicationId,
) -> Result<&'a mut Owners<B, I, N, C, U, V, S, R>, Error> {

    let pskey_key = wrapping_key(root, &pskey::SNAPSHOT_CONTEXT)?;
    let its_key = wrapping_key(root, &its::SNAPSHOT_CONTEXT)?;
    let pointer = destination.as_mut_ptr();
    unsafe {
        let keys = &mut *core::ptr::addr_of_mut!((*pointer).pskeys)
            .cast::<core::mem::MaybeUninit<pskey::WrappedKeys<B, SoftwareKey, N, C>>>();
        pskey::initialize_wrapped(keys, pskeys, pskey_key, owner)?;
        let uids = &mut *core::ptr::addr_of_mut!((*pointer).its)
            .cast::<core::mem::MaybeUninit<its::WrappedUids<I, SoftwareKey, U, V, S, R>>>();
        if let Err(error) = its::initialize_wrapped(uids, its, its_key, owner) {

            core::ptr::drop_in_place(core::ptr::addr_of_mut!((*pointer).pskeys));
            return Err(error);
        }
        Ok(&mut *pointer)
    }
}

pub(crate) fn wrapping_key(root: &[u8; 32], context: &[u8; 8]) -> Result<SoftwareKey, ObjectError> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf_sha256(root, b"ManeKey MG24 media v1", context, &mut key[..])
        .map_err(|_| ObjectError::Io)?;
    Ok(SoftwareKey::new(&key))
}



pub fn open_existing<
    F: Flash,
    B: Banks,
    I: Banks,
    const N: usize,
    const C: usize,
    const U: usize,
    const V: usize,
    const S: usize,
    const R: usize,
>(
    roots: F,
    root_region: FixedPageRegion,
    root_domain: [u8; 8],
    pskeys: B,
    its: I,
    owner: ApplicationId,
) -> Result<Owners<B, I, N, C, U, V, S, R>, Error> {
    let root = load_existing_root(roots, root_region, root_domain)?;
    open(pskeys, its, &root, owner)
}



pub fn open<
    B: Banks,
    I: Banks,
    const N: usize,
    const C: usize,
    const U: usize,
    const V: usize,
    const S: usize,
    const R: usize,
>(
    pskeys: B,
    its: I,
    root: &[u8; 32],
    owner: ApplicationId,
) -> Result<Owners<B, I, N, C, U, V, S, R>, Error> {
    let keys = pskey::open_wrapped(pskeys, wrapping_key(root, &pskey::SNAPSHOT_CONTEXT)?, owner)?;
    let uids = its::open_wrapped(its, wrapping_key(root, &its::SNAPSHOT_CONTEXT)?, owner)?;
    Ok(Owners {
        pskeys: keys,
        its: uids,
    })
}
