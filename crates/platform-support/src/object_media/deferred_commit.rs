
use super::{Flash, offset};
use manekey::{
    application::{ObjectError, snapshot::wrapped::Banks},
    crypto_service::key_wrap::OpaqueAes256Blocks,
    storage_region::FixedPageRegion,
};

use manekey::application::pages::{
    FLASH_SECTOR_SIZE, STORAGE_PAGE_COMMIT_MARKER, STORAGE_PAGE_COMMIT_OFFSET, StorageBackend,
    StorageError,
};



pub fn prepare<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    const N: usize,
>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: super::Layout,
) -> Result<
    (
        manekey::application::snapshot::wrapped::WrappedSnapshot<
            DeferredCommitBanks<F, N>,
            super::WrappingKey,
            N,
        >,
        zeroize::Zeroizing<[u8; 32]>,
    ),
    ObjectError,
> {
    prepare_with_key(flash, entropy, setup, layout, |key| {
        Ok(super::WrappingKey::new(&key))
    })
}

pub fn prepare_with_key<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    K: OpaqueAes256Blocks,
    const N: usize,
>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: super::Layout,
    make_key: impl FnOnce(zeroize::Zeroizing<[u8; 32]>) -> Result<K, ObjectError>,
) -> Result<
    (
        manekey::application::snapshot::wrapped::WrappedSnapshot<DeferredCommitBanks<F, N>, K, N>,
        zeroize::Zeroizing<[u8; 32]>,
    ),
    ObjectError,
> {
    let root_end = layout.root.end().ok_or(ObjectError::Denied)?;
    let snapshot_end = layout.snapshots.end().ok_or(ObjectError::Denied)?;
    if !(root_end <= layout.snapshots.base() || snapshot_end <= layout.root.base()) {
        return Err(ObjectError::Denied);
    }
    let roots = DeferredJournal::new(flash.clone(), layout.root)?;
    let banks = DeferredCommitBanks::<_, N>::new(flash, layout.snapshots)?;
    manekey::application::snapshot::wrapped::managed::prepare_with_key(
        roots,
        banks,
        entropy,
        setup,
        manekey::application::snapshot::wrapped::managed::Domains {
            root: layout.root_domain,
            snapshot: layout.snapshot_domain,
            wrapping_salt: layout.wrapping_salt,
        },
        make_key,
    )
}


pub fn open<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    const N: usize,
    const C: usize,
>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: super::Layout,
) -> Result<
    (
        manekey::application::snapshot::ObjectSnapshot<
            manekey::application::snapshot::wrapped::WrappedSnapshot<
                DeferredCommitBanks<F, N>,
                super::WrappingKey,
                N,
            >,
            C,
        >,
        zeroize::Zeroizing<[u8; 32]>,
    ),
    ObjectError,
> {
    let owner = layout.owner;
    let (media, root) = prepare(flash, entropy, setup, layout)?;
    Ok((
        manekey::application::snapshot::ObjectSnapshot::open(media, owner)?,
        root,
    ))
}

#[cfg(feature = "piv-media")]
pub type Piv<F, E, C, R, const N: usize, const O: usize> = manekey::piv::p256_backend::P256Backend<
    manekey::application::snapshot::wrapped::WrappedSnapshot<
        DeferredCommitBanks<F, N>,
        super::WrappingKey,
        N,
    >,
    E,
    C,
    O,
    R,
>;

#[cfg(feature = "piv-media")]
pub fn open_piv<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    C,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    mut entropy: E,
    clock: C,
    rsa: R,
    setup: bool,
) -> Result<alloc::boxed::Box<Piv<F, E, C, R, N, O>>, ObjectError> {
    let (objects, root) = open::<_, _, N, O>(flash, &mut entropy, setup, layout)?;
    Ok(alloc::boxed::Box::new(
        manekey::piv::p256_backend::P256Backend::new(objects, root, entropy, clock).with_rsa(rsa),
    ))
}

#[cfg(feature = "openpgp-media")]
pub type OpenPgp<F, E, R, const N: usize, const O: usize> =
    manekey::openpgp::software::SoftwareBackend<
        manekey::application::snapshot::wrapped::WrappedSnapshot<
            DeferredCommitBanks<F, N>,
            super::WrappingKey,
            N,
        >,
        E,
        R,
        O,
    >;


#[cfg(feature = "openpgp-media")]
pub fn open_existing_openpgp<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    mut entropy: E,
    rsa: R,
) -> Result<alloc::boxed::Box<OpenPgp<F, E, R, N, O>>, ObjectError> {
    let (objects, root) = open::<_, _, N, O>(flash, &mut entropy, false, layout)?;
    Ok(alloc::boxed::Box::new(
        manekey::openpgp::software::SoftwareBackend::open_existing(objects, root, entropy, rsa)?,
    ))
}


#[cfg(feature = "openpgp-ecc-media")]
pub fn open_existing_openpgp_ecc<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    mut entropy: E,
) -> Result<alloc::boxed::Box<OpenPgp<F, E, manekey::crypto_service::rsa::NoRsa, N, O>>, ObjectError>
{
    let (objects, root) = open::<_, _, N, O>(flash, &mut entropy, false, layout)?;
    Ok(alloc::boxed::Box::new(
        manekey::openpgp::software::SoftwareBackend::open_existing_ecc_only(
            objects, root, entropy,
        )?,
    ))
}

#[cfg(any(feature = "piv-media", feature = "openpgp-media"))]
fn require_blank<F: Flash + Clone, const N: usize>(
    flash: &F,
    layout: super::Layout,
) -> Result<(), ObjectError> {
    let root_end = layout.root.end().ok_or(ObjectError::Denied)?;
    let snapshot_end = layout.snapshots.end().ok_or(ObjectError::Denied)?;
    if !(root_end <= layout.snapshots.base() || snapshot_end <= layout.root.base())
        || root_end > u32::MAX as usize
        || snapshot_end > u32::MAX as usize
    {
        return Err(ObjectError::Denied);
    }
    let _ = DeferredJournal::new(flash.clone(), layout.root)?;
    let _ = DeferredCommitBanks::<_, N>::new(flash.clone(), layout.snapshots)?;
    let mut bytes = [0u8; 64];
    for (start, end) in [
        (layout.root.base(), root_end),
        (layout.snapshots.base(), snapshot_end),
    ] {
        let mut offset = start;
        while offset < end {
            let n = (end - offset).min(bytes.len());
            flash.read(offset as u32, &mut bytes[..n])?;
            if bytes[..n].iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Denied);
            }
            offset += n;
        }
    }
    Ok(())
}




#[cfg(all(feature = "piv-media", feature = "openpgp-media"))]
pub fn preflight_blank_pair<F: Flash + Clone, const P: usize, const G: usize>(
    flash: &F,
    piv: super::Layout,
    pgp: super::Layout,
) -> Result<(), ObjectError> {
    let profiles = [(piv, super::profiles::PIV), (pgp, super::profiles::OPENPGP)];
    for (layout, profile) in profiles {
        if layout.owner != profile.owner
            || layout.root_domain != profile.root_domain
            || layout.snapshot_domain != profile.snapshot_domain
            || layout.wrapping_salt != profile.wrapping_salt
        {
            return Err(ObjectError::Denied);
        }
    }
    for left in [piv.root, piv.snapshots] {
        let left_end = left.end().ok_or(ObjectError::Denied)?;
        for right in [pgp.root, pgp.snapshots] {
            let right_end = right.end().ok_or(ObjectError::Denied)?;
            if left.base() < right_end && right.base() < left_end {
                return Err(ObjectError::Denied);
            }
        }
    }
    require_blank::<_, P>(flash, piv)?;
    require_blank::<_, G>(flash, pgp)
}



#[cfg(feature = "piv-media")]
pub fn initialize_blank_piv<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    C,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    entropy: E,
    clock: C,
    rsa: R,
    pin: &[u8; 8],
    puk: &[u8; 8],
    admin_key: &[u8; 32],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<alloc::boxed::Box<Piv<F, E, C, R, N, O>>, ObjectError> {
    use manekey::{application::ApplicationId, authorization::Operation};
    let scope = session.current().ok_or(ObjectError::Denied)?;
    if scope.application != ApplicationId::Piv
        || scope.operation != Operation::Write
        || scope.object.is_some()
    {
        return Err(ObjectError::Denied);
    }
    grant
        .validate(scope, now_ms)
        .map_err(|_| ObjectError::Denied)?;
    let profile = super::profiles::PIV;
    if layout.owner != profile.owner
        || layout.root_domain != profile.root_domain
        || layout.snapshot_domain != profile.snapshot_domain
        || layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    require_blank::<_, N>(&flash, layout)?;
    let mut piv = open_piv::<_, _, _, _, N, O>(flash, layout, entropy, clock, rsa, true)?;
    piv.initialize(
        manekey::piv::Interface::Contact,
        pin,
        puk,
        admin_key,
        session,
        grant,
        now_ms,
    )?;
    Ok(piv)
}



#[cfg(feature = "openpgp-media")]
pub fn initialize_blank_openpgp<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    mut entropy: E,
    rsa: R,
    pw1: &[u8],
    pw3: &[u8],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<alloc::boxed::Box<OpenPgp<F, E, R, N, O>>, ObjectError> {
    use manekey::{
        application::ApplicationId,
        authorization::{Operation, consume_grant},
        crypto_service::SignatureAlgorithm,
    };
    let scope = session.current().ok_or(ObjectError::Denied)?;
    consume_grant(
        grant,
        scope,
        ApplicationId::OpenPgp,
        Operation::Write,
        None,
        now_ms,
    )
    .map_err(|_| ObjectError::Denied)?;
    if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
        return Err(ObjectError::Denied);
    }
    if !rsa.supports(SignatureAlgorithm::Rs2562048) {
        return Err(ObjectError::Unsupported);
    }
    let profile = super::profiles::OPENPGP;
    if layout.owner != profile.owner
        || layout.root_domain != profile.root_domain
        || layout.snapshot_domain != profile.snapshot_domain
        || layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    require_blank::<_, N>(&flash, layout)?;
    let (objects, root) = open::<_, _, N, O>(flash, &mut entropy, true, layout)?;
    let mut app = manekey::openpgp::software::SoftwareBackend::open(objects, root, entropy, rsa)?;
    app.provision(pw1, pw3)?;
    Ok(alloc::boxed::Box::new(app))
}


#[cfg(feature = "openpgp-ecc-media")]
pub fn initialize_blank_openpgp_ecc<
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    const N: usize,
    const O: usize,
>(
    flash: F,
    layout: super::Layout,
    mut entropy: E,
    pw1: &[u8],
    pw3: &[u8],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<alloc::boxed::Box<OpenPgp<F, E, manekey::crypto_service::rsa::NoRsa, N, O>>, ObjectError>
{
    use manekey::{
        application::ApplicationId,
        authorization::{Operation, consume_grant},
    };
    let scope = session.current().ok_or(ObjectError::Denied)?;
    consume_grant(
        grant,
        scope,
        ApplicationId::OpenPgp,
        Operation::Write,
        None,
        now_ms,
    )
    .map_err(|_| ObjectError::Denied)?;
    if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
        return Err(ObjectError::Denied);
    }
    let profile = super::profiles::OPENPGP;
    if layout.owner != profile.owner
        || layout.root_domain != profile.root_domain
        || layout.snapshot_domain != profile.snapshot_domain
        || layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    require_blank::<_, N>(&flash, layout)?;
    let (objects, root) = open::<_, _, N, O>(flash, &mut entropy, true, layout)?;
    let mut app =
        manekey::openpgp::software::SoftwareBackend::open_ecc_only(objects, root, entropy)?;
    app.provision(pw1, pw3)?;
    Ok(alloc::boxed::Box::new(app))
}


pub struct DeferredJournal<F> {
    flash: F,
    region: FixedPageRegion,
    staged: Option<(usize, [u8; 16])>,
    poisoned: bool,
}

impl<F: Flash> DeferredJournal<F> {
    pub fn new(flash: F, region: FixedPageRegion) -> Result<Self, ObjectError> {
        let end = region.end().ok_or(ObjectError::Denied)?;
        if F::WRITE_SIZE != 16
            || F::ERASE_SIZE < FLASH_SECTOR_SIZE
            || F::ERASE_SIZE % 16 != 0
            || region.page_size() != F::ERASE_SIZE
            || region.page_count() != 2
            || region.base() % F::ERASE_SIZE != 0
            || end > flash.capacity()
            || end > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self {
            flash,
            region,
            staged: None,
            poisoned: false,
        })
    }
    fn page(&self, page: usize) -> Result<u32, StorageError> {
        self.region
            .page_offset(page)
            .map(|v| v as u32)
            .ok_or(StorageError::WriteFailed)
    }
}

impl<F: Flash> StorageBackend for DeferredJournal<F> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        if self.poisoned {
            return Err(StorageError::ReadFailed);
        }
        let start = self.page(page).map_err(|_| StorageError::ReadFailed)?;
        if self.flash.read(start, out).is_err() {
            if self.staged.is_some() {
                self.poisoned = true;
            }
            return Err(StorageError::ReadFailed);
        }
        if let Some((staged_page, pending)) = &self.staged {
            if *staged_page == page {
                let range = STORAGE_PAGE_COMMIT_OFFSET..STORAGE_PAGE_COMMIT_OFFSET + 16;
                if out[range.clone()] != [0xff; 16] {
                    self.poisoned = true;
                    return Err(StorageError::ReadFailed);
                }
                out[range].copy_from_slice(pending);
            }
        }
        Ok(())
    }
    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        if self.poisoned || self.staged.is_some() {
            return Err(StorageError::WriteFailed);
        }
        let start = self.page(page)?;
        if data[STORAGE_PAGE_COMMIT_OFFSET..STORAGE_PAGE_COMMIT_OFFSET + 4] != [0xff; 4] {
            return Err(StorageError::WriteFailed);
        }
        let mut pending = [0; 16];
        pending.copy_from_slice(&data[STORAGE_PAGE_COMMIT_OFFSET..STORAGE_PAGE_COMMIT_OFFSET + 16]);
        self.poisoned = true;
        self.flash
            .erase(start, start + F::ERASE_SIZE as u32)
            .map_err(|_| StorageError::WriteFailed)?;
        self.flash
            .program(start, &data[..STORAGE_PAGE_COMMIT_OFFSET])
            .map_err(|_| StorageError::WriteFailed)?;
        self.flash
            .program(
                start + (STORAGE_PAGE_COMMIT_OFFSET + 16) as u32,
                &data[STORAGE_PAGE_COMMIT_OFFSET + 16..],
            )
            .map_err(|_| StorageError::WriteFailed)?;
        self.staged = Some((page, pending));
        self.poisoned = false;
        Ok(())
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        if self.poisoned {
            return Err(StorageError::WriteFailed);
        }
        let start = self.page(page)?;
        let Some((pending_page, mut pending)) = self.staged.take() else {
            return Err(StorageError::WriteFailed);
        };
        if pending_page != page {
            self.staged = Some((pending_page, pending));
            return Err(StorageError::WriteFailed);
        }
        pending[..4].copy_from_slice(&STORAGE_PAGE_COMMIT_MARKER);
        self.poisoned = true;
        let mut check = [0; 16];
        self.flash
            .read(start + STORAGE_PAGE_COMMIT_OFFSET as u32, &mut check)
            .map_err(|_| StorageError::WriteFailed)?;
        if check != [0xff; 16] {
            return Err(StorageError::WriteFailed);
        }
        self.flash
            .program(start + STORAGE_PAGE_COMMIT_OFFSET as u32, &pending)
            .map_err(|_| StorageError::WriteFailed)?;
        self.flash
            .read(start + STORAGE_PAGE_COMMIT_OFFSET as u32, &mut check)
            .map_err(|_| StorageError::WriteFailed)?;
        if check != pending {
            return Err(StorageError::WriteFailed);
        }
        self.poisoned = false;
        Ok(())
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        if self.poisoned || self.staged.is_some() {
            return Err(StorageError::WriteFailed);
        }
        self.poisoned = true;
        self.flash
            .erase(self.region.base() as u32, self.region.end().unwrap() as u32)
            .map_err(|_| StorageError::WriteFailed)?;
        self.poisoned = false;
        Ok(())
    }
}



pub struct DeferredCommitBanks<F, const N: usize> {
    flash: F,
    region: FixedPageRegion,
    staged: Option<(usize, [u8; 16])>,
    poisoned: bool,
}

impl<F: Flash, const N: usize> DeferredCommitBanks<F, N> {
    pub fn new(flash: F, region: FixedPageRegion) -> Result<Self, ObjectError> {
        let end = region.end().ok_or(ObjectError::Denied)?;
        if F::WRITE_SIZE != 16
            || F::ERASE_SIZE == 0
            || N < 16
            || N % 16 != 0
            || N % F::ERASE_SIZE != 0
            || region.page_size() != N
            || region.page_count() != 2
            || region.base() % F::ERASE_SIZE != 0
            || region.base() % 16 != 0
            || end > flash.capacity()
            || end > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self {
            flash,
            region,
            staged: None,
            poisoned: false,
        })
    }
}

impl<F: Flash, const N: usize> Banks for DeferredCommitBanks<F, N> {
    fn read(&mut self, bank: usize, relative: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        if self.poisoned {
            return Err(ObjectError::Io);
        }
        let start = offset::<N>(self.region, bank, relative, out.len())?;
        if let Err(error) = self.flash.read(start as u32, out) {
            if self.staged.is_some() {
                self.poisoned = true;
            }
            return Err(error);
        }
        if let Some((staged_bank, header)) = &self.staged {
            if *staged_bank == bank && relative < 16 {
                let count = out.len().min(16 - relative);
                if out[..count].iter().any(|byte| *byte != 0xff) {
                    self.poisoned = true;
                    return Err(ObjectError::Io);
                }
                out[..count].copy_from_slice(&header[relative..relative + count]);
            }
        }
        Ok(())
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        if self.poisoned || self.staged.is_some() {
            return Err(ObjectError::Io);
        }
        let start = offset::<N>(self.region, bank, 0, N)?;
        self.poisoned = true;
        self.flash.erase(start as u32, (start + N) as u32)?;
        self.poisoned = false;
        Ok(())
    }
    fn program(&mut self, bank: usize, relative: usize, data: &[u8]) -> Result<(), ObjectError> {
        if self.poisoned {
            return Err(ObjectError::Io);
        }
        let start = offset::<N>(self.region, bank, relative, data.len())?;
        if relative == 0 && data.len() == N && self.staged.is_none() {
            if data[8..12] != [0xff; 4] {
                return Err(ObjectError::Denied);
            }
            let mut erased = [0; 16];
            self.flash.read(start as u32, &mut erased)?;
            if erased != [0xff; 16] {
                return Err(ObjectError::Denied);
            }
            let mut header = [0; 16];
            header.copy_from_slice(&data[..16]);
            self.poisoned = true;
            self.flash.program((start + 16) as u32, &data[16..])?;
            self.staged = Some((bank, header));
            self.poisoned = false;
            return Ok(());
        }
        if relative == 8 && data == b"CMIT" {
            let Some((staged_bank, mut header)) = self.staged.take() else {
                return Err(ObjectError::Io);
            };
            if staged_bank != bank {
                self.staged = Some((staged_bank, header));
                return Err(ObjectError::Io);
            }
            header[8..12].copy_from_slice(data);
            self.poisoned = true;
            let mut check = [0; 16];
            self.flash.read((start - 8) as u32, &mut check)?;
            if check != [0xff; 16] {
                return Err(ObjectError::Io);
            }
            self.flash.program((start - 8) as u32, &header)?;
            self.flash.read((start - 8) as u32, &mut check)?;
            if check != header {
                return Err(ObjectError::Io);
            }
            self.poisoned = false;
            return Ok(());
        }
        Err(ObjectError::Io)
    }
}
