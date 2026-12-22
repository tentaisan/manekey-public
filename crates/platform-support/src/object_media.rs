
#[cfg(not(feature = "object-snapshot-compact-experimental"))]
use manekey::application::snapshot::wrapped::WrappedSnapshot;
use manekey::{
    application::pages::{
        FLASH_SECTOR_SIZE, STORAGE_PAGE_COMMIT_MARKER, STORAGE_PAGE_COMMIT_OFFSET, StorageBackend,
        StorageError,
    },
    application::{
        ApplicationId, ObjectError,
        snapshot::{
            ObjectSnapshot,
            wrapped::{Banks, managed},
        },
    },
    crypto_service::{entropy::EntropySource, key_wrap::SoftwareKey},
    storage_region::FixedPageRegion,
};
use zeroize::Zeroizing;

#[cfg(any(feature = "piv-media", feature = "openpgp-media"))]
pub mod applications;
#[cfg(feature = "object-snapshot-heap")]
pub mod authenticated_banks;
pub mod blank_normalized;
pub mod deferred_commit;
#[cfg(all(
    feature = "maintenance",
    any(feature = "piv-media", feature = "openpgp-media")
))]
pub mod deferred_maintenance;
#[cfg(all(feature = "openpgp-media", feature = "maintenance"))]
pub mod openpgp_maintenance;
#[cfg(feature = "fido-media")]
pub mod paired_banks;
#[cfg(all(
    feature = "piv-media",
    feature = "openpgp-media",
    feature = "composite-batch-maintenance"
))]
pub mod paired_maintenance;


pub mod turn_flash;
pub mod unequal_banks;
pub mod write_once_banks;



pub trait Flash {
    const WRITE_SIZE: usize;
    const ERASE_SIZE: usize;
    fn capacity(&self) -> usize;


    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        Self::ERASE_SIZE != 0
            && start < end
            && start as usize % Self::ERASE_SIZE == 0
            && end as usize % Self::ERASE_SIZE == 0
            && end as usize <= self.capacity()
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError>;
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError>;

    fn erase_inactive(
        &self,
        _start: u32,
        _end: u32,
        _proof: manekey::paired_journal::InactiveErase<'_>,
    ) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError>;
    fn program_prepared(
        &self,
        _offset: u32,
        _data: &[u8],
        _proof: manekey::paired_journal::PreparedProgram<'_>,
    ) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError>;




    fn replace_padded<const P: usize>(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if P == 0
            || P != Self::ERASE_SIZE
            || Self::WRITE_SIZE == 0
            || offset as usize % P != 0
            || data.is_empty()
            || data.len() > P
            || data.len() % Self::WRITE_SIZE != 0
            || (offset as usize)
                .checked_add(P)
                .is_none_or(|end| end > self.capacity())
        {
            return Err(ObjectError::Io);
        }
        let mut image = Zeroizing::new([0xff; P]);
        image[..data.len()].copy_from_slice(data);
        self.replace(offset, &image[..])
    }
}
pub type Objects<F, const N: usize, const C: usize> = ObjectSnapshot<PreparedMedia<F, N>, C>;
#[cfg(not(feature = "object-snapshot-compact-experimental"))]
pub type PreparedMedia<F, const N: usize> = WrappedSnapshot<SnapshotBanks<F, N>, WrappingKey, N>;
#[cfg(feature = "object-snapshot-compact-experimental")]
pub type PreparedMedia<F, const N: usize> =
    manekey::application::snapshot::wrapped::compact::Compact<SnapshotBanks<F, N>, WrappingKey, N>;

pub struct SnapshotBanks<F, const N: usize> {
    flash: F,
    region: FixedPageRegion,
}
impl<F: Flash, const N: usize> SnapshotBanks<F, N> {


    pub fn new(flash: F, region: FixedPageRegion) -> Result<Self, ObjectError> {
        let end = region.end().ok_or(ObjectError::Denied)?;
        if F::WRITE_SIZE == 0
            || 4 % F::WRITE_SIZE != 0
            || F::ERASE_SIZE == 0
            || N == 0
            || N % F::WRITE_SIZE != 0
            || N % F::ERASE_SIZE != 0
            || region.page_size() != N
            || region.page_count() != 2
            || region.base() % F::WRITE_SIZE != 0
            || region.base() % F::ERASE_SIZE != 0
            || end > flash.capacity()
            || end > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        for bank in 0..2 {
            let start = region.page_offset(bank).ok_or(ObjectError::Denied)?;
            let bank_end = start.checked_add(N).ok_or(ObjectError::Denied)?;
            if !flash.erase_range_valid(start as u32, bank_end as u32) {
                return Err(ObjectError::Denied);
            }
        }
        Ok(Self { flash, region })
    }
}


pub struct JournalPages<F> {
    flash: F,
    region: FixedPageRegion,
}
type RootPages<F> = JournalPages<F>;
impl<F: Flash> JournalPages<F> {

    pub fn new(flash: F, region: FixedPageRegion) -> Result<Self, ObjectError> {
        let banks = SnapshotBanks::<_, FLASH_SECTOR_SIZE>::new(flash, region)?;
        if STORAGE_PAGE_COMMIT_OFFSET % F::WRITE_SIZE != 0
            || STORAGE_PAGE_COMMIT_MARKER.len() % F::WRITE_SIZE != 0
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self {
            flash: banks.flash,
            region: banks.region,
        })
    }
}
struct ReadOnlyRoots<F>(RootPages<F>);
impl<F: Flash> StorageBackend for ReadOnlyRoots<F> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.0.read_page(page, out)
    }
    fn write_page(&mut self, _: usize, _: &[u8; FLASH_SECTOR_SIZE]) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
}



#[inline(never)]
pub fn load_existing_root<F: Flash>(
    flash: F,
    region: FixedPageRegion,
    domain: [u8; 8],
) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
    use manekey::application::key_storage::{
        LEGACY_RECORD_CAPACITY, ManagedKeyError, flash::FlashKeyStorage,
    };
    if region.base() % FLASH_SECTOR_SIZE != 0 {
        return Err(ObjectError::Denied);
    }
    let validated = SnapshotBanks::<_, FLASH_SECTOR_SIZE>::new(flash, region)?;
    let map_error = |error| match error {
        ManagedKeyError::MissingAsset => ObjectError::Missing,
        ManagedKeyError::ForeignAsset | ManagedKeyError::InvalidConfiguration => {
            ObjectError::Denied
        }
        ManagedKeyError::Hardware | ManagedKeyError::Timeout => ObjectError::Io,
        _ => ObjectError::Corrupt,
    };
    FlashKeyStorage::<_, LEGACY_RECORD_CAPACITY>::read_existing_root(
        ReadOnlyRoots(RootPages {
            flash: validated.flash,
            region: validated.region,
        }),
        domain,
    )
    .map_err(map_error)
}
#[derive(Clone, Copy)]
pub struct Layout {
    pub root: FixedPageRegion,
    pub snapshots: FixedPageRegion,
    pub root_domain: [u8; 8],
    pub snapshot_domain: [u8; 8],
    pub wrapping_salt: &'static [u8],
    pub owner: ApplicationId,
}
pub type WrappingKey = SoftwareKey;

fn offset<const N: usize>(
    region: FixedPageRegion,
    bank: usize,
    relative: usize,
    len: usize,
) -> Result<usize, ObjectError> {
    if relative.checked_add(len).is_none_or(|end| end > N) {
        return Err(ObjectError::Io);
    }
    region
        .page_offset(bank)
        .and_then(|base| base.checked_add(relative))
        .ok_or(ObjectError::Io)
}

impl<F: Flash, const N: usize> Banks for SnapshotBanks<F, N> {
    fn read(&mut self, bank: usize, relative: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, relative, out.len())?;
        self.flash.read(start as u32, out)
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, 0, N)?;
        self.flash.erase(start as u32, (start + N) as u32)
    }
    fn program(&mut self, bank: usize, relative: usize, data: &[u8]) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, relative, data.len())?;
        if F::WRITE_SIZE == 0 || relative % F::WRITE_SIZE != 0 || data.len() % F::WRITE_SIZE != 0 {
            return Err(ObjectError::Io);
        }
        self.flash.program(start as u32, data)
    }
}

impl<F: Flash> StorageBackend for RootPages<F> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        let start = self
            .region
            .page_offset(page)
            .ok_or(StorageError::ReadFailed)?;
        self.flash
            .read(start as u32, out)
            .map_err(|_| StorageError::ReadFailed)
    }
    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        let start = self
            .region
            .page_offset(page)
            .ok_or(StorageError::WriteFailed)?;
        self.flash
            .replace(start as u32, data)
            .map_err(|_| StorageError::WriteFailed)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        let start = self
            .region
            .page_offset(page)
            .ok_or(StorageError::WriteFailed)?
            + STORAGE_PAGE_COMMIT_OFFSET;
        self.flash
            .program(start as u32, &STORAGE_PAGE_COMMIT_MARKER)
            .map_err(|_| StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        self.flash
            .erase(self.region.base() as u32, self.region.end().unwrap() as u32)
            .map_err(|_| StorageError::WriteFailed)
    }
}

const _: () = {
    use manekey::ctaphid::pin_uv_auth::{
        PIN_PAGE_COMMIT_MARKER, PIN_PAGE_COMMIT_OFFSET, PIN_UV_AUTH_PAGE_SIZE,
    };
    assert!(PIN_UV_AUTH_PAGE_SIZE == FLASH_SECTOR_SIZE);
    assert!(PIN_PAGE_COMMIT_OFFSET == STORAGE_PAGE_COMMIT_OFFSET);
    assert!(
        u32::from_le_bytes(PIN_PAGE_COMMIT_MARKER)
            == u32::from_le_bytes(STORAGE_PAGE_COMMIT_MARKER)
    );
};
impl<F: Flash> manekey::ctaphid::pin_uv_auth::PinUvAuthPageBackend for JournalPages<F> {
    fn read_pin_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), manekey::ctaphid::pin_uv_auth::PinStorageError> {
        self.read_page(page, out)
            .map_err(|_| manekey::ctaphid::pin_uv_auth::PinStorageError::ReadFailed)
    }
    fn write_pin_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), manekey::ctaphid::pin_uv_auth::PinStorageError> {
        self.write_page(page, data)
            .map_err(|_| manekey::ctaphid::pin_uv_auth::PinStorageError::WriteFailed)
    }
    fn commit_pin_page(
        &mut self,
        page: usize,
    ) -> Result<(), manekey::ctaphid::pin_uv_auth::PinStorageError> {
        self.commit_page(page)
            .map_err(|_| manekey::ctaphid::pin_uv_auth::PinStorageError::WriteFailed)
    }
}

pub mod binding;
pub mod page_program;
pub mod page_stride;
pub mod profiles;





#[inline(never)]
pub fn open<F: Flash + Clone, E: EntropySource, const N: usize, const C: usize>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: Layout,
) -> Result<(Objects<F, N, C>, Zeroizing<[u8; 32]>), ObjectError> {
    let owner = layout.owner;
    let (media, root) = prepare(flash, entropy, setup, layout)?;
    Ok((ObjectSnapshot::open(media, owner)?, root))
}

#[cfg(feature = "object-media-alloc")]
#[inline(never)]
pub fn open_boxed<F: Flash + Clone, E: EntropySource, const N: usize, const C: usize>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: Layout,
) -> Result<(alloc::boxed::Box<Objects<F, N, C>>, Zeroizing<[u8; 32]>), ObjectError> {
    let owner = layout.owner;
    let (media, root) = prepare(flash, entropy, setup, layout)?;
    Ok((ObjectSnapshot::open_boxed(media, owner)?, root))
}


#[inline(never)]
pub fn prepare<F: Flash + Clone, E: EntropySource, const N: usize>(
    flash: F,
    entropy: &mut E,
    setup: bool,
    layout: Layout,
) -> Result<(PreparedMedia<F, N>, Zeroizing<[u8; 32]>), ObjectError> {
    let root_end = layout.root.end().ok_or(ObjectError::Io)?;
    let snapshots_end = layout.snapshots.end().ok_or(ObjectError::Io)?;
    if F::WRITE_SIZE == 0
        || F::ERASE_SIZE == 0
        || FLASH_SECTOR_SIZE % F::ERASE_SIZE != 0
        || N % F::ERASE_SIZE != 0
        || STORAGE_PAGE_COMMIT_OFFSET % F::WRITE_SIZE != 0
        || STORAGE_PAGE_COMMIT_MARKER.len() % F::WRITE_SIZE != 0
        || FLASH_SECTOR_SIZE % F::WRITE_SIZE != 0
        || N % F::WRITE_SIZE != 0
        || layout.root.base() % F::WRITE_SIZE != 0
        || layout.snapshots.base() % F::WRITE_SIZE != 0
        || root_end > u32::MAX as usize
        || snapshots_end > u32::MAX as usize
        || layout.root.base() % F::ERASE_SIZE != 0
        || layout.snapshots.base() % F::ERASE_SIZE != 0
        || layout.root.page_size() != FLASH_SECTOR_SIZE
        || layout.root.page_count() != 2
        || layout.snapshots.page_size() != N
        || layout.snapshots.page_count() != 2
        || layout.root.base() % FLASH_SECTOR_SIZE != 0
        || layout.snapshots.base() % FLASH_SECTOR_SIZE != 0
        || root_end > flash.capacity()
        || snapshots_end > flash.capacity()
        || !(root_end <= layout.snapshots.base() || snapshots_end <= layout.root.base())
    {
        return Err(ObjectError::Denied);
    }
    // Validate each root page with the provider as well as the snapshot banks.
    let _ = SnapshotBanks::<_, FLASH_SECTOR_SIZE>::new(flash.clone(), layout.root)?;
    let banks = SnapshotBanks::new(flash.clone(), layout.snapshots)?;
    #[cfg(not(feature = "object-snapshot-compact-experimental"))]
    use managed::prepare as prepare_selected;
    #[cfg(feature = "object-snapshot-compact-experimental")]
    use managed::prepare_compact as prepare_selected;
    prepare_selected(
        RootPages {
            flash,
            region: layout.root,
        },
        banks,
        entropy,
        setup,
        managed::Domains {
            root: layout.root_domain,
            snapshot: layout.snapshot_domain,
            wrapping_salt: layout.wrapping_salt,
        },
    )
}
