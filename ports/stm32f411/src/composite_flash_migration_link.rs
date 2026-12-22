

extern crate alloc;
use crate::flash_geometry;
use core::cell::RefCell;
use embassy_stm32::flash::{Blocking, Flash as HardwareFlash};
#[cfg(feature = "mpu-composite-compact-journal-probe")]
use manekey::application::object_pages::CompactObjectPages as JournalPages;
#[cfg(not(feature = "mpu-composite-compact-journal-probe"))]
use manekey::application::object_pages::ObjectPages as JournalPages;
use manekey::{
    application::{
        ObjectError,
        object_pages::{FrozenManagedJournal, MigrationBanks},
        pages::{FLASH_SECTOR_SIZE, StorageBackend, StorageError},
        snapshot::wrapped::Banks,
    },
    storage_region::FixedPageRegion,
};

struct OwnedJournalPages<'a>(&'a mut HardwareFlash<'static, Blocking>);
impl StorageBackend for OwnedJournalPages<'_> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        out.fill(0);
        let offset = flash_geometry::managed_page_offset(page).ok_or(StorageError::ReadFailed)?;
        let result = critical_section::with(|_| self.0.blocking_read(offset, out));
        if result.is_err() {
            out.fill(0);
            return Err(StorageError::ReadFailed);
        }
        Ok(())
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



pub fn link_only_capture_owned(
    flash: &mut HardwareFlash<'static, Blocking>,
) -> Result<FrozenManagedJournal, ObjectError> {
    FrozenManagedJournal::capture::<_, { manekey::ctaphid::storage::MAX_RECORDS }>(
        OwnedJournalPages(flash),
        *b"F4-FIDO1",
    )
}
use manekey_platform_support::object_media::{
    Flash,
    unequal_banks::{UnequalBanks, checked_journal_migration},
};

struct ManagedFlash<'a>(RefCell<&'a mut HardwareFlash<'static, Blocking>>);
impl Flash for ManagedFlash<'_> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 0x4000;
    fn capacity(&self) -> usize {
        0x80000
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        flash_geometry::managed_erase_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_read_valid(offset, out.len()) {
            return Err(ObjectError::Denied);
        }
        critical_section::with(|_| {
            self.0
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_read(offset, out)
                .map_err(|_| ObjectError::Io)
        })
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !flash_geometry::managed_erase_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        critical_section::with(|_| {
            self.0
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_erase(start, end)
                .map_err(|_| ObjectError::Io)
        })
    }
    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_program_valid(offset, bytes.len()) {
            return Err(ObjectError::Denied);
        }
        critical_section::with(|_| {
            self.0
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_write(offset, bytes)
                .map_err(|_| ObjectError::Io)
        })
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}


pub struct LinkOnlyMigration<'a>(MigrationBanks<UnequalBanks<ManagedFlash<'a>, 32768>, 32768>);
impl Banks for LinkOnlyMigration<'_> {
    fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0.read(bank, offset, out)
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        self.0.erase(bank)
    }
    fn program(&mut self, bank: usize, offset: usize, bytes: &[u8]) -> Result<(), ObjectError> {
        self.0.program(bank, offset, bytes)
    }
}


pub fn link_only_preflight<'a>(
    flash: &'a mut HardwareFlash<'static, Blocking>,
    frozen: &FrozenManagedJournal,
) -> Result<LinkOnlyMigration<'a>, ObjectError> {
    checked_journal_migration(
        ManagedFlash(RefCell::new(flash)),
        [
            FixedPageRegion::new(0x10000, 0x10000, 1),
            FixedPageRegion::new(0x20000, 0x20000, 1),
        ],
        frozen,
    )
    .map(LinkOnlyMigration)
}




pub fn link_only_migrate_with_apps<E, C, R>(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
    entropy: E,
    clock: C,
    rsa: R,
    setup: crate::composite_shared::InitialSetup<'_>,
) -> Result<(), ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource + Clone,
    C: manekey::authorization::AuthorizationClock + Clone,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    use manekey::application::{
        ApplicationId, ObjectId,
        object_pages::copy_managed_journal,
        snapshot::{
            ObjectSnapshot,
            multiplex::{Multiplex, Slot},
            wrapped::compact::Compact,
        },
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;

    let mut snapshot = link_only_capture_owned(flash)?;
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    let piv_root = crate::composite_shared::piv_root(device_root)?;
    let pgp_root = crate::composite_shared::pgp_root(device_root)?;
    {
        let banks = link_only_preflight(flash, &snapshot)?;
        let store =
            Compact::<_, _, 32768>::new(banks, SoftwareKey::new(&wrapping_key), *b"F4MUX001");
        let mut mux = Multiplex::<_, 32768>::open(store)?;
        let batch = mux.begin_batch()?;
        {
            let mut objects = ObjectSnapshot::<_, 12288>::open(
                batch.client(Slot::ManagedKeys)?,
                ApplicationId::Fido,
            )?;
            objects.begin_transaction(ApplicationId::Fido)?;
            let pages = JournalPages::new(objects, ApplicationId::Fido, ObjectId(0x100))?;
            let pages = copy_managed_journal::<_, _, { manekey::ctaphid::storage::MAX_RECORDS }>(
                &mut snapshot,
                pages,
                *b"F4-FIDO1",
            )?;
            pages
                .into_backend()
                .finish_transaction(ApplicationId::Fido, true)?;
        }
        crate::composite_shared::initialize_and_commit::<_, _, _, _, 32768, 8192>(
            batch, piv_root, pgp_root, entropy, clock, rsa, setup,
        )?;
    }
    verify_migrated_pages(flash, &mut snapshot, &wrapping_key, true, false)
}






#[cfg(feature = "composite-batch-maintenance")]
pub fn link_only_migrate_request<E, C, R, M>(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
) -> Result<(), ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource + Clone,
    C: manekey::authorization::AuthorizationClock + Clone,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    use manekey::application::{
        ApplicationId, ObjectId,
        object_pages::copy_managed_journal,
        snapshot::{
            ObjectSnapshot,
            multiplex::{Multiplex, Slot},
            wrapped::compact::Compact,
        },
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;

    if !queue.is_live(request.owner, request.ticket) {
        return Err(ObjectError::Denied);
    }
    let mut snapshot = link_only_capture_owned(flash)?;
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    let piv_root = crate::composite_shared::piv_root(device_root)?;
    let pgp_root = crate::composite_shared::pgp_root(device_root)?;
    {
        let banks = link_only_preflight(flash, &snapshot)?;
        let store =
            Compact::<_, _, 32768>::new(banks, SoftwareKey::new(&wrapping_key), *b"F4MUX001");
        let mut mux = Multiplex::<_, 32768>::open(store)?;
        let batch = mux.begin_batch()?;
        {
            let mut objects = ObjectSnapshot::<_, 12288>::open(
                batch.client(Slot::ManagedKeys)?,
                ApplicationId::Fido,
            )?;
            objects.begin_transaction(ApplicationId::Fido)?;
            let pages = JournalPages::new(objects, ApplicationId::Fido, ObjectId(0x100))?;
            let pages = copy_managed_journal::<_, _, { manekey::ctaphid::storage::MAX_RECORDS }>(
                &mut snapshot,
                pages,
                *b"F4-FIDO1",
            )?;
            pages
                .into_backend()
                .finish_transaction(ApplicationId::Fido, true)?;
        }
        crate::composite_shared::initialize_request_and_commit::<_, _, _, _, _, 32768, 8192>(
            queue,
            request,
            batch,
            piv_root,
            pgp_root,
            entropy,
            clock,
            rsa,
            piv_session,
            piv_grant,
            pgp_session,
            pgp_grant,
        )?;
    }
    verify_migrated_pages(flash, &mut snapshot, &wrapping_key, true, false)
}




#[cfg(all(
    feature = "composite-batch-maintenance",
    feature = "composite-migration-app-link"
))]
pub fn migrate_request_and_cutover<E, C, R, M>(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
) -> Result<(), ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource + Clone,
    C: manekey::authorization::AuthorizationClock + Clone,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    crate::composite_shared::migrate_request_and_cutover(
        &ManagedFlash(RefCell::new(flash)),
        device_root,
        queue,
        request,
        entropy,
        clock,
        rsa,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
    )
}



pub fn link_only_migrate_and_verify(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
) -> Result<(), ObjectError> {
    use manekey::application::{
        ApplicationId, ObjectId,
        object_pages::copy_managed_journal,
        snapshot::{
            ObjectSnapshot,
            multiplex::{Multiplex, Slot},
            wrapped::compact::Compact,
        },
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;

    let mut snapshot = link_only_capture_owned(flash)?;
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    {
        let banks = link_only_preflight(flash, &snapshot)?;
        let store =
            Compact::<_, _, 32768>::new(banks, SoftwareKey::new(&wrapping_key), *b"F4MUX001");
        let mux = Multiplex::<_, 32768>::open(store)?;
        let mut objects =
            ObjectSnapshot::<_, 12288>::open(mux.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
        objects.begin_transaction(ApplicationId::Fido)?;
        let pages = JournalPages::new(objects, ApplicationId::Fido, ObjectId(0x100))?;
        let pages = copy_managed_journal::<_, _, { manekey::ctaphid::storage::MAX_RECORDS }>(
            &mut snapshot,
            pages,
            *b"F4-FIDO1",
        )?;
        pages
            .into_backend()
            .finish_transaction(ApplicationId::Fido, true)?;
    }
    verify_migrated_pages(flash, &mut snapshot, &wrapping_key, false, false)
}





pub fn link_only_verify_after_restart(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
) -> Result<(), ObjectError> {
    let mut snapshot = link_only_capture_owned(flash)?;
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    verify_migrated_pages(flash, &mut snapshot, &wrapping_key, true, true)
}






#[cfg(feature = "composite-migration-app-link")]
pub fn link_only_cutover_after_restart(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
) -> Result<(), ObjectError> {
    let snapshot = link_only_capture_owned(flash)?;
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    crate::composite_shared::link_only_cutover(
        &ManagedFlash(RefCell::new(flash)),
        &snapshot,
        &wrapping_key,
        *b"F4MUX001",
    )
}



#[cfg(feature = "f411-migration-cutover-on-boot")]
pub fn cutover_on_boot(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
) -> Result<(), ObjectError> {
    let key = crate::composite_shared::media_key(device_root)?;
    crate::composite_shared::qualify_existing_banks(
        &ManagedFlash(RefCell::new(&mut *flash)),
        &key,
        *b"F4MUX001",
    )
}



#[cfg(feature = "composite-migration-app-link")]
pub fn link_only_inspect_after_failed_cutover(
    flash: &mut HardwareFlash<'static, Blocking>,
    device_root: &[u8; 32],
) -> Result<usize, ObjectError> {
    let wrapping_key = crate::composite_shared::media_key(device_root)?;
    crate::composite_shared::link_only_inspect_recovery::<
        _,
        { manekey::ctaphid::storage::MAX_RECORDS },
    >(
        &ManagedFlash(RefCell::new(flash)),
        &wrapping_key,
        *b"F4MUX001",
        *b"F4-FIDO1",
    )
}

fn verify_migrated_pages(
    flash: &mut HardwareFlash<'static, Blocking>,
    snapshot: &mut FrozenManagedJournal,
    wrapping_key: &[u8; 32],
    require_apps: bool,
    active_only: bool,
) -> Result<(), ObjectError> {
    use manekey::application::{
        ApplicationId, ObjectId,
        object_pages::{MigrationReadOnly, verify_captured_journal},
        snapshot::{
            ObjectSnapshot,
            multiplex::{Multiplex, Slot},
            wrapped::compact::Compact,
        },
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;
    let banks = UnequalBanks::<_, 32768>::new(
        ManagedFlash(RefCell::new(flash)),
        [
            FixedPageRegion::new(0x10000, 0x10000, 1),
            FixedPageRegion::new(0x20000, 0x20000, 1),
        ],
    )?;
    let banks = MigrationReadOnly::<_, 32768>::checked_new(banks, snapshot)?;
    let store = Compact::<_, _, 32768>::new(banks, SoftwareKey::new(wrapping_key), *b"F4MUX001");
    let mux = Multiplex::<_, 32768>::open(store)?;
    if require_apps {
        crate::composite_shared::verify_initialized_metadata::<_, 32768, 8192>(&mux)?;
    }
    let objects =
        ObjectSnapshot::<_, 12288>::open(mux.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
    let mut pages = JournalPages::new(objects, ApplicationId::Fido, ObjectId(0x100))?;
    verify_captured_journal(snapshot, &mut pages, active_only)
}
