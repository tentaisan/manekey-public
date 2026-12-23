

// This file is also compiled under platform-support's host-test feature set.
#![allow(unexpected_cfgs)]
extern crate alloc;

use manekey::{
    application::{
        ApplicationId, ObjectBackend, ObjectError,
        snapshot::{
            ObjectSnapshot, SnapshotStorage,
            multiplex::{Multiplex, Slot},
        },
    },
    authorization::{AuthorizationClock, AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};
use zeroize::Zeroizing;

#[cfg(any(
    feature = "f411-erased-snapshot-core",
    feature = "f411-owner-wide-host-test"
))]
pub struct ErasedSnapshot<'a>(alloc::boxed::Box<dyn SnapshotStorage + 'a>);

#[cfg(any(
    feature = "f411-erased-snapshot-core",
    feature = "f411-owner-wide-host-test"
))]
impl<'a> ErasedSnapshot<'a> {
    pub fn try_new(storage: impl SnapshotStorage + 'a) -> Result<Self, ObjectError> {
        // The global allocator returns either null or an allocation for this layout.
        unsafe { Self::try_new_with(storage, |layout| alloc::alloc::alloc(layout)) }
    }



    unsafe fn try_new_with<T: SnapshotStorage + 'a>(
        storage: T,
        allocate: impl FnOnce(core::alloc::Layout) -> *mut u8,
    ) -> Result<Self, ObjectError> {
        let layout = core::alloc::Layout::new::<T>();
        let ptr = if layout.size() == 0 {
            core::ptr::NonNull::<T>::dangling().as_ptr()
        } else {
            let ptr = allocate(layout).cast::<T>();
            if ptr.is_null() {
                return Err(ObjectError::Full);
            }
            ptr
        };
        // The allocation uses the global allocator and has T's layout; ownership
        // transfers to Box only after T has been initialized.
        unsafe {
            ptr.write(storage);
            Ok(Self(alloc::boxed::Box::from_raw(ptr)))
        }
    }
}

#[cfg(any(
    feature = "f411-erased-snapshot-core",
    feature = "f411-owner-wide-host-test"
))]
impl SnapshotStorage for ErasedSnapshot<'_> {
    fn prepare_publish(&mut self) -> Result<(), ObjectError> {
        self.0.prepare_publish()
    }
    fn cancel_publish(&mut self) {
        self.0.cancel_publish()
    }
    fn load_size_hint(&self) -> Option<usize> {
        self.0.load_size_hint()
    }
    fn prepare_load_size_hint(&mut self) -> Option<usize> {
        self.0.prepare_load_size_hint()
    }
    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        self.0.load(output)
    }
    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        self.0.publish(snapshot)
    }
}

#[cfg(any(
    feature = "f411-erased-snapshot-core",
    feature = "f411-owner-wide-host-test"
))]
fn shared_storage<'a>(
    storage: impl SnapshotStorage + 'a,
) -> Result<ErasedSnapshot<'a>, ObjectError> {
    ErasedSnapshot::try_new(storage)
}
#[cfg(not(any(
    feature = "f411-erased-snapshot-core",
    feature = "f411-owner-wide-host-test"
)))]
fn shared_storage<S: SnapshotStorage>(storage: S) -> Result<S, ObjectError> {
    Ok(storage)
}















































































#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "u575-heap-rsa-test"
))]
mod cutover_pages {
    // This file is also compiled as a host fixture under platform-support.
    #[cfg(any(
        feature = "mpu-composite-compact-journal-probe",
        feature = "f411-migration-separate",
        feature = "compact-journal-experimental"
    ))]
    pub type Pages<B> = manekey::application::object_pages::CompactObjectPages<B>;
    #[cfg(not(any(
        feature = "mpu-composite-compact-journal-probe",
        feature = "f411-migration-separate",
        feature = "compact-journal-experimental"
    )))]
    pub type Pages<B> = manekey::application::object_pages::ObjectPages<B>;
}
#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "u575-heap-rsa-test"
))]
use cutover_pages::Pages as CutoverPages;

#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "mpu-composite-cooperative-link-probe",
    feature = "u575-heap-rsa-test"
))]
struct BorrowedFlash<'a, F>(&'a F);
#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "mpu-composite-cooperative-link-probe",
    feature = "u575-heap-rsa-test"
))]
impl<F: manekey_platform_support::object_media::Flash> manekey_platform_support::object_media::Flash
    for BorrowedFlash<'_, F>
{
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        self.0.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0.read(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        self.0.erase(start, end)
    }
    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        self.0.program(offset, bytes)
    }
    fn replace(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        self.0.replace(offset, bytes)
    }
}

fn derive(root: &[u8; 32], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
    let mut out = Zeroizing::new([0; 32]);
    manekey::crypto_service::kdf::hkdf_sha256(root, salt, info, &mut *out)
        .map_err(|_| ObjectError::Io)?;
    Ok(out)
}

pub fn media_key(root: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
    derive(
        root,
        b"ManeKey F411 composite media",
        b"F411 shared snapshot wrap v1",
    )
}

pub fn piv_root(root: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
    derive(root, b"ManeKey F411 PIV", b"F411 PIV root v1")
}

pub fn pgp_root(root: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
    derive(root, b"ManeKey F411 OpenPGP", b"F411 OpenPGP root v1")
}



#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "mpu-composite-cooperative-link-probe",
    feature = "u575-heap-rsa-test"
))]
pub fn qualify_existing_banks<F: manekey_platform_support::object_media::Flash>(
    flash: &F,
    wrapping_key: &[u8; 32],
    context: [u8; 8],
) -> Result<(), ObjectError> {
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::{
        authenticated_banks, unequal_banks::UnequalBanks,
    };

    let regions = [
        FixedPageRegion::new(0x10000, 0x10000, 1),
        FixedPageRegion::new(0x20000, 0x20000, 1),
    ];
    authenticated_banks::qualify::<_, 32768>(
        |visible| {
            let banks = UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?;
            banks.verify_erased_tail(visible, 32768)?;
            Ok(banks)
        },
        wrapping_key,
        context,
    )
}






#[cfg(all(
    feature = "composite-blank-3ap",
    feature = "composite-batch-maintenance",
    any(
        feature = "composite-migration-app-link",
        feature = "u575-heap-rsa-test"
    )
))]
#[inline(never)]
pub fn verify_blank_3ap_media<F: manekey_platform_support::object_media::Flash>(
    flash: &F,
) -> Result<(), ObjectError> {
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::unequal_banks::checked_blank_banks;
    checked_blank_banks::<_, 4096>(
        BorrowedFlash(flash),
        [
            FixedPageRegion::new(0x4000, 0x4000, 1),
            FixedPageRegion::new(0x8000, 0x4000, 1),
        ],
    )?;
    // Only the full physical-sector blank check is used here; using the same
    // logical view size avoids duplicating the checker for the larger banks.
    checked_blank_banks::<_, 4096>(
        BorrowedFlash(flash),
        [
            FixedPageRegion::new(0x10000, 0x10000, 1),
            FixedPageRegion::new(0x20000, 0x20000, 1),
        ],
    )?;
    Ok(())
}

#[cfg(all(
    feature = "composite-blank-3ap",
    feature = "composite-batch-maintenance",
    any(
        feature = "composite-migration-app-link",
        feature = "u575-heap-rsa-test"
    )
))]
pub fn initialize_blank_request<F, E, C, R, M>(
    flash: &F,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    F: manekey_platform_support::object_media::Flash,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    use manekey::application::{
        ObjectId,
        pages::{FLASH_SECTOR_SIZE, StorageBackend, StorageError},
        snapshot::wrapped::compact::Compact,
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::unequal_banks::checked_blank_banks;

    struct CredentialProbe<'a, F>(&'a F);
    impl<F: manekey_platform_support::object_media::Flash> StorageBackend for CredentialProbe<'_, F> {
        fn read_page(
            &mut self,
            page: usize,
            out: &mut [u8; FLASH_SECTOR_SIZE],
        ) -> Result<(), StorageError> {
            let offset = *[0x4000, 0x8000].get(page).ok_or(StorageError::ReadFailed)?;
            self.0
                .read(offset, out)
                .map_err(|_| StorageError::ReadFailed)
        }
        fn write_page(
            &mut self,
            _: usize,
            _: &[u8; FLASH_SECTOR_SIZE],
        ) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
        fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
        fn clear_pages(&mut self) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
    }




    if !queue.is_live(request.owner, request.ticket) {
        return Err(ObjectError::Denied);
    }



    verify_blank_3ap_media(flash)?;
    let key = media_key(device_root)?;
    let regions = [
        FixedPageRegion::new(0x10000, 0x10000, 1),
        FixedPageRegion::new(0x20000, 0x20000, 1),
    ];



    let banks = checked_blank_banks::<_, 32768>(BorrowedFlash(flash), regions)?;
    let mut mux = Multiplex::<_, 32768>::open(shared_storage(Compact::<_, _, 32768>::new(
        banks,
        SoftwareKey::new(&key),
        *b"F4MUX001",
    ))?)?;



    let batch = mux.begin_batch()?;



    manekey_platform_support::composite::snapshot::initialize_blank_3ap_request_and_commit::<
        _,
        _,
        _,
        _,
        _,
        _,
        32768,
        8192,
        2,
    >(
        queue,
        request,
        batch,
        &mut CredentialProbe(flash),
        *b"F4-FIDO1",
        ObjectId(0x100),
        piv_root(device_root)?,
        pgp_root(device_root)?,
        entropy,
        clock,
        rsa,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
    )?;



    queue
        .commit_if_live(request.owner, request.ticket, || {
            let mut payload = Zeroizing::new(alloc::vec::Vec::new());
            payload
                .try_reserve_exact(8192)
                .map_err(|_| ObjectError::Io)?;
            payload.resize(8192, 0);
            let mut piv = mux.client(Slot::Piv)?;
            let len = piv.load(&mut payload)?.ok_or(ObjectError::Missing)?;
            piv.publish(&payload[..len])
        })
        .ok_or(ObjectError::Denied)??;



    drop(mux);
    qualify_existing_banks(flash, &key, *b"F4MUX001")
}




#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "u575-heap-rsa-test"
))]
pub fn link_only_cutover<F: manekey_platform_support::object_media::Flash>(
    flash: &F,
    snapshot: &manekey::application::object_pages::FrozenManagedJournal,
    wrapping_key: &[u8; 32],
    context: [u8; 8],
) -> Result<(), ObjectError> {
    use manekey::application::{
        object_pages::{MigrationReadOnly, verify_captured_journal},
        snapshot::wrapped::{Banks, compact::Compact},
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::unequal_banks::UnequalBanks;
    let regions = [
        FixedPageRegion::new(0x10000, 0x10000, 1),
        FixedPageRegion::new(0x20000, 0x20000, 1),
    ];
    {
        let banks = UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?;
        let banks = MigrationReadOnly::<_, 32768>::checked_new(banks, snapshot)?;
        let mux = Multiplex::<_, 32768>::open(shared_storage(Compact::<_, _, 32768>::new(
            banks,
            SoftwareKey::new(wrapping_key),
            context,
        ))?)?;
        verify_initialized_metadata::<_, 32768, 8192>(&mux)?;
        let objects =
            ObjectSnapshot::<_, 12288>::open(mux.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
        let mut pages = CutoverPages::new(
            objects,
            ApplicationId::Fido,
            manekey::application::ObjectId(0x100),
        )?;
        verify_captured_journal(snapshot, &mut pages, true)?;
    }
    let mut banks = UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?;
    // Erasing a physical sector also destroys its tail outside the logical bank.
    // Recheck both tails after validation, while the caller retains exclusivity.
    banks.verify_erased_tail(
        snapshot.active_page(),
        manekey::application::pages::FLASH_SECTOR_SIZE,
    )?;
    banks.verify_erased_tail(snapshot.active_page() ^ 1, 32768)?;
    // Revalidate the legacy page immediately before erase; exclusivity is still
    // required because a read check cannot prevent a subsequent write.
    let _ = MigrationReadOnly::<_, 32768>::checked_new(
        UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?,
        snapshot,
    )?;
    let candidate_storage = shared_storage(Compact::<_, _, 32768>::new(
        UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?,
        SoftwareKey::new(wrapping_key),
        context,
    ))?;
    banks.erase(snapshot.active_page())?;
    banks.verify_erased_tail(snapshot.active_page(), 0)?;
    let mux = Multiplex::<_, 32768>::open(candidate_storage)?;
    verify_initialized_metadata::<_, 32768, 8192>(&mux)?;
    let objects =
        ObjectSnapshot::<_, 12288>::open(mux.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
    let mut pages = CutoverPages::new(
        objects,
        ApplicationId::Fido,
        manekey::application::ObjectId(0x100),
    )?;
    verify_captured_journal(snapshot, &mut pages, true)?;
    drop(pages);
    // Publish the existing PIV snapshot unchanged to populate the erased bank.
    // Compact writes the inactive bank first, preserving the verified candidate
    // if publication is interrupted.
    let mut payload = Zeroizing::new(alloc::vec::Vec::new());
    payload
        .try_reserve_exact(8192)
        .map_err(|_| ObjectError::Io)?;
    payload.resize(8192, 0);
    let mut piv = mux.client(Slot::Piv)?;
    let len = piv.load(&mut payload)?.ok_or(ObjectError::Missing)?;
    piv.publish(&payload[..len])?;
    drop(piv);
    drop(mux);
    qualify_existing_banks(flash, wrapping_key, context)?;
    let banks = UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?;
    let mux = Multiplex::<_, 32768>::open(shared_storage(Compact::<_, _, 32768>::new(
        banks,
        SoftwareKey::new(wrapping_key),
        context,
    ))?)?;
    verify_initialized_metadata::<_, 32768, 8192>(&mux)?;
    let objects =
        ObjectSnapshot::<_, 12288>::open(mux.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
    let mut pages = CutoverPages::new(
        objects,
        ApplicationId::Fido,
        manekey::application::ObjectId(0x100),
    )?;
    verify_captured_journal(snapshot, &mut pages, true)
}




#[cfg(all(
    feature = "composite-batch-maintenance",
    any(
        feature = "composite-migration-app-link",
        feature = "u575-heap-rsa-test"
    )
))]
pub fn migrate_request_and_cutover<F, E, C, R, M>(
    flash: &F,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    F: manekey_platform_support::object_media::Flash,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    migrate_request_and_cutover_inner(
        flash,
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
        false,
    )
}


#[cfg(all(
    feature = "composite-batch-maintenance",
    any(
        feature = "composite-migration-app-link",
        feature = "u575-heap-rsa-test"
    )
))]
pub fn migrate_ecc_request_and_cutover<F, E, C, M>(
    flash: &F,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    F: manekey_platform_support::object_media::Flash,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    migrate_request_and_cutover_inner(
        flash,
        device_root,
        queue,
        request,
        entropy,
        clock,
        manekey::crypto_service::rsa::NoRsa,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
        true,
    )
}

#[cfg(all(
    feature = "composite-batch-maintenance",
    any(
        feature = "composite-migration-app-link",
        feature = "u575-heap-rsa-test"
    )
))]
fn migrate_request_and_cutover_inner<F, E, C, R, M>(
    flash: &F,
    device_root: &[u8; 32],
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    ecc: bool,
) -> Result<(), ObjectError>
where
    F: manekey_platform_support::object_media::Flash,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    use manekey::application::{
        ObjectId,
        object_pages::{FrozenManagedJournal, copy_managed_journal},
        pages::{FLASH_SECTOR_SIZE, StorageBackend, StorageError},
        snapshot::wrapped::{Banks, compact::Compact},
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::unequal_banks::checked_journal_migration;

    struct Legacy<'a, F>(&'a F);
    struct TargetFirst<B> {
        banks: B,
        swap: bool,
    }
    impl<B: Banks> Banks for TargetFirst<B> {
        fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
            if bank >= 2 {
                return Err(ObjectError::Denied);
            }
            self.banks.read(bank ^ usize::from(self.swap), offset, out)
        }
        fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
            if bank >= 2 {
                return Err(ObjectError::Denied);
            }
            self.banks.erase(bank ^ usize::from(self.swap))
        }
        fn program(&mut self, bank: usize, offset: usize, bytes: &[u8]) -> Result<(), ObjectError> {
            if bank >= 2 {
                return Err(ObjectError::Denied);
            }
            self.banks
                .program(bank ^ usize::from(self.swap), offset, bytes)
        }
    }
    impl<F: manekey_platform_support::object_media::Flash> StorageBackend for Legacy<'_, F> {
        fn read_page(
            &mut self,
            page: usize,
            out: &mut [u8; FLASH_SECTOR_SIZE],
        ) -> Result<(), StorageError> {
            let offset = *[0x10000, 0x20000]
                .get(page)
                .ok_or(StorageError::ReadFailed)?;
            self.0
                .read(offset, out)
                .map_err(|_| StorageError::ReadFailed)
        }
        fn write_page(
            &mut self,
            _: usize,
            _: &[u8; FLASH_SECTOR_SIZE],
        ) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
        fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
        fn clear_pages(&mut self) -> Result<(), StorageError> {
            Err(StorageError::WriteFailed)
        }
    }
    if !queue.is_live(request.owner, request.ticket) {
        return Err(ObjectError::Denied);
    }
    let mut frozen = FrozenManagedJournal::capture::<_, { manekey::ctaphid::storage::MAX_RECORDS }>(
        Legacy(flash),
        *b"F4-FIDO1",
    )?;
    let wrapping_key = media_key(device_root)?;
    let regions = [
        FixedPageRegion::new(0x10000, 0x10000, 1),
        FixedPageRegion::new(0x20000, 0x20000, 1),
    ];
    {
        let banks = checked_journal_migration::<_, 32768>(BorrowedFlash(flash), regions, &frozen)?;
        let banks = TargetFirst {
            banks,
            swap: frozen.active_page() == 0,
        };
        let mut mux = Multiplex::<_, 32768>::open(shared_storage(Compact::<_, _, 32768>::new(
            banks,
            SoftwareKey::new(&wrapping_key),
            *b"F4MUX001",
        ))?)?;
        let batch = mux.begin_batch()?;
        {
            let mut objects = ObjectSnapshot::<_, 12288>::open(
                batch.client(Slot::ManagedKeys)?,
                ApplicationId::Fido,
            )?;
            objects.begin_transaction(ApplicationId::Fido)?;
            let pages = CutoverPages::new(objects, ApplicationId::Fido, ObjectId(0x100))?;
            let pages = copy_managed_journal::<_, _, { manekey::ctaphid::storage::MAX_RECORDS }>(
                &mut frozen,
                pages,
                *b"F4-FIDO1",
            )?;
            pages
                .into_backend()
                .finish_transaction(ApplicationId::Fido, true)?;
        }
        if ecc {
            manekey_platform_support::composite::snapshot::initialize_ecc_request_and_commit::<
                _,
                _,
                _,
                _,
                32768,
                8192,
            >(
                queue,
                request,
                batch,
                piv_root(device_root)?,
                pgp_root(device_root)?,
                entropy,
                clock,
                piv_session,
                piv_grant,
                pgp_session,
                pgp_grant,
            )?;
        } else {
            initialize_request_and_commit::<_, _, _, _, _, 32768, 8192>(
                queue,
                request,
                batch,
                piv_root(device_root)?,
                pgp_root(device_root)?,
                entropy,
                clock,
                rsa,
                piv_session,
                piv_grant,
                pgp_session,
                pgp_grant,
            )?;
        }
    }
    queue
        .commit_if_live(request.owner, request.ticket, || {
            link_only_cutover(flash, &frozen, &wrapping_key, *b"F4MUX001")
        })
        .ok_or(ObjectError::Denied)?
}



#[cfg(any(
    feature = "composite-migration-app-link",
    feature = "u575-heap-rsa-test"
))]
pub fn link_only_inspect_recovery<
    F: manekey_platform_support::object_media::Flash,
    const C: usize,
>(
    flash: &F,
    wrapping_key: &[u8; 32],
    context: [u8; 8],
    journal_owner: [u8; 8],
) -> Result<usize, ObjectError> {
    use manekey::application::{
        key_storage::{ManagedKeyError, flash::FlashKeyStorage},
        snapshot::wrapped::{Banks, compact::Compact},
    };
    use manekey::crypto_service::key_wrap::SoftwareKey;
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::unequal_banks::UnequalBanks;

    struct Single<B> {
        banks: B,
        visible: usize,
    }
    impl<B: Banks> Banks for Single<B> {
        fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
            if bank >= 2 || offset.checked_add(out.len()).is_none_or(|end| end > 32768) {
                return Err(ObjectError::Denied);
            }
            if bank == self.visible {
                self.banks.read(bank, offset, out)
            } else {
                out.fill(0xff);
                Ok(())
            }
        }
        fn erase(&mut self, _: usize) -> Result<(), ObjectError> {
            Err(ObjectError::Denied)
        }
        fn program(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), ObjectError> {
            Err(ObjectError::Denied)
        }
    }
    let regions = [
        FixedPageRegion::new(0x10000, 0x10000, 1),
        FixedPageRegion::new(0x20000, 0x20000, 1),
    ];
    let mut selected = None;
    for visible in 0..2 {
        let result =
            (|| {
                let banks = UnequalBanks::<_, 32768>::new(BorrowedFlash(flash), regions)?;
                let banks = Single { banks, visible };
                let mux = Multiplex::<_, 32768>::open(shared_storage(
                    Compact::<_, _, 32768>::new(banks, SoftwareKey::new(wrapping_key), context),
                )?)?;
                verify_initialized_metadata::<_, 32768, 8192>(&mux)?;
                let objects = ObjectSnapshot::<_, 12288>::open(
                    mux.client(Slot::ManagedKeys)?,
                    ApplicationId::Fido,
                )?;
                let pages = CutoverPages::new(
                    objects,
                    ApplicationId::Fido,
                    manekey::application::ObjectId(0x100),
                )?;
                let _root = FlashKeyStorage::<_, C>::read_existing_root(pages, journal_owner)
                    .map_err(|error| {
                        if error == ManagedKeyError::Hardware {
                            ObjectError::Io
                        } else {
                            ObjectError::Corrupt
                        }
                    })?;
                Ok(())
            })();
        match result {
            Ok(()) if selected.is_none() => selected = Some(visible),
            Ok(()) => return Err(ObjectError::Corrupt),
            Err(ObjectError::Corrupt | ObjectError::Missing) => {}
            Err(error) => return Err(error),
        }
    }
    selected.ok_or(ObjectError::Corrupt)
}


pub fn openpgp_generation_timeout(command: &[u8]) -> Option<u32> {
    manekey::openpgp::is_key_generation_apdu(command).then_some(600_000)
}

#[cfg(any(
    feature = "mpu-composite-cooperative-rsa-link-probe",
    feature = "mpu-composite-restartable-rsa-link-probe"
))]
pub fn cooperative_generation_timeout(command: &[u8]) -> Option<u32> {
    if manekey::piv::is_rsa_key_generation_apdu(command) {
        Some(600_000)
    } else {
        openpgp_generation_timeout(command)
    }
}

pub const fn mailbox_accepts_apdu(
    fido_busy: bool,
    frontend_poisoned: bool,
    worker_poisoned: bool,
    pump_failed: bool,
) -> bool {
    !fido_busy && !frontend_poisoned && !worker_poisoned && !pump_failed
}


pub const fn rtos_application_svc(number: u8) -> Option<u8> {
    if number >= 128 && number <= 142 {
        Some(number - 128)
    } else {
        None
    }
}



#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtosSvcCaller {
    Boot,
    Frontend,
    Worker,
    SystemCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtosSvcRoute {
    Application(u8),
    Kernel,
    Deny,
}




pub const fn rtos_svc_route(
    number: u8,
    caller: RtosSvcCaller,
    scheduler_running: bool,
    trusted_site: bool,
) -> RtosSvcRoute {
    use RtosSvcCaller::{Boot, Frontend, SystemCall, Worker};
    if let Some(operation) = rtos_application_svc(number) {
        return if matches!(caller, Frontend) && scheduler_running {
            RtosSvcRoute::Application(operation)
        } else {
            RtosSvcRoute::Deny
        };
    }
    let allowed = match (number, caller) {
        (0..=69, Frontend) => scheduler_running && trusted_site,
        (100, Boot) => !scheduler_running && trusted_site,
        (101, Frontend | Worker) => scheduler_running && trusted_site,
        (103, SystemCall) => scheduler_running && trusted_site,
        _ => false,
    };
    if allowed {
        RtosSvcRoute::Kernel
    } else {
        RtosSvcRoute::Deny
    }
}

pub use manekey::boundary::trusted_owner::{
    TrustedOwnerGate, TrustedOwnerGuard, TrustedWorkerPermit, TrustedWorkerState,
};

pub use manekey::boundary::apdu_mailbox::pump_mailbox_when_fido_idle;

#[cfg(feature = "f411-direct-ecc-3ap")]
pub use manekey_platform_support::composite::snapshot::open_existing_ecc;
pub use manekey_platform_support::composite::snapshot::{
    InitialSetup, OpenPgp, Piv, initialize_and_commit, open_existing, verify_initialized_metadata,
};
#[cfg(any(
    feature = "mpu-composite-cooperative-rsa-link-probe",
    feature = "mpu-composite-restartable-rsa-link-probe",
    feature = "composite-interrupt-usb-common-experimental",
    feature = "f411-direct-restartable-rsa-common"
))]
pub use manekey_platform_support::composite::snapshot::{PivWithRsa, open_existing_with_piv_rsa};

#[cfg(feature = "composite-batch-maintenance")]
pub use manekey_platform_support::composite::snapshot::initialize_request_and_commit;
