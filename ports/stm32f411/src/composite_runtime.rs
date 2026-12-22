
#[cfg(all(
    feature = "f411-direct-restartable-rsa-common",
    any(feature = "f411-direct-ecc-3ap", feature = "composite-interrupt-usb-common-experimental", any()                              )
))]
compile_error!("restartable RSA typecheck cannot be combined with other runtime candidates");
use crate::{entropy::ExperimentalEntropy, flash_geometry, storage::SharedFlash};





use core::cell::RefCell;
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
use manekey::application::snapshot::SnapshotStorage;
use manekey::{
    application::{
        ApplicationId, ObjectError, ObjectId,
        snapshot::{
            ObjectSnapshot,
            multiplex::{Client, Multiplex, Slot},
            wrapped::compact::Compact,
        },
    },
    authorization::AuthorizationClock,
    crypto_service::{
        entropy::{EntropyError, EntropySource, HmacDrbgEntropy},
        key_wrap::SoftwareKey,
    },
    storage_region::FixedPageRegion,
};
use manekey_platform_support::object_media::{Flash, unequal_banks::UnequalBanks};


#[cfg(any(feature = "f411-setup-worker-core", feature = "f411-migration-separate"))]
pub fn migration_presence_grant(
    session: &manekey::authorization::AuthorizationSession,
    now: u64,
) -> Result<manekey::authorization::AuthorizationGrant, ObjectError> {
    use manekey::authorization::{Operation, RequestScope, VerificationFlow, VerificationProvider, VerificationStatus};
    struct Approved;
    impl VerificationProvider for Approved {
        fn begin(&mut self, _: RequestScope) -> VerificationStatus { VerificationStatus::Verified }
        fn poll(&mut self) -> VerificationStatus { VerificationStatus::Denied }
        fn cancel(&mut self) {}
    }
    let scope = session.begin(Operation::Write, None).map_err(|_| ObjectError::Denied)?;
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, now, 60_000).map_err(|_| ObjectError::Denied)?;
    flow.poll(scope, now).map_err(|_| ObjectError::Denied)?.ok_or(ObjectError::Denied)
}

#[derive(Clone, Copy)]
pub struct SharedEntropy(pub &'static critical_section::Mutex<RefCell<ExperimentalEntropy>>);
impl EntropySource for SharedEntropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        critical_section::with(|cs| match self.0.borrow(cs).try_borrow_mut() {
            Ok(mut entropy) => entropy.fill_entropy(out),
            Err(_) => {
                out.fill(0);
                Err(EntropyError::Unavailable)
            }
        })
    }
}
#[derive(Clone, Copy)]
pub struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
pub struct ManagedMedia(pub &'static SharedFlash);


#[cfg(feature = "composite-blank-3ap")]
pub struct BlankSetupMedia<'a, F> {
    pub flash: &'static SharedFlash,
    pub inner: &'a F,
}

#[cfg(feature = "composite-blank-3ap")]
impl<F: manekey_platform_support::object_media::Flash> manekey_platform_support::object_media::Flash for BlankSetupMedia<'_, F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    fn capacity(&self) -> usize { self.inner.capacity() }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        matches!((start, end), (0x4000, 0x8000) | (0x8000, 0xc000))
            || self.inner.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if flash_geometry::blank_setup_credential_read_valid(offset, out.len()) {
            return critical_section::with(|cs| {
                self.flash.borrow(cs).try_borrow_mut().map_err(|_| ObjectError::Io)?
                    .blocking_read(offset, out).map_err(|_| ObjectError::Io)
            });
        }
        self.inner.read(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !flash_geometry::managed_erase_valid(start, end) { return Err(ObjectError::Denied); }
        self.inner.erase(start, end)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_program_valid(offset, data.len()) { return Err(ObjectError::Denied); }
        self.inner.program(offset, data)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_program_valid(offset, data.len()) { return Err(ObjectError::Denied); }
        self.inner.replace(offset, data)
    }
}


#[cfg(feature = "f411-migration-preflight-public")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_PREFLIGHT_MEDIA_DENIAL: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "f411-migration-preflight-public")]
fn record_preflight_denial(bit: u32) {
    MANEKEY_F411_PREFLIGHT_MEDIA_DENIAL.fetch_or(bit, core::sync::atomic::Ordering::Relaxed);
}
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
static FLASH_TURN: critical_section::Mutex<RefCell<Option<fn(&mut dyn FnMut()) -> bool>>> =
    critical_section::Mutex::new(RefCell::new(None));


#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
pub fn install_flash_turn(turn: fn(&mut dyn FnMut()) -> bool) {
    critical_section::with(|cs| *FLASH_TURN.borrow(cs).borrow_mut() = Some(turn));
}

#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
fn reject_physical_mutation() -> ObjectError {
    let turn = critical_section::with(|cs| *FLASH_TURN.borrow(cs).borrow());
    if let Some(turn) = turn {
        let _ = turn(&mut || ());
    }
    ObjectError::Denied
}
impl ManagedMedia {
    fn read_raw(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_read_valid(offset, out.len()) {
            #[cfg(feature = "f411-migration-preflight-public")]
            record_preflight_denial(1);
            return Err(ObjectError::Denied);
        }
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_read(offset, out)
                .map_err(|_| ObjectError::Io)
        })
    }
    fn erase_raw(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !flash_geometry::managed_erase_valid(start, end) {
            #[cfg(feature = "f411-migration-preflight-public")]
            record_preflight_denial(2);
            return Err(ObjectError::Denied);
        }
        #[cfg(feature = "f411-migration-preflight")]
        {
            #[cfg(feature = "f411-migration-preflight-public")]
            record_preflight_denial(8);
            return Err(ObjectError::Denied);
        }
        #[cfg(all(not(feature = "f411-migration-preflight"), feature = "mpu-composite-flash-turn-link-probe"))]
        return Err(reject_physical_mutation());
        #[cfg(all(not(feature = "f411-migration-preflight"), not(feature = "mpu-composite-flash-turn-link-probe")))]
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_erase(start, end)
                .map_err(|_| ObjectError::Io)
        })
    }
    fn program_raw(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_program_valid(offset, bytes.len()) {
            #[cfg(feature = "f411-migration-preflight-public")]
            record_preflight_denial(4);
            return Err(ObjectError::Denied);
        }
        #[cfg(feature = "f411-migration-preflight")]
        {
            #[cfg(feature = "f411-migration-preflight-public")]
            record_preflight_denial(16);
            return Err(ObjectError::Denied);
        }
        #[cfg(all(not(feature = "f411-migration-preflight"), feature = "mpu-composite-flash-turn-link-probe"))]
        return Err(reject_physical_mutation());
        #[cfg(all(not(feature = "f411-migration-preflight"), not(feature = "mpu-composite-flash-turn-link-probe")))]
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_write(offset, bytes)
                .map_err(|_| ObjectError::Io)
        })
    }
}
impl Flash for ManagedMedia {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 0x4000;
    fn capacity(&self) -> usize {
        0x80000
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        flash_geometry::managed_erase_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _reservation =
            crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?;
        self.read_raw(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _reservation =
            crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?;
        self.erase_raw(start, end)
    }
    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _reservation =
            crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?;
        self.program_raw(offset, bytes)
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}



#[cfg(feature = "f411-migration-separate")]
pub fn standalone_migration_media(
    flash: &'static SharedFlash,
) -> crate::turn_flash::TurnFlash<ManagedMedia, fn(&mut dyn FnMut()) -> bool> {
    fn turn(action: &mut dyn FnMut()) -> bool { action(); true }
    crate::turn_flash::TurnFlash::new(ManagedMedia(flash), turn, flash_geometry::managed_program_valid)
}
#[cfg(all(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"), not(any()                              )))]
pub struct ReservedRaw(ManagedMedia);
#[cfg(all(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"), not(any()                              )))]
impl Flash for ReservedRaw {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 0x4000;
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        self.0.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0.read_raw(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !flash_geometry::managed_erase_valid(start, end) { return Err(ObjectError::Denied); }


        #[cfg(all(any(feature = "f411-composite-physical-provider", feature = "f411-blank-fresh-root-core"), not(any()                                      )))]
        return critical_section::with(|cs| {
            self.0.0.borrow(cs).try_borrow_mut().map_err(|_| ObjectError::Io)?
                .blocking_erase(start, end).map_err(|_| ObjectError::Io)
        });
        #[cfg(not(any(feature = "f411-composite-physical-provider", feature = "f411-blank-fresh-root-core")))]
        Err(ObjectError::Denied)
    }
    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_program_valid(offset, bytes.len()) { return Err(ObjectError::Denied); }


        #[cfg(all(any(feature = "f411-composite-physical-provider", feature = "f411-blank-fresh-root-core"), not(any()                                      )))]
        return critical_section::with(|cs| {
            self.0.0.borrow(cs).try_borrow_mut().map_err(|_| ObjectError::Io)?
                .blocking_write(offset, bytes).map_err(|_| ObjectError::Io)
        });
        #[cfg(not(any(feature = "f411-composite-physical-provider", feature = "f411-blank-fresh-root-core")))]
        Err(ObjectError::Denied)
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}











































#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"))]
pub type ReservedMedia = crate::turn_flash::TurnFlash<ReservedRaw, fn(&mut dyn FnMut()) -> bool>;



#[cfg(all(feature = "f411-setup-worker-core", feature = "f411-composite-physical-provider"))]
pub fn with_migration_media<R>(
    flash: &'static SharedFlash,
    f: impl FnOnce(&ReservedMedia) -> Result<R, ObjectError>,
) -> Result<R, ObjectError> {
    let _reservation = crate::flash_reservation::ControllerReservation::acquire()
        .map_err(|_| ObjectError::Io)?;
    fn setup_turn(action: &mut dyn FnMut()) -> bool { action(); true }
    let media = ReservedMedia::new(ReservedRaw(ManagedMedia(flash)), setup_turn, flash_geometry::managed_program_valid);
    f(&media)
}


#[cfg(feature = "f411-blank-fresh-root-core")]
pub fn verify_blank_fresh(flash: &'static SharedFlash, root_missing: bool) -> Result<(), ObjectError> {
    let _reservation = crate::flash_reservation::FlashReservation::acquire().map_err(|_| ObjectError::Io)?;
    if root_missing {
        crate::device_root_flash::verify_blank_sector(flash).map_err(|_| ObjectError::Denied)?;
    }
    fn setup_turn(action: &mut dyn FnMut()) -> bool { action(); true }
    let inner = ReservedMedia::new(ReservedRaw(ManagedMedia(flash)), setup_turn, flash_geometry::managed_program_valid);
    crate::composite_shared::verify_blank_3ap_media(&BlankSetupMedia { flash, inner: &inner })
}

#[cfg(feature = "f411-blank-fresh-root-core")]


pub fn initialize_blank_fresh<E, C, R, M>(
    flash: &'static SharedFlash,
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    mut entropy: E,
    clock: C,
    rsa: R,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
) -> Result<(), ObjectError>
where
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{


    let reservation = crate::flash_reservation::FlashReservation::acquire().map_err(|_| ObjectError::Io)?;
    fn setup_turn(action: &mut dyn FnMut()) -> bool { action(); true }
    let inner = ReservedMedia::new(ReservedRaw(ManagedMedia(flash)), setup_turn, flash_geometry::managed_program_valid);
    let media = BlankSetupMedia { flash, inner: &inner };


    crate::composite_shared::verify_blank_3ap_media(&media)?;


    let root = queue.commit_if_live(request.owner, request.ticket, || {
        crate::device_root_flash::open_or_create_reserved(flash, &mut entropy, &reservation)
    }).ok_or(ObjectError::Denied)?.map_err(|_| ObjectError::Io)?;


    crate::composite_shared::initialize_blank_request(
        &media, &root, queue, request, entropy, clock, rsa,
        piv_session, piv_grant, pgp_session, pgp_grant,
    )
}













#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
pub(crate) fn reserved_turn(action: &mut dyn FnMut()) -> bool {



    {
    let turn = critical_section::with(|cs| *FLASH_TURN.borrow(cs).borrow());
    turn.is_some_and(|turn| turn(action))
    }
}

#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
pub struct ReservedSnapshot {
    inner: Compact<UnequalBanks<ReservedMedia, 32768>, SoftwareKey, 32768>,
    reservation: Option<crate::flash_reservation::ControllerReservation>,
}
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
impl SnapshotStorage for ReservedSnapshot {
    fn prepare_load_size_hint(&mut self) -> Option<usize> {
        let _reservation = crate::flash_reservation::ControllerReservation::acquire().ok()?;
        self.inner.prepare_load_size_hint()
    }
    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        let _reservation =
            crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?;
        self.inner.load(output)
    }
    fn prepare_publish(&mut self) -> Result<(), ObjectError> {
        if self.reservation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.reservation =
            Some(crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?);
        Ok(())
    }
    fn cancel_publish(&mut self) {
        self.reservation = None;
    }
    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        let _reservation = match self.reservation.take() {
            Some(reservation) => reservation,
            None => crate::flash_reservation::ControllerReservation::acquire().map_err(|_| ObjectError::Io)?,
        };
        self.inner.publish(snapshot)
    }
}
#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(feature = "f411-erased-snapshot-core")))]
pub type Media = ReservedSnapshot;
#[cfg(feature = "f411-erased-snapshot-core")]
pub type Media = crate::composite_shared::ErasedSnapshot<'static>;
#[cfg(not(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-erased-snapshot-core")))]
pub type Media = Compact<UnequalBanks<ManagedMedia, 32768>, SoftwareKey, 32768>;
pub type Manager = Multiplex<Media, 32768>;
pub type ManagedObjects = ObjectSnapshot<Client<'static, Media, 32768>, 12288>;
#[cfg(not(feature = "composite-compact-journal"))]
type JournalPages<B> = manekey::application::object_pages::ObjectPages<B>;
#[cfg(feature = "composite-compact-journal")]
type JournalPages<B> = manekey::application::object_pages::CompactObjectPages<B>;
pub type KeyPages = JournalPages<ManagedObjects>;
#[cfg(all(
    not(feature = "composite-interrupt-usb-common-experimental"),
    not(feature = "f411-direct-ecc-3ap"),
    not(feature = "f411-direct-restartable-rsa-common")
))]
pub type Rsa = manekey_mbedtls_rsa::MbedRsa<HmacDrbgEntropy<SharedEntropy>>;
#[cfg(feature = "f411-direct-restartable-rsa-common")]
pub type Rsa = manekey::crypto_service::rsa::RestartableOnlyRsa<
    manekey_mbedtls_rsa::MbedRsa<HmacDrbgEntropy<SharedEntropy>>,
>;
#[cfg(feature = "f411-direct-ecc-3ap")]
pub type Rsa = manekey::crypto_service::rsa::NoRsa;
#[cfg(all(feature = "composite-interrupt-usb-common-experimental", not(feature = "f411-dual-restartable-rsa-common")))]
pub type Rsa = manekey_mbedtls_rsa::CooperativeProvider<
    manekey::crypto_service::entropy::GuardedEntropy<HmacDrbgEntropy<SharedEntropy>>,
    fn() -> bool,
>;
#[cfg(feature = "f411-dual-restartable-rsa-common")]
pub type Rsa = manekey::crypto_service::rsa::RestartableOnlyRsa<
    manekey_mbedtls_rsa::MbedRsa<manekey::crypto_service::entropy::GuardedEntropy<HmacDrbgEntropy<SharedEntropy>>>,
>;
#[cfg(not(any(feature = "composite-interrupt-usb-common-experimental", feature = "f411-direct-restartable-rsa-common")))]
pub type Piv = crate::composite_shared::Piv<'static, Media, SharedEntropy, Clock, 32768, 8192>;
#[cfg(any(feature = "composite-interrupt-usb-common-experimental", feature = "f411-direct-restartable-rsa-common"))]
pub type Piv = crate::composite_shared::PivWithRsa<'static, Media, SharedEntropy, Clock, Rsa, 32768, 8192>;
pub type Pgp = crate::composite_shared::OpenPgp<
    'static,
    Media,
    HmacDrbgEntropy<SharedEntropy>,
    Rsa,
    32768,
    8192,
>;
pub type Apps = manekey_platform_support::composite::Applications<Piv, Pgp>;

#[cfg(feature = "mpu-composite-mailbox-link-probe")]
type GuardedDrbg = manekey::crypto_service::entropy::GuardedEntropy<HmacDrbgEntropy<SharedEntropy>>;
#[cfg(all(
    feature = "mpu-composite-mailbox-link-probe",
    feature = "mpu-composite-cooperative-rsa-link-probe",
    not(feature = "mpu-composite-restartable-rsa-link-probe")
))]
type MailboxRsa = manekey_mbedtls_rsa::CooperativeProvider<GuardedDrbg, fn() -> bool>;
#[cfg(feature = "mpu-composite-restartable-rsa-link-probe")]
type MailboxRsa = manekey::crypto_service::rsa::RestartableOnlyRsa<
    manekey_mbedtls_rsa::MbedRsa<GuardedDrbg>,
>;
#[cfg(all(
    feature = "mpu-composite-mailbox-link-probe",
    not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe"))
))]
type MailboxRsa = manekey_mbedtls_rsa::MbedRsa<GuardedDrbg>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
pub type MailboxPgp =
    crate::composite_shared::OpenPgp<'static, Media, GuardedDrbg, MailboxRsa, 32768, 8192>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[cfg(not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe")))]
pub type MailboxPiv = Piv;
#[cfg(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe"))]
pub type MailboxPiv = crate::composite_shared::PivWithRsa<
    'static,
    Media,
    SharedEntropy,
    Clock,
    MailboxRsa,
    32768,
    8192,
>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
pub type MailboxApps = manekey_platform_support::composite::Applications<MailboxPiv, MailboxPgp>;







































pub fn open_manager(flash: &'static SharedFlash, root: &[u8; 32]) -> Result<Manager, ObjectError> {
    let key = crate::composite_shared::media_key(root)?;
    #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(any()                              )))]
    let media = ReservedMedia::new(
        ReservedRaw(ManagedMedia(flash)), reserved_turn, flash_geometry::managed_program_valid,
    );


    #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
    let media = ManagedMedia(flash);
    let banks = UnequalBanks::<_, 32768>::new(
        media,
        [
            FixedPageRegion::new(0x10000, 0x10000, 1),
            FixedPageRegion::new(0x20000, 0x20000, 1),
        ],
    )?;
    let compact = Compact::<_, _, 32768>::new(banks, SoftwareKey::new(&key), *b"F4MUX001");
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    let compact = ReservedSnapshot {
        inner: compact,
        reservation: None,
    };
    #[cfg(feature = "f411-erased-snapshot-core")]
    let compact = crate::composite_shared::ErasedSnapshot::try_new(compact)?;
    Multiplex::open(compact)
}
pub fn key_pages(manager: &'static Manager) -> Result<KeyPages, ObjectError> {
    let objects = ObjectSnapshot::open(manager.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
    JournalPages::new(objects, ApplicationId::Fido, ObjectId(0x100))
}
pub fn open_apps(
    manager: &'static Manager,
    root: &[u8; 32],
    entropy: SharedEntropy,
    #[cfg(feature = "composite-interrupt-usb-common-experimental")] live: fn() -> bool,
) -> Result<Apps, ObjectError> {
    let piv = crate::composite_shared::piv_root(root)?;
    let pgp = crate::composite_shared::pgp_root(root)?;
    let pgp_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
    #[cfg(not(feature = "f411-direct-ecc-3ap"))]
    let rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
    #[cfg(feature = "f411-direct-ecc-3ap")]
    let apps =
        crate::composite_shared::open_existing_ecc(manager, piv, pgp, entropy, pgp_entropy, Clock);
    #[cfg(all(
        not(feature = "composite-interrupt-usb-common-experimental"),
        not(feature = "f411-direct-ecc-3ap"),
        not(feature = "f411-direct-restartable-rsa-common")
    ))]
    let apps = crate::composite_shared::open_existing(
        manager,
        piv,
        pgp,
        entropy,
        pgp_entropy,
        Clock,
        Rsa::new(rsa_entropy),
    );
    #[cfg(feature = "f411-direct-restartable-rsa-common")]
    let apps = {
        let piv_rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
        let provider = |source| manekey::crypto_service::rsa::RestartableOnlyRsa::new(
            manekey_mbedtls_rsa::MbedRsa::new(source)
                .with_restartable_keygen().with_restartable_private(),
        );
        crate::composite_shared::open_existing_with_piv_rsa(
            manager, piv, pgp, entropy, pgp_entropy, Clock,
            provider(piv_rsa_entropy), provider(rsa_entropy),
        )
    };
    #[cfg(all(feature = "composite-interrupt-usb-common-experimental", not(feature = "f411-dual-restartable-rsa-common")))]
    let apps = {
        use manekey::crypto_service::entropy::GuardedEntropy;
        let piv_rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
        crate::composite_shared::open_existing_with_piv_rsa(
            manager, piv, pgp, entropy, pgp_entropy, Clock,
            Rsa::new(GuardedEntropy::new(piv_rsa_entropy, live), live),
            Rsa::new(GuardedEntropy::new(rsa_entropy, live), live),
        )
    };
    #[cfg(feature = "f411-dual-restartable-rsa-common")]
    let apps = {
        use manekey::crypto_service::entropy::GuardedEntropy;
        let piv_rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
        let provider = |source| manekey::crypto_service::rsa::RestartableOnlyRsa::new(
            manekey_mbedtls_rsa::MbedRsa::new(GuardedEntropy::new(source, live))
                .with_restartable_keygen().with_restartable_private(),
        );
        crate::composite_shared::open_existing_with_piv_rsa(
            manager, piv, pgp, entropy, pgp_entropy, Clock,
            provider(piv_rsa_entropy), provider(rsa_entropy),
        )
    };
    apps
}

#[cfg(all(feature = "mpu-composite-mailbox-link-probe", not(any(feature = "f411-direct-restartable-rsa-common", feature = "f411-dual-restartable-rsa-common"))))]
pub fn open_mailbox_apps(
    manager: &'static Manager,
    root: &[u8; 32],
    entropy: SharedEntropy,
    live: fn() -> bool,
) -> Result<MailboxApps, ObjectError> {
    use manekey::crypto_service::entropy::GuardedEntropy;
    let piv = crate::composite_shared::piv_root(root)?;
    let pgp = crate::composite_shared::pgp_root(root)?;
    let pgp_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
    let rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
    #[cfg(all(feature = "mpu-composite-cooperative-rsa-link-probe", not(feature = "mpu-composite-restartable-rsa-link-probe")))]
    let rsa = MailboxRsa::new(GuardedEntropy::new(rsa_entropy, live), live);
    #[cfg(feature = "mpu-composite-restartable-rsa-link-probe")]
    let rsa = MailboxRsa::new(
        manekey_mbedtls_rsa::MbedRsa::new(GuardedEntropy::new(rsa_entropy, live))
            .with_restartable_keygen().with_restartable_private(),
    );
    #[cfg(not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe")))]
    let rsa = MailboxRsa::new(GuardedEntropy::new(rsa_entropy, live));
    #[cfg(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe"))]
    {
        let piv_rsa_entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ObjectError::Io)?;
        #[cfg(all(feature = "mpu-composite-cooperative-rsa-link-probe", not(feature = "mpu-composite-restartable-rsa-link-probe")))]
        let piv_rsa = MailboxRsa::new(GuardedEntropy::new(piv_rsa_entropy, live), live);
        #[cfg(feature = "mpu-composite-restartable-rsa-link-probe")]
        let piv_rsa = MailboxRsa::new(
            manekey_mbedtls_rsa::MbedRsa::new(GuardedEntropy::new(piv_rsa_entropy, live))
                .with_restartable_keygen().with_restartable_private(),
        );
        crate::composite_shared::open_existing_with_piv_rsa(
            manager,
            piv,
            pgp,
            entropy,
            GuardedEntropy::new(pgp_entropy, live),
            Clock,
            piv_rsa,
            rsa,
        )
    }
    #[cfg(not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe")))]
    crate::composite_shared::open_existing(
        manager,
        piv,
        pgp,
        entropy,
        GuardedEntropy::new(pgp_entropy, live),
        Clock,
        rsa,
    )
}
