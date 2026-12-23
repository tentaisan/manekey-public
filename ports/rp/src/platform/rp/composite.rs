
extern crate alloc;
use super::{media_links, storage::SharedRpFlash};
use alloc::boxed::Box;
use core::cell::RefCell;
use embassy_time::Instant;
use manekey::{
    application::{ObjectError, snapshot::wrapped::WrappedSnapshot},
    authorization::AuthorizationClock,
    ctaphid::entropy::{EntropyError, EntropySource},
    openpgp::software::SoftwareBackend,
    piv::p256_backend::P256Backend,
};

pub const RESPONSE: usize = 4096;
pub const REQUEST: usize = 4096;
#[cfg(all(
    any(feature = "chip-rp2040", feature = "rp2350-zero-2m-composite"),
    feature = "rp-composite-setup-base"
))]
const _: () = {
    use super::{flash_layout as layout, storage};
    assert!(
        layout::OPENPGP_ROOT.base() + layout::OPENPGP_ROOT.len()
            <= layout::OPENPGP_SNAPSHOTS.base()
    );
    assert!(
        layout::OPENPGP_SNAPSHOTS.base() + layout::OPENPGP_SNAPSHOTS.len()
            <= layout::PIV_ROOT.base()
    );
    assert!(layout::PIV_ROOT.base() + layout::PIV_ROOT.len() <= layout::PIV_SNAPSHOTS.base());
    assert!(
        layout::PIV_SNAPSHOTS.base() + layout::PIV_SNAPSHOTS.len() <= layout::MANAGED_KEYS.base()
    );
    assert!(
        layout::MANAGED_KEYS.base() + layout::MANAGED_KEYS.len()
            <= storage::PIN_STORAGE_REGION.base()
    );
    assert!(
        storage::PIN_STORAGE_REGION.base() + storage::PIN_STORAGE_REGION.len()
            <= storage::STORAGE_REGION.base()
    );
    assert!(storage::STORAGE_REGION.base() + storage::STORAGE_REGION.len() <= layout::FLASH_SIZE);
};








type Media = WrappedSnapshot<
    media_links::SnapshotBanks<'static>,
    media_links::WrappingKey,
    { media_links::BANK_SIZE },
>;
pub type Piv = P256Backend<Media, Entropy, Clock, { media_links::OBJECT_CAPACITY }, Rsa>;
pub type OpenPgp = SoftwareBackend<Media, Entropy, OpenPgpRsa, { media_links::OBJECT_CAPACITY }>;
#[cfg(feature = "rp-composite-openpgp-ecc-base")]
type OpenPgpRsa = manekey::crypto_service::rsa::NoRsa;
#[cfg(not(feature = "rp-composite-openpgp-ecc-base"))]
type OpenPgpRsa = Rsa;



#[derive(Clone, Copy)]
pub struct Entropy(&'static RefCell<dyn EntropySource>);
impl Entropy {
    pub fn new(source: &'static RefCell<dyn EntropySource>) -> Self {
        Self(source)
    }
}
impl EntropySource for Entropy {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        match self.0.try_borrow_mut() {
            Ok(mut source) => source.fill_entropy(output),
            Err(_) => {
                output.fill(0);
                Err(EntropyError::Unavailable)
            }
        }
    }
}
pub struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }
}

#[cfg(feature = "rp-composite-setup-base")]


pub fn check_blank_smartcard_setup(
    flash: &'static SharedRpFlash<'static>,
) -> Result<manekey::ctaphid::managed_key_open::SetupState, ObjectError> {
    #[cfg(feature = "rp2040-mpu-composite-wide-window")]
    let mut records = manekey::ctaphid::storage::TemporaryHeapStorage::try_new(
        super::storage::SharedFlashStorage::new(flash),
    )
    .ok_or(ObjectError::Full)?;
    #[cfg(not(feature = "rp2040-mpu-composite-wide-window"))]
    let mut records =
        manekey::ctaphid::storage::Storage::new(super::storage::SharedFlashStorage::new(flash));
    let fido_state = super::key_store::inspect_classical(
        super::managed_flash::SharedManagedKeyFlashStorage::new(flash),
        &mut records,
    )
    .map_err(|_| ObjectError::Denied)?;
    if fido_state == manekey::ctaphid::managed_key_open::SetupState::Blank {
        use manekey_platform_support::object_media::Flash;
        let region = super::storage::PIN_STORAGE_REGION;
        let end = region.end().ok_or(ObjectError::Denied)?;
        let reader = media_links::FlashRef::new(flash);
        let mut bytes = [0; 64];
        for offset in (region.base()..end).step_by(bytes.len()) {
            let n = (end - offset).min(bytes.len());
            reader.read(offset as u32, &mut bytes[..n])?;
            if bytes[..n].iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Denied);
            }
        }
    }
    manekey_platform_support::object_media::applications::preflight_blank_pair(
        &media_links::FlashRef::new(flash),
        media_links::PIV,
        media_links::OPENPGP,
    )?;
    Ok(fido_state)
}





#[cfg(feature = "rp-composite-setup-base")]
pub fn initialize_blank_smartcards<M: embassy_sync::blocking_mutex::raw::RawMutex>(
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    let fido_state = check_blank_smartcard_setup(flash)?;
    let mut records =
        manekey::ctaphid::storage::Storage::new(super::storage::SharedFlashStorage::new(flash));
    #[cfg(feature = "rp-composite-restartable-rsa-role")]
    let rsa = || {
        Rsa::new(
            manekey_mbedtls_rsa::MbedRsa::new(entropy)
                .with_restartable_keygen()
                .with_restartable_private(),
        )
    };
    #[cfg(all(
        feature = "rp-composite-openpgp-ecc-base",
        not(feature = "rp-composite-mixed-role")
    ))]
    let rsa = || manekey::crypto_service::rsa::NoRsa;
    manekey_platform_support::object_media::paired_maintenance::initialize_pair(
        queue,
        request,
        media_links::FlashRef::new(flash),
        media_links::PIV,
        media_links::OPENPGP,
        entropy,
        Clock,
        rsa(),
        rsa(),
        {
            #[cfg(all(
                feature = "rp-composite-openpgp-ecc-base",
                not(feature = "rp-composite-mixed-role")
            ))]
            {
                manekey_platform_support::object_media::paired_maintenance::OpenPgpProfile::EccOnly
            }
            #[cfg(not(all(
                feature = "rp-composite-openpgp-ecc-base",
                not(feature = "rp-composite-mixed-role")
            )))]
            {
                manekey_platform_support::object_media::paired_maintenance::OpenPgpProfile::RsaAndEcc
            }
        },
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
        now_ms,
        || {
            if fido_state == manekey::ctaphid::managed_key_open::SetupState::Blank {
                let mut source = entropy;
                let keys = super::key_store::open_classical(
                    super::managed_flash::SharedManagedKeyFlashStorage::new(flash),
                    &mut records,
                    &mut source,
                    manekey::ctaphid::hash::SoftwareSha256,
                    true,
                )
                .map_err(|_| ObjectError::Io)?;
                drop(keys);
            }
            Ok(())
        },
    )
}





#[cfg(feature = "rp-composite-setup-base")]
pub async fn run_blank_smartcard_request<M: embassy_sync::blocking_mutex::raw::RawMutex>(
    queue: &manekey_platform_support::composite_maintenance::Shared<M>,
    request: manekey_platform_support::composite_maintenance::NativeRequest,
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    presence: &mut impl manekey::presence::UserPresence,
    mut indicator: impl FnMut(bool),
) -> manekey::authorization::request_queue::Status {
    use manekey::{
        application::ApplicationId,
        authorization::{
            AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
            VerificationStatus, request_queue::Status,
        },
        presence::{PresenceCondition, PresenceStatus},
    };
    struct Confirmed;
    impl VerificationProvider for Confirmed {
        fn begin(&mut self, _: RequestScope) -> VerificationStatus {
            VerificationStatus::Verified
        }
        fn poll(&mut self) -> VerificationStatus {
            VerificationStatus::Denied
        }
        fn cancel(&mut self) {}
    }
    fn grant(
        session: &AuthorizationSession,
        now: u64,
    ) -> Result<manekey::authorization::AuthorizationGrant, ObjectError> {
        let scope = session
            .begin(Operation::Write, None)
            .map_err(|_| ObjectError::Denied)?;
        let mut flow = VerificationFlow::new(Confirmed);
        flow.begin(scope, now, 1000)
            .map_err(|_| ObjectError::Denied)?;
        flow.poll(scope, now)
            .map_err(|_| ObjectError::Denied)?
            .ok_or(ObjectError::Denied)
    }
    let (owner, ticket) = (request.owner, request.ticket);
    if !queue.is_live(owner, ticket) || check_blank_smartcard_setup(flash).is_err() {
        drop(request);
        queue.complete(owner, ticket, Status::Denied);
        return Status::Denied;
    }
    if !queue.is_live(owner, ticket) || !presence.begin_confirmation(PresenceCondition::Touch) {
        drop(request);
        queue.complete(owner, ticket, Status::Denied);
        return Status::Denied;
    }
    indicator(true);
    let started = Instant::now();
    let approved = loop {
        if !queue.is_live(owner, ticket) || started.elapsed().as_millis() >= 60_000 {
            break false;
        }
        match presence.poll() {
            PresenceStatus::Confirmed => break true,
            PresenceStatus::Pending => embassy_time::Timer::after_millis(5).await,
            _ => break false,
        }
    };
    indicator(false);
    presence.cancel();
    let result = if approved {
        let piv = AuthorizationSession::new(ApplicationId::Piv, 1);
        let pgp = AuthorizationSession::new(ApplicationId::OpenPgp, 2);
        let now = Instant::now().as_millis();
        let result = match (grant(&piv, now), grant(&pgp, now)) {
            (Ok(piv_grant), Ok(pgp_grant)) => initialize_blank_smartcards(
                queue, &request, flash, entropy, &piv, piv_grant, &pgp, pgp_grant, now,
            ),
            _ => Err(ObjectError::Denied),
        };
        piv.finish();
        pgp.finish();
        result
    } else {
        Err(ObjectError::Denied)
    };
    drop(request);
    match result {
        Ok(()) if queue.seal_after_success(owner, ticket) => Status::Success,
        Ok(()) | Err(ObjectError::Denied) => {
            queue.complete(owner, ticket, Status::Denied);
            Status::Denied
        }
        Err(_) => {
            queue.complete(owner, ticket, Status::Failed);
            Status::Failed
        }
    }
}
#[cfg(all(
    feature = "rp-composite-common-mbedtls",
    any(
        not(feature = "rp-composite-openpgp-ecc-base"),
        feature = "rp-composite-mixed-role"
    ),
    not(any(
        feature = "rp-composite-cooperative-rsa-role",
        feature = "rp-composite-restartable-rsa-role"
    ))
))]
pub type Rsa = manekey_mbedtls_rsa::MbedRsa<Entropy>;
#[cfg(feature = "rp-composite-restartable-rsa-role")]
pub type Rsa =
    manekey::crypto_service::rsa::RestartableOnlyRsa<manekey_mbedtls_rsa::MbedRsa<Entropy>>;
#[cfg(feature = "rp-composite-cooperative-rsa-role")]
pub type Rsa = manekey_mbedtls_rsa::CooperativeProvider<Entropy, fn() -> bool>;
#[cfg(all(
    feature = "rp-composite-openpgp-ecc-base",
    not(feature = "rp-composite-mixed-role")
))]
pub type Rsa = manekey::crypto_service::rsa::NoRsa;
#[cfg(all(
    feature = "rp-composite-rustcrypto-experimental",
    not(feature = "rp-composite-common-mbedtls"),
    not(feature = "rp-composite-openpgp-ecc-base")
))]
pub type Rsa = manekey_rustcrypto::ExperimentalRsa<Entropy>;

#[inline(never)]
fn open_piv(
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    setup: bool,
    #[cfg(feature = "rp-composite-cooperative-rsa-role")] progress: fn() -> bool,
) -> Result<Box<Piv>, ObjectError> {
    let mut result = shared::media::open_piv(
        media_links::FlashRef::new(flash),
        media_links::PIV,
        entropy,
        Clock,
        {
            #[cfg(all(
                not(any(
                    feature = "rp-composite-cooperative-rsa-role",
                    feature = "rp-composite-restartable-rsa-role"
                )),
                any(
                    not(feature = "rp-composite-openpgp-ecc-base"),
                    feature = "rp-composite-mixed-role"
                )
            ))]
            {
                Rsa::new(entropy)
            }
            #[cfg(feature = "rp-composite-restartable-rsa-role")]
            {
                Rsa::new(
                    manekey_mbedtls_rsa::MbedRsa::new(entropy)
                        .with_restartable_keygen()
                        .with_restartable_private(),
                )
            }
            #[cfg(feature = "rp-composite-cooperative-rsa-role")]
            {
                Rsa::new(entropy, progress)
            }
            #[cfg(all(
                feature = "rp-composite-openpgp-ecc-base",
                not(feature = "rp-composite-mixed-role")
            ))]
            {
                manekey::crypto_service::rsa::NoRsa
            }
        },
        setup,
    )?;
    #[cfg(feature = "rp-composite-piv-p384-experimental")]
    {
        static P384: manekey_rustcrypto::PortableP384 = manekey_rustcrypto::PortableP384;
        result.set_p384(&P384);
    }
    Ok(result)
}
#[inline(never)]
fn open_openpgp(
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    setup: bool,
) -> Result<Box<OpenPgp>, ObjectError> {
    #[cfg(feature = "rp-composite-openpgp-ecc-base")]
    {
        if setup {
            manekey_platform_support::object_media::applications::open_openpgp_ecc(
                media_links::FlashRef::new(flash),
                media_links::OPENPGP,
                entropy,
                true,
            )
        } else {
            manekey_platform_support::object_media::applications::open_existing_openpgp_ecc(
                media_links::FlashRef::new(flash),
                media_links::OPENPGP,
                entropy,
            )
        }
    }
    #[cfg(not(feature = "rp-composite-openpgp-ecc-base"))]
    shared::media::open_openpgp(
        media_links::FlashRef::new(flash),
        media_links::OPENPGP,
        entropy,
        {
            #[cfg(feature = "rp-composite-restartable-rsa-role")]
            {
                Rsa::new(
                    manekey_mbedtls_rsa::MbedRsa::new(entropy)
                        .with_restartable_keygen()
                        .with_restartable_private(),
                )
            }
            #[cfg(not(feature = "rp-composite-restartable-rsa-role"))]
            {
                Rsa::new(entropy)
            }
        },
        setup,
    )
}

use manekey_platform_support::composite as shared;
pub struct StorageObserver;
impl shared::Observer<Piv, OpenPgp> for StorageObserver {
    fn observe(piv: &Piv, openpgp: &OpenPgp) {



        let _ = (piv, openpgp);
    }
}
#[cfg(not(any(
    feature = "rp2040-compose-fido-piv-existing-experimental",
    feature = "rp2040-compose-fido-openpgp-existing-experimental"
)))]
pub type Applications = shared::Applications<Piv, OpenPgp, StorageObserver>;
#[cfg(not(any(
    feature = "rp2040-compose-fido-piv-existing-experimental",
    feature = "rp2040-compose-fido-openpgp-existing-experimental"
)))]
pub type Router = shared::Router<Piv, OpenPgp, StorageObserver, RESPONSE>;
#[cfg(feature = "rp2040-compose-fido-piv-existing-experimental")]
pub type Applications = manekey_platform_support::piv_only::PivOnly<Box<Piv>>;
#[cfg(feature = "rp2040-compose-fido-piv-existing-experimental")]
pub type Router = manekey_platform_support::composition::BoxedPivHandler<RESPONSE, RESPONSE>;
#[cfg(feature = "rp2040-compose-fido-openpgp-existing-experimental")]
pub type Applications = manekey_platform_support::openpgp_only::OpenPgpOnly<Box<OpenPgp>>;
#[cfg(feature = "rp2040-compose-fido-openpgp-existing-experimental")]
pub type Router = manekey_platform_support::composition::BoxedOpenPgpHandler<RESPONSE, RESPONSE>;
pub fn router() -> Router {
    #[cfg(not(any(
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    )))]
    {
        shared::router()
    }
    #[cfg(feature = "rp2040-compose-fido-piv-existing-experimental")]
    {
        manekey_platform_support::composition::boxed_piv_handler()
    }
    #[cfg(feature = "rp2040-compose-fido-openpgp-existing-experimental")]
    {
        manekey_platform_support::composition::boxed_openpgp_handler()
    }
}

#[cfg(any(
    feature = "rp-composite-compose-cards-experimental",
    feature = "rp2040-compose-fido-piv-existing-experimental",
    feature = "rp2040-compose-fido-openpgp-existing-experimental"
))]
struct CardProvider {
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    setup: bool,
    #[cfg(feature = "rp-composite-cooperative-rsa-role")]
    progress: fn() -> bool,
}

#[cfg(any(
    feature = "rp-composite-compose-cards-experimental",
    feature = "rp2040-compose-fido-piv-existing-experimental",
    feature = "rp2040-compose-fido-openpgp-existing-experimental"
))]
impl manekey_platform_support::composition::BoxedCardProvider for CardProvider {
    type Error = ObjectError;
    #[cfg(not(feature = "rp2040-compose-fido-openpgp-existing-experimental"))]
    type Piv = Piv;
    #[cfg(not(feature = "rp2040-compose-fido-piv-existing-experimental"))]
    type OpenPgp = OpenPgp;
    #[cfg(feature = "rp-composite-compose-cards-experimental")]
    type Observer = StorageObserver;

    #[cfg(not(feature = "rp2040-compose-fido-openpgp-existing-experimental"))]
    fn piv(&mut self) -> Result<Box<Piv>, ObjectError> {


        open_piv(
            self.flash,
            self.entropy,
            self.setup,
            #[cfg(feature = "rp-composite-cooperative-rsa-role")]
            self.progress,
        )
    }
    #[cfg(not(feature = "rp2040-compose-fido-piv-existing-experimental"))]
    fn openpgp(&mut self) -> Result<Box<OpenPgp>, ObjectError> {


        open_openpgp(self.flash, self.entropy, self.setup)
    }
}

pub fn open(
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    setup: bool,
    #[cfg(feature = "rp-composite-cooperative-rsa-role")] progress: fn() -> bool,
) -> Result<Applications, ObjectError> {
    #[cfg(any(
        feature = "rp-composite-compose-cards-experimental",
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    ))]
    {
        #[cfg(any(
            feature = "rp2040-compose-fido-piv-existing-experimental",
            feature = "rp2040-compose-fido-openpgp-existing-experimental"
        ))]
        if setup {
            return Err(ObjectError::Denied);
        }
        let mut provider = CardProvider {
            flash,
            entropy,
            setup,
            #[cfg(feature = "rp-composite-cooperative-rsa-role")]
            progress,
        };
        let parts = manekey_platform_support::composition::boxed_card_parts::<_, RESPONSE, RESPONSE>(
            &mut provider,
        )?;


        return Ok(parts.context);
    }
    #[cfg(not(any(
        feature = "rp-composite-compose-cards-experimental",
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    )))]
    {


        let piv = open_piv(
            flash,
            entropy,
            setup,
            #[cfg(feature = "rp-composite-cooperative-rsa-role")]
            progress,
        )?;


        let openpgp = open_openpgp(flash, entropy, setup)?;


        let apps = Applications::new(piv, openpgp);
        apps.observe_storage();
        Ok(apps)
    }
}
