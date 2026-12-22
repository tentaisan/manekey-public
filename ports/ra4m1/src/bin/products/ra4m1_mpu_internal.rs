

#![no_std]
#![no_main]
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m_rt::entry;
#[cfg(any(not(feature = "physical-up"), any()                        ))]
use manekey::presence::AlwaysPresent;
#[cfg(not(feature = "mpu-usb-ccid"))]
use manekey::{
    boundary::local_trusted_call::{SharedTrustedCallBackend, SharedTrustedCallState},
    frontend::{
        ingress::IngressArbiter,
        internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    },
};
use manekey::{
    ctaphid::{
        entropy::HmacDrbgEntropy,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::{TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    presence::NoPresenceObserver,
    security::{SharedMemoryRegion, dispatch_trusted_call_from_shared, trusted_status},
    user_interface::{AtomicUiStatus, UiPresenceObserver},
};
use static_cell::StaticCell;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    feature = "ap-existing-core-experimental",
    not(any()                                  )
))]
#[global_allocator]
static CARD_HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();




















#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    feature = "ap-existing-core-experimental"
))]
#[cfg(all(feature = "mpu-card-mailbox-link-only", not(feature = "mpu-card-heap-7k-link-only")))]
const CARD_HEAP_BYTES: usize = 9 * 1024;
#[cfg(feature = "mpu-card-heap-7k-link-only")]
const CARD_HEAP_BYTES: usize = 7 * 1024;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    feature = "ap-existing-core-experimental",
    not(feature = "mpu-card-mailbox-link-only")
))]
const CARD_HEAP_BYTES: usize = 10 * 1024;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    feature = "ap-existing-core-experimental"
))]
static mut CARD_HEAP_SPACE: [u8; CARD_HEAP_BYTES] = [0; CARD_HEAP_BYTES];
#[cfg(any(
    feature = "mpu-card-piv-mutation-link-only",
    feature = "mpu-card-openpgp-mutation-link-only"
))]
#[path = "../../ap_bootstrap.rs"]
mod ap_bootstrap;
#[cfg(feature = "mpu-card-owner-link-only")]
#[path = "../../ap_media.rs"]
mod ap_media_link;
#[path = "../../boot.rs"]
mod boot;
#[path = "../../data_flash.rs"]
mod data_flash;
#[path = "../../entropy.rs"]
mod entropy;






#[cfg(all(feature = "mpu-usb-hid", not(feature = "mpu-usb-ccid")))]
#[path = "../../mpu_usb.rs"]
mod mpu_usb;
#[cfg(feature = "mpu-usb-ccid")]
#[path = "../../mpu_usb_ccid.rs"]
mod mpu_usb;
#[cfg(all(feature = "mpu-usb-ccid", not(feature = "mpu-card-only-link-only")))]
const _: () = assert!(
    manekey::transport::usb::embassy::privileged_pump::HID_ENABLED,
    "RA4M1 FIDO MPU requires HID; CCID-only features cannot be unified into it"
);


#[cfg(all(feature = "mpu-usb-ccid", not(feature = "small-message-buffers")))]
compile_error!("RA4M1 MPU CCID requires the measured small-message-buffers profile");
#[cfg(all(feature = "mpu-usb-hid", not(feature = "mpu-usb-ccid")))]
use manekey::frontend::{
    ctaphid::CtaphidReportFrontend,
    ingress::{IngressId, IngressKind},
};
#[cfg(feature = "ap-root-contract-experimental")]
#[path = "../../ap_roots.rs"]
mod ap_roots;
#[path = "../../key_store.rs"]
mod key_store;
#[path = "../../pin_crypto.rs"]
mod pin_crypto;
#[cfg(feature = "sce5-aes")]
#[path = "../../sce_aes.rs"]
mod sce_aes;
#[cfg(feature = "hardware-wrapped-keys")]
#[path = "../../sce_wrapped.rs"]
mod sce_wrapped;
#[path = "../../sci2.rs"]
mod sci2;
#[path = "../../storage.rs"]
mod storage;
#[cfg(feature = "physical-up")]
#[path = "../../ui.rs"]
mod ui;
#[cfg(feature = "hardware-wrapped-keys")]
#[path = "../../wrapped_keys.rs"]
mod wrapped_keys;

#[cfg(any(
    feature = "mldsa-native-experimental",
    feature = "dual-task",
    feature = "internal-uart",
    feature = "usb-ccid"
))]
compile_error!("MPU product requires small-buffer and its dedicated image/features");

#[cfg(all(
    feature = "mpu-card-runtime-probe",
    not(any(feature = "mpu-card-piv-mutation-link-only", feature = "mpu-card-openpgp-mutation-link-only"))
))]
compile_error!("runtime card probe requires one explicit mutation profile");
#[cfg(all(
    feature = "mpu-card-runtime-probe",
    feature = "mpu-card-mailbox-link-only",
    not(any(any()                                     , feature = "mpu-card-mailbox-physical-probe"))
))]
compile_error!("mailbox owner is link-only until its thread transition is qualified");




#[cfg(all(
    any(feature = "mpu-piv-product", feature = "mpu-openpgp-product"),
    any(any()                                  , any()                    , any()                      , feature = "mpu-fido-reserved-media-link-only")
))]
compile_error!("MPU card products cannot include diagnostic or development features");
#[cfg(all(
    feature = "mpu-fido-coexist-product",
    any(any()                    , any()                      , feature = "mpu-card-apdu-link-only", feature = "ap-root-contract-experimental")
))]
compile_error!("MPU FIDO coexist product cannot include diagnostics or card owners");



#[cfg(feature = "physical-up")]
type Presence = ui::PhysicalPresence;
#[cfg(not(feature = "physical-up"))]
type Presence = AlwaysPresent;

struct Clock;
#[cfg(feature = "mpu-card-owner-link-only")]
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        entropy::MILLISECONDS.load(Ordering::Relaxed) as u64
    }
}
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        entropy::MILLISECONDS.load(Ordering::Relaxed) as u64
    }
}
type Pin = StoredPinUvAuthProvider<
    JournaledPinUvAuthStorage<storage::Journal>,
    pin_crypto::ClientPin,
    Clock,
>;
type Dispatcher = TrustedDispatcher<
    storage::Journal,
    Presence,
    UnavailableUserVerification,
    Pin,
    key_store::Keys,
    HmacDrbgEntropy<entropy::SceEntropy>,
    UiPresenceObserver<NoPresenceObserver, &'static AtomicUiStatus>,
>;
struct Kernel {
    #[cfg(not(feature = "mpu-card-only-link-only"))]
    dispatcher: Dispatcher,
    uart: sci2::Sci2,
    #[cfg(feature = "mpu-card-owner-link-only")]
    presence: CardPresence,
    #[cfg(feature = "physical-up")]
    led: ra_hal::gpio::Output<'static, ra_hal::gpio::Basic>,
}
static KERNEL: StaticCell<Kernel> = StaticCell::new();
#[cfg(all(feature = "mpu-card-owner-link-only", not(any()                        )))]
type CardPresence = ui::PhysicalPresence;


static FLASH: StaticCell<storage::SharedFlash> = StaticCell::new();
#[cfg(not(feature = "physical-up"))]
static STATUS: AtomicUiStatus = AtomicUiStatus::new();
static mut KERNEL_PTR: *mut Kernel = core::ptr::null_mut();


#[cfg(not(feature = "mpu-card-only-link-only"))]
const SHARED_START: u32 = 0x20006000;
#[cfg(feature = "mpu-card-only-link-only")]
const SHARED_START: u32 = 0x20006800;
const SHARED: SharedMemoryRegion = SharedMemoryRegion {
    start: SHARED_START,
    end: PSP_START,
};
#[cfg(not(feature = "mpu-usb-ccid"))]
const PSP_START: u32 = 0x20007000;
#[cfg(feature = "mpu-usb-ccid")]
const PSP_START: u32 = 0x20007800;
const PSP_BYTES: usize = boot::board::PSP_ALLOCATION_BYTES - (PSP_START as usize - 0x20007000);
const U_END: u32 = boot::board::RAM_END;
#[cfg(any(feature = "mpu-card-apdu-link-only", feature = "mpu-fido-reserved-media-link-only"))]
const PUBLIC_FLASH_END: u32 = 0x00038000;
#[cfg(not(any(feature = "mpu-card-apdu-link-only", feature = "mpu-fido-reserved-media-link-only")))]
const PUBLIC_FLASH_END: u32 = 0x00040000;




unsafe extern "C" {
    static _stack_end: u32;
}




















































#[cfg(not(feature = "mpu-usb-ccid"))]
#[repr(C, align(4096))]
struct Workspace {
    call: SharedTrustedCallState,
    response: [u8; TRUSTED_RESPONSE_MAX + 32],
    #[cfg(feature = "mpu-usb-hid")]
    hid: CtaphidReportFrontend,
    #[cfg(feature = "mpu-usb-hid")]
    report: [u8; 64],
}
#[cfg(all(feature = "mpu-usb-ccid", not(feature = "mpu-card-apdu-link-only")))]
type Workspace = manekey::boundary::arm_m_frontend::Workspace;
#[cfg(all(feature = "mpu-usb-ccid", not(feature = "mpu-card-apdu-link-only")))]
#[unsafe(link_section = ".mpu_shared")]
static mut WORKSPACE: Workspace = Workspace::new();
#[cfg(feature = "mpu-card-apdu-link-only")]
type CardGateway = manekey::boundary::arm_apdu_gateway::ArmApduGatewaySized<
    'static,
    manekey::boundary::arm_m_mpu::SvcApduCallGate<14>,
    512,
    514,
>;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    not(feature = "mpu-card-only-link-only")
))]
type CardFrontend = manekey::frontend::ingress::external_apdu::ExternalApdu<CardGateway, 512>;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    not(feature = "mpu-card-only-link-only")
))]
type Workspace = manekey::boundary::arm_m_frontend::Workspace<CardFrontend, 526>;
#[cfg(feature = "mpu-card-only-link-only")]
type Workspace = manekey::boundary::arm_m_frontend::CardWorkspace<CardGateway, 526>;
#[cfg(feature = "mpu-card-apdu-link-only")]
#[repr(C)]
struct CardShared {
    frontend: core::mem::MaybeUninit<Workspace>,
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    turn_state: core::mem::MaybeUninit<manekey::boundary::arm_m_frontend::CardRunState>,
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    turn_initialized: bool,
    apdu: core::mem::MaybeUninit<
        manekey::boundary::arm_apdu_gateway::ArmApduWorkspaceSized<512, 514>,
    >,
}
#[cfg(feature = "mpu-card-apdu-link-only")]
#[unsafe(link_section = ".mpu_shared")]
static mut CARD_SHARED: CardShared = CardShared {
    frontend: core::mem::MaybeUninit::uninit(),
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    turn_state: core::mem::MaybeUninit::uninit(),
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    turn_initialized: false,
    apdu: core::mem::MaybeUninit::uninit(),
};
#[cfg(feature = "mpu-card-apdu-link-only")]
static mut CARD_PRIVATE: manekey::boundary::apdu_gateway::PrivateWorkspaceSized<512> =
    manekey::boundary::apdu_gateway::PrivateWorkspaceSized::new();
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    not(feature = "mpu-card-owner-link-only")
))]
struct UnavailableCard;
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    not(feature = "mpu-card-owner-link-only")
))]
impl manekey::frontend::apdu::ApduHandler<()> for UnavailableCard {
    fn handle_apdu<'a>(
        &'a mut self,
        _: &mut (),
        _: &[u8],
    ) -> manekey::frontend::apdu::ApduOutcome<'a> {
        manekey::frontend::apdu::ApduOutcome::Ignored
    }
    fn poll_deferred<'a>(
        &'a mut self,
        _: &mut (),
    ) -> Option<manekey::frontend::apdu::ApduReply<'a>> {
        None
    }
    fn poll_cancel(&mut self, _: &mut ()) {}
    fn owns_pending(&self, _: &()) -> bool {
        false
    }
    fn disconnect(&mut self, _: &mut ()) {}
    fn cancel_exchange(&mut self, _: &mut ()) {}
}
#[cfg(all(
    feature = "mpu-card-apdu-link-only",
    not(feature = "mpu-card-owner-link-only")
))]
static mut CARD_HANDLER: UnavailableCard = UnavailableCard;
#[cfg(feature = "mpu-card-piv-link-only")]
type CardBackend = manekey::piv::p256_backend::P256Backend<
    ap_media_link::Storage<4096>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    Clock,
    3072,
>;
#[cfg(feature = "mpu-card-piv-link-only")]
type CardHandler = manekey_platform_support::piv_only::PivOnlyHandler<
    manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<512>, 512>,
>;
#[cfg(all(feature = "mpu-card-piv-link-only", not(feature = "mpu-card-mailbox-link-only")))]
type CardOwner = manekey::boundary::direct_apdu::DirectApdu<
    CardHandler,
    manekey_platform_support::piv_only::PivOnly<CardBackend>,
>;
#[cfg(all(
    feature = "mpu-card-piv-link-only",
    feature = "mpu-card-openpgp-link-only"
))]
compile_error!("select exactly one MPU card owner");
#[cfg(all(
    feature = "mpu-card-owner-link-only",
    not(any(
        feature = "mpu-card-piv-link-only",
        feature = "mpu-card-openpgp-link-only"
    ))
))]
compile_error!("select an MPU card owner");
#[cfg(feature = "mpu-card-openpgp-link-only")]
type CardBackend = manekey_platform_support::openpgp_only::EccBackend<
    ap_media_link::Storage<8192>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    6144,
>;
#[cfg(feature = "mpu-card-openpgp-link-only")]
type CardHandler = manekey_platform_support::openpgp_only::EccHandler<512, 512>;
#[cfg(all(feature = "mpu-card-openpgp-link-only", not(feature = "mpu-card-mailbox-link-only")))]
type CardOwner = manekey::boundary::direct_apdu::DirectApdu<
    manekey_platform_support::openpgp_only::EccHandler<512, 512>,
    manekey_platform_support::openpgp_only::OpenPgpOnly<CardBackend>,
>;
#[cfg(feature = "mpu-card-piv-link-only")]
type CardContext = manekey_platform_support::piv_only::PivOnly<CardBackend>;
#[cfg(feature = "mpu-card-openpgp-link-only")]
type CardContext = manekey_platform_support::openpgp_only::OpenPgpOnly<CardBackend>;
#[cfg(feature = "mpu-card-mailbox-link-only")]
type CardMailboxEndpoint = manekey::boundary::mailbox::CompactMailboxEndpoint<514, 514, 514>;
#[cfg(feature = "mpu-card-mailbox-link-only")]
type CardOwner = manekey::boundary::apdu_mailbox::Worker<
    CardHandler,
    CardContext,
    514,
    514,
    manekey::boundary::mailbox::CompactWorkerSession<'static, 514, 514, 514>,
    0,
>;
#[cfg(feature = "mpu-card-mailbox-link-only")]
static CARD_MAILBOX: manekey::boundary::apdu_mailbox::Shared<514, 514, CardMailboxEndpoint> =
    manekey::boundary::apdu_mailbox::Shared::with_endpoint(CardMailboxEndpoint::new());
#[cfg(feature = "mpu-card-mailbox-link-only")]
static mut CARD_MAILBOX_FRONTEND: core::mem::MaybeUninit<
    manekey::boundary::apdu_mailbox::Frontend<'static, 514, 514, CardMailboxEndpoint>,
> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-card-mailbox-link-only")]
static CARD_TURN_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);


#[cfg(feature = "mpu-card-mailbox-link-only")]
fn card_mailbox_clock() -> u32 {
    entropy::MILLISECONDS.load(Ordering::Relaxed)
}
#[cfg(feature = "mpu-card-mailbox-link-only")]
fn card_mailbox_usb_events() {
    if CARD_GENERATION.load(Ordering::Acquire) != mpu_usb::generation()
        || manekey::transport::usb::embassy::privileged_pump::abort_pending()
    {
        CARD_MAILBOX.revoke_open_request();
    }
}
#[cfg(feature = "mpu-card-owner-link-only")]
static mut CARD_HANDLER: core::mem::MaybeUninit<CardOwner> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-card-owner-link-only")]
static CARD_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-card-owner-link-only")]
static CARD_GENERATION: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "mpu-card-owner-link-only")]
static CARD_INPUT_GENERATION: AtomicU32 = AtomicU32::new(u32::MAX);

#[cfg(feature = "mpu-card-owner-link-only")]
fn card_commit_guard() -> bool {
    cortex_m::interrupt::free(|_| {
        !NATIVE_RESERVED.load(Ordering::Acquire)
            && CARD_GENERATION.load(Ordering::Relaxed) == mpu_usb::generation()
            && !manekey::transport::usb::embassy::privileged_pump::abort_pending()
    })
}
#[cfg(feature = "mpu-card-owner-link-only")]
static NATIVE: manekey_platform_support::composite_maintenance::Shared =
    manekey_platform_support::composite_maintenance::Shared::new();
#[cfg(feature = "mpu-card-owner-link-only")]
static NATIVE_RESERVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-card-owner-link-only")]
static mut NATIVE_PENDING: Option<manekey_platform_support::composite_maintenance::NativeRequest> =
    None;
#[cfg(feature = "mpu-card-owner-link-only")]
static mut NATIVE_FAULT: bool = false;
#[cfg(feature = "mpu-card-owner-link-only")]
static NATIVE_USB: StaticCell<
    manekey_platform_support::composite_maintenance::UsbHandler<
        &'static manekey_platform_support::composite_maintenance::Shared,
    >,
> = StaticCell::new();

#[cfg(feature = "mpu-card-owner-link-only")]
struct Approved;
#[cfg(feature = "mpu-card-owner-link-only")]
impl manekey::authorization::VerificationProvider for Approved {
    fn begin(
        &mut self,
        _: manekey::authorization::RequestScope,
    ) -> manekey::authorization::VerificationStatus {
        manekey::authorization::VerificationStatus::Verified
    }
    fn poll(&mut self) -> manekey::authorization::VerificationStatus {
        manekey::authorization::VerificationStatus::Denied
    }
    fn cancel(&mut self) {}
}

#[cfg(feature = "mpu-card-owner-link-only")]
fn initialize_native(
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
) -> Result<(), manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    use manekey::authorization::{AuthorizationSession, Operation, VerificationFlow};
    let owner = unsafe { (&mut *core::ptr::addr_of_mut!(CARD_HANDLER)).assume_init_mut() };
    let session = AuthorizationSession::new(request.owner, 1);
    let scope = session
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let now = u64::from(entropy::MILLISECONDS.load(Ordering::Relaxed));
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, now, 1000)
        .map_err(|_| ObjectError::Denied)?;
    let grant = flow
        .poll(scope, now)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
    let context = owner.with_idle_context(|context| {
        initialize_native_context(context, request, &session, grant, now)
    });
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    let context = owner.idle_context(&CARD_MAILBOX).map(|context| {
        initialize_native_context(context, request, &session, grant, now)
    });
    context.ok_or(ObjectError::Denied)?
}

#[cfg(feature = "mpu-card-owner-link-only")]
fn initialize_native_context(
    context: &mut CardContext,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now: u64,
) -> Result<(), manekey::application::ObjectError> {
            #[cfg(feature = "mpu-card-piv-link-only")]
            {
                manekey_platform_support::native_maintenance::piv(
                    &mut context.piv,
                    request,
                    session,
                    grant,
                    now,
                )
            }
            #[cfg(feature = "mpu-card-openpgp-link-only")]
            {
                manekey_platform_support::native_maintenance::openpgp(
                    &mut context.openpgp,
                    request,
                    session,
                    grant,
                    now,
                )
            }
}

#[cfg(feature = "mpu-card-owner-link-only")]
fn service_native(kernel: &mut Kernel) {
    use manekey::authorization::request_queue::Status;
    use manekey::frontend::apdu::ApduHandler;
    use manekey::presence::{PresenceCondition, PresenceStatus, PresenceUiHint, UserPresence};
    use manekey_platform_support::composite_maintenance::Command;
    let pending = unsafe { &mut *core::ptr::addr_of_mut!(NATIVE_PENDING) };
    let fault = unsafe { &mut *core::ptr::addr_of_mut!(NATIVE_FAULT) };
    if !*fault && pending.is_none() && CARD_READY.load(Ordering::Acquire) {
        let owner = unsafe { (&mut *core::ptr::addr_of_mut!(CARD_HANDLER)).assume_init_mut() };
        #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
        let idle = !owner.owns_pending(&());
        #[cfg(feature = "mpu-card-mailbox-link-only")]
        let idle = owner.is_idle(&CARD_MAILBOX);
        if idle {
            if let Some(request) = NATIVE.take_mark_active(&NATIVE_RESERVED) {
                #[cfg(feature = "mpu-card-piv-link-only")]
                let expected = manekey::application::ApplicationId::Piv;
                #[cfg(feature = "mpu-card-openpgp-link-only")]
                let expected = manekey::application::ApplicationId::OpenPgp;
                if request.owner == expected
                    && matches!(request.command, Command::Initialize { .. })
                    && (cfg!(any()                        ) || !kernel.presence.is_present())
                    && kernel.presence.begin_confirmation(PresenceCondition::Touch)
                {
                    ui::STATUS.set(PresenceUiHint::TouchRequired);
                    *pending = Some(request);
                } else {
                    NATIVE.complete(request.owner, request.ticket, Status::Denied);
                    NATIVE_RESERVED.store(false, Ordering::Release);
                }
            }
        }
    }
    if let Some(request) = pending.as_ref() {
        let status = if !NATIVE.is_live(request.owner, request.ticket) {
            Some(Status::Denied)
        } else {
            match kernel.presence.poll() {
                PresenceStatus::Pending => None,
                PresenceStatus::TimedOut => Some(Status::Denied),
                PresenceStatus::Confirmed => {
                    let result = NATIVE.commit_if_live(request.owner, request.ticket, || {
                        initialize_native(request)
                    });
                    if matches!(result, Some(Err(_))) {
                        *fault = true;
                    }
                    Some(match result {
                        Some(Ok(())) => Status::Success,
                        None | Some(Err(manekey::application::ObjectError::Denied)) => {
                            Status::Denied
                        }
                        Some(Err(_)) => Status::Failed,
                    })
                }
            }
        };
        if let Some(status) = status {
            let request = pending.take().unwrap();
            kernel.presence.cancel();
            ui::STATUS.set(PresenceUiHint::Idle);
            NATIVE.complete(request.owner, request.ticket, status);
            if !*fault {
                NATIVE_RESERVED.store(false, Ordering::Release);
            }
        }
    }
}

#[cfg(feature = "mpu-card-piv-link-only")]
fn open_card(keys: ap_roots::Keys, rng: HmacDrbgEntropy<entropy::SceEntropy>, setup: bool) {
    use manekey::application::{ApplicationId, ObjectBackend, ObjectKind};
    let storage = ap_media_link::piv_storage(&keys.wrapping).expect("PIV geometry");
    let mut objects = manekey::application::snapshot::ObjectSnapshot::<_, 3072>::open(
        storage,
        ApplicationId::Piv,
    )
    .expect("PIV media");
    for id in [
        manekey::piv::PIN_STATE_OBJECT,
        manekey::piv::ADMIN_KEY_OBJECT,
    ] {
        if !setup {
            assert_eq!(
                objects.kind(ApplicationId::Piv, id),
                Ok(ObjectKind::PrivateState),
                "existing PIV metadata"
            );
        }
    }
    let backend = CardBackend::new(objects, keys.root, rng, Clock);
    let handler = manekey_platform_support::piv_only::PivOnlyHandler(
        manekey::piv::PivApplication::<512>::new(manekey::piv::Interface::Contact)
            .with_chaining::<512>(),
    );
    unsafe {
        #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
        CardOwner::init_in_place(
            &mut *core::ptr::addr_of_mut!(CARD_HANDLER),
            handler,
            manekey_platform_support::piv_only::PivOnly::new(backend),
        )
        .set_commit_guard(card_commit_guard);
        #[cfg(feature = "mpu-card-mailbox-link-only")]
        CardOwner::init_in_place(
            &mut *core::ptr::addr_of_mut!(CARD_HANDLER),
            handler,
            manekey_platform_support::piv_only::PivOnly::new(backend),
        );
    }
    CARD_READY.store(true, Ordering::Release);
}

#[cfg(feature = "mpu-card-openpgp-link-only")]
fn open_card(keys: ap_roots::Keys, rng: HmacDrbgEntropy<entropy::SceEntropy>, setup: bool) {
    let storage = ap_media_link::openpgp_storage(&keys.wrapping).expect("OpenPGP geometry");
    let objects = manekey::application::snapshot::ObjectSnapshot::<_, 6144>::open(
        storage,
        manekey::application::ApplicationId::OpenPgp,
    )
    .expect("OpenPGP media");
    let backend = if setup {
        CardBackend::open_ecc_only(objects, keys.root, rng).expect("OpenPGP setup")
    } else {
        CardBackend::open_existing_ecc_only(objects, keys.root, rng).expect("existing OpenPGP")
    };
    let handler = manekey_platform_support::openpgp_only::OpenPgpOnlyHandler(
        manekey::openpgp::OpenPgpApplication::<512>::new().with_chaining::<512>(),
    );
    unsafe {
        #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
        CardOwner::init_in_place(
            &mut *core::ptr::addr_of_mut!(CARD_HANDLER),
            handler,
            manekey_platform_support::openpgp_only::OpenPgpOnly::new(backend),
        )
        .set_commit_guard(card_commit_guard);
        #[cfg(feature = "mpu-card-mailbox-link-only")]
        CardOwner::init_in_place(
            &mut *core::ptr::addr_of_mut!(CARD_HANDLER),
            handler,
            manekey_platform_support::openpgp_only::OpenPgpOnly::new(backend),
        );
    }
    CARD_READY.store(true, Ordering::Release);
}

#[cfg(feature = "mpu-card-owner-link-only")]
#[inline(never)]
fn initialize_card(kernel: &mut Kernel) {
    let mut card_rng = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
    let card_flash = FLASH.init(core::cell::RefCell::new(unsafe {
        data_flash::DataFlash::new()
    }));
    card_flash
        .borrow_mut()
        .prepare_code_flash_clock()
        .expect("FlashIF clock setup");
    #[cfg(any(
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only"
    ))]
    let setup = {
        #[cfg(feature = "mpu-card-piv-mutation-link-only")]
        let blank = ap_media_link::piv_media_physically_blank;
        #[cfg(feature = "mpu-card-openpgp-mutation-link-only")]
        let blank = ap_media_link::openpgp_media_physically_blank;
        let mut future = core::pin::pin!(ap_bootstrap::authorize_blank_media(
            card_flash,
            &mut card_rng,
            &mut kernel.presence,
            &ui::STATUS,
            blank,
        ));
        loop {
            ui::update_led(&mut kernel.led);
            if let core::task::Poll::Ready(result) = embassy_futures::poll_once(future.as_mut()) {
                break result;
            }
        }
    };
    #[cfg(not(any(
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only"
    )))]
    let setup = false;
    let assets =
        wrapped_keys::open(card_flash, &mut card_rng, false).expect("existing root journal");
    let root = assets.load_root().expect("existing root");
    #[cfg(feature = "mpu-card-piv-link-only")]
    let keys = ap_roots::piv(&root).expect("PIV root");
    #[cfg(feature = "mpu-card-openpgp-link-only")]
    let keys = ap_roots::openpgp(&root).expect("OpenPGP root");
    open_card(keys, card_rng, setup);
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    unsafe {
        (*core::ptr::addr_of_mut!(CARD_MAILBOX_FRONTEND)).write(
            manekey::boundary::apdu_mailbox::Frontend::new(&CARD_MAILBOX, card_mailbox_clock, 20_000)
                .expect("card mailbox"),
        );
    }
}
#[cfg(not(feature = "mpu-usb-ccid"))]
#[unsafe(link_section = ".mpu_shared")]
static mut WORKSPACE: Workspace = Workspace {
    call: SharedTrustedCallState::new(),
    response: [0; TRUSTED_RESPONSE_MAX + 32],
    #[cfg(feature = "mpu-usb-hid")]
    hid: CtaphidReportFrontend::new(),
    #[cfg(feature = "mpu-usb-hid")]
    report: [0; 64],
};
#[repr(C, align(8))]
struct Stack([u8; PSP_BYTES]);
#[unsafe(link_section = ".mpu_psp")]
#[used]
static mut STACK: Stack = Stack([0; PSP_BYTES]);

unsafe fn region(index: u32, base: u32, size_log2: u32, access: u32, xn: bool) {
    let rasr = manekey::boundary::armv7_m_mpu::normal_region_rasr(base, size_log2, access, xn)
        .expect("invalid MPU region");
    let mpu = unsafe { &*cortex_m::peripheral::MPU::PTR };
    unsafe {
        mpu.rnr.write(index);
        mpu.rbar.write(base);
        mpu.rasr.write(rasr);
    }
}

#[entry]
fn main() -> ! {
    #[cfg(feature = "mpu-card-only-link-only")]
    unsafe {
        unsafe extern "C" {
            static __mpu_ram_flash_start: u8;
            static __mpu_ram_flash_end: u8;
            static __mpu_ram_flash_load: u8;
        }
        let start = core::ptr::addr_of!(__mpu_ram_flash_start) as usize;
        let end = core::ptr::addr_of!(__mpu_ram_flash_end) as usize;
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(__mpu_ram_flash_load), start as *mut u8, end - start,
        );
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
    #[cfg(feature = "mpu-card-owner-link-only")]
    core::hint::black_box(open_card as fn(_, _, _));
    #[cfg(all(
        feature = "mpu-card-apdu-link-only",
        feature = "ap-existing-core-experimental"
    ))]
    core::hint::black_box(core::ptr::addr_of_mut!(CARD_HEAP_SPACE));
    #[cfg(all(not(any(feature = "mpu-piv-product", feature = "mpu-openpgp-product", feature = "mpu-fido-coexist-product")), any(
        feature = "ap-root-contract-experimental",
        feature = "mpu-card-apdu-link-only",
        feature = "mpu-fido-reserved-media-link-only"
    )))]
    core::hint::black_box(&MANEKEY_RA4M1_LINK_ONLY);
    #[cfg(all(feature = "mpu-card-apdu-link-only", not(feature = "mpu-card-runtime-probe")))]
    if core::hint::black_box(true) {
        loop {
            cortex_m::asm::wfi();
        }
    }
    initialize();
    #[cfg(feature = "mpu-card-owner-link-only")]
    unsafe {
        initialize_card(&mut *KERNEL_PTR)
    };
    prepare_windows();
    #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
    unsafe {
        enter_unprivileged();
    }
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    card_cooperative_run()
}

#[cfg(all(not(any(feature = "mpu-piv-product", feature = "mpu-openpgp-product", feature = "mpu-fido-coexist-product")), any(
    feature = "ap-root-contract-experimental",
    feature = "mpu-card-apdu-link-only",
    feature = "mpu-fido-reserved-media-link-only"
)))]
#[unsafe(no_mangle)]
pub static MANEKEY_RA4M1_LINK_ONLY: u32 = 0x4d4b4c4f;

// Release the initialization frame after moving service/driver state to statics.
#[inline(never)]
fn initialize() {
    #[cfg(feature = "mpu-card-owner-link-only")]
    unsafe {

        CARD_HEAP.init(core::ptr::addr_of_mut!(CARD_HEAP_SPACE) as usize, CARD_HEAP_BYTES);


    }



    boot::prepare_app_interrupts();
    let p = ra_hal::init(Default::default());
    let mut uart = sci2::Sci2::new(p.SCI2, p.P302, p.P301);
    #[cfg(feature = "mpu-usb-ccid")]
    uart.start_buffered();
    #[cfg(not(feature = "physical-up"))]
    uart.write(b"RA4M1 MPU Internal boot Always-UP\r\n");
    #[cfg(feature = "physical-up")]
    uart.write(b"RA4M1 MPU Internal boot physical-UP\r\n");






    #[cfg(not(feature = "physical-up"))]
    let (presence, status) = (AlwaysPresent, &STATUS);
    #[cfg(feature = "physical-up")]
    let (presence, status, led) = {

        use ra_hal::gpio::Input;
        #[cfg(all(feature = "board-nano-r4", not(any()                        )))]
        let button = Input::new_with_pull_up(p.P105, true);
        #[cfg(all(not(feature = "board-nano-r4"), not(any()                        )))]
        let button = Input::new_with_pull_up(p.P201, true);
        #[cfg(feature = "board-nano-r4")]
        let led = boot::board::led(p.P204);
        #[cfg(not(feature = "board-nano-r4"))]
        let led = boot::board::led(p.P011);

        let presence = ui::physical_presence(button);


        (presence, &ui::STATUS, led)
    };
    entropy::start_watchdog();
    unsafe {
        cortex_m::interrupt::enable();
    }
    #[cfg(not(feature = "mpu-card-only-link-only"))]
    let mut rng = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();


    #[cfg(not(feature = "mpu-card-only-link-only"))]
    let flash = FLASH.init(core::cell::RefCell::new(unsafe {
        data_flash::DataFlash::new()
    }));
    #[cfg(not(feature = "mpu-card-only-link-only"))]
    let mut records = Storage::new(storage::Journal::credentials(flash));
    #[cfg(not(feature = "mpu-card-only-link-only"))]
    let keys = key_store::open(flash, &mut rng, &mut records).expect("RA managed keys");


    let kernel = KERNEL.init_with(|| Kernel {
        #[cfg(not(feature = "mpu-card-only-link-only"))]
        dispatcher: TrustedDispatcher::new_with_transports_and_presence_observer(
            records,
            presence,
            UnavailableUserVerification,
            Pin::new_with_crypto_and_clock(
                JournaledPinUvAuthStorage::new(storage::Journal::pin(flash)),
                pin_crypto::client_pin(),
                Clock,
            ),
            keys,
            rng,
            {
                #[cfg(feature = "mpu-usb-hid")]
                {
                    manekey::transport::USB_TRANSPORTS
                }
                #[cfg(not(feature = "mpu-usb-hid"))]
                {
                    &[]
                }
            },
            UiPresenceObserver::new(NoPresenceObserver, status),
        ),
        uart,
        #[cfg(feature = "mpu-card-owner-link-only")]
        presence,
        #[cfg(feature = "physical-up")]
        led,
    });
    unsafe {
        KERNEL_PTR = kernel;
    }
    #[cfg(feature = "mpu-usb-hid")]
    {
        cortex_m::interrupt::disable();
        let driver = ra_hal::usb::Usbfs::new(p.USBFS, p.P914, p.P915, p.P407, mpu_usb::Irqs);
        #[cfg(not(feature = "mpu-card-only-link-only"))]
        mpu_usb::start(driver);
        #[cfg(all(
            feature = "mpu-card-only-link-only",
            not(feature = "mpu-card-owner-link-only")
        ))]
        mpu_usb::start_with_ccid_profile(driver, "ManeKey RA4M1 MPU Card", "ra4m1-card", 526);
        #[cfg(feature = "mpu-card-owner-link-only")]
        mpu_usb::start_with_ccid_handler(
            driver,
            "ManeKey RA4M1 MPU Card",
            "ra4m1-card",
            526,
            NATIVE_USB
                .init(manekey_platform_support::composite_maintenance::UsbHandler::new(&NATIVE)),
        );
    }
    #[cfg(feature = "mpu-usb-hid")]
    unsafe {
        // USB must preempt the SVC pump; SysTick retains the highest priority.
        let mut core = cortex_m::Peripherals::steal();
        core.NVIC.set_priority(ra_hal::interrupt::IEL2, 0x40);
        #[cfg(not(feature = "mpu-card-owner-link-only"))]
        core.SCB
            .set_priority(cortex_m::peripheral::scb::SystemHandler::PendSV, 0xf0);
        #[cfg(feature = "mpu-card-owner-link-only")]
        {
            core.SCB
                .set_priority(cortex_m::peripheral::scb::SystemHandler::SVCall, 0x80);
            core.SCB
                .set_priority(cortex_m::peripheral::scb::SystemHandler::PendSV, 0x60);
        }
        cortex_m::interrupt::enable();
    }
}

#[inline(never)]
fn prepare_windows() {
    // NOLOAD windows must be explicitly initialized before publication; no old
    // product stack or private state is exposed to the next unprivileged image.
    unsafe {
        #[cfg(feature = "mpu-card-mailbox-link-only")]
        {
            // The disposable U-thread trampoline does not save FP state.
            // CP10/CP11 remain available to privileged code only.
            let cpacr = 0xe000_ed88 as *mut u32;
            cpacr.write_volatile((cpacr.read_volatile() & !(0xf << 20)) | (0x5 << 20));
            cortex_m::asm::dsb();
            cortex_m::asm::isb();
        }
        #[cfg(all(feature = "mpu-usb-ccid", not(feature = "mpu-card-apdu-link-only")))]
        core::ptr::addr_of_mut!(WORKSPACE).write(Workspace::new());
        #[cfg(feature = "mpu-card-apdu-link-only")]
        {
            let shared = &mut *core::ptr::addr_of_mut!(CARD_SHARED);
            #[cfg(feature = "mpu-card-mailbox-link-only")]
            core::ptr::addr_of_mut!(shared.turn_initialized).write(false);
            let apdu = shared
                .apdu
                .write(manekey::boundary::arm_apdu_gateway::ArmApduWorkspaceSized::new());
            let gate = manekey::boundary::arm_m_mpu::SvcApduCallGate::<14>::new();
            let gateway =
                manekey::boundary::arm_apdu_gateway::ArmApduGatewaySized::with_gate(gate, apdu);
            #[cfg(not(feature = "mpu-card-only-link-only"))]
            Workspace::init_in_place(
                &mut shared.frontend,
                manekey::frontend::ingress::external_apdu::ExternalApdu::new(gateway),
            );
            #[cfg(feature = "mpu-card-only-link-only")]
            Workspace::init_in_place(&mut shared.frontend, gateway);
        }
        #[cfg(not(feature = "mpu-usb-ccid"))]
        core::ptr::addr_of_mut!(WORKSPACE).write(Workspace {
            call: SharedTrustedCallState::new(),
            response: [0; TRUSTED_RESPONSE_MAX + 32],
            #[cfg(feature = "mpu-usb-hid")]
            hid: CtaphidReportFrontend::new(),
            #[cfg(feature = "mpu-usb-hid")]
            report: [0; 64],
        });







        for index in 0..(U_END - PSP_START) / 4 {
            (PSP_START as *mut u32)
                .add(index as usize)
                .write_volatile(0);
        }


        let mpu = &*cortex_m::peripheral::MPU::PTR;
        assert_eq!((mpu._type.read() >> 8) & 0xff, 8);
        mpu.ctrl.write(0);
        for i in 0..8 {
            mpu.rnr.write(i);
            mpu.rasr.write(0);
        }
        region(0, 0, 18, 6, false); // Code is public RO; no unprivileged code writes.
        region(1, 0x20000000, 15, 1, true); // All RAM private by default.
        #[cfg(not(feature = "mpu-card-only-link-only"))]
        region(2, SHARED.start, 12, 3, true);
        #[cfg(feature = "mpu-card-only-link-only")]
        region(2, SHARED.start, 11, 3, true);
        region(3, 0x20007000, 12, 3, true);
        region(4, U_END, boot::board::RESERVED_REGION_LOG2, 1, true);
        #[cfg(any(feature = "mpu-card-apdu-link-only", feature = "mpu-fido-reserved-media-link-only"))]
        region(5, 0x00038000, 15, 1, true); // Card media is privileged-only.
        #[cfg(feature = "mpu-card-only-link-only")]
        {
            unsafe extern "C" { static __mpu_ram_flash_start: u8; }
            region(6, core::ptr::addr_of!(__mpu_ram_flash_start) as u32, 9, 5, false);
        }
        mpu.ctrl.write(5); // MMIO/Data Flash absent from U map; privileged default map only.
        (*cortex_m::peripheral::SCB::PTR)
            .shcsr
            .modify(|v| v | (1 << 16));
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
    unsafe { &mut (*KERNEL_PTR).uart }.write(b"RA4M1 MPU windows ready\r\n");
}

#[unsafe(naked)]
unsafe extern "C" fn enter_unprivileged() -> ! {
    core::arch::naked_asm!(
        "ldr r0, ={stack_top}",
        "msr psp, r0",
        "movs r0, #3",
        "msr control, r0",
        "isb",
        "b unprivileged_frontend",
        stack_top = const U_END,
    );
}

fn syscall<const N: u8>(arg0: u32, arg1: u32) -> u32 {
    let result: u32;
    unsafe {
        core::arch::asm!("svc {number}", number = const N, inout("r0") arg0 => result, in("r1") arg1);
    }
    result
}

#[cfg(feature = "mpu-card-mailbox-link-only")]
unsafe extern "C" fn card_user_turn(_: u32, _: u32) -> ! {
    let shared = core::ptr::addr_of_mut!(CARD_SHARED);
    let initialized = unsafe { core::ptr::addr_of_mut!((*shared).turn_initialized) };
    let state = unsafe { core::ptr::addr_of_mut!((*shared).turn_state) };
    let frontend = unsafe { core::ptr::addr_of_mut!((*shared).frontend) };
    if unsafe { !initialized.read() } {


        unsafe { (*state).write(manekey::boundary::arm_m_frontend::CardRunState::new()) };
        unsafe { initialized.write(true) };
    }
    unsafe {
        manekey::boundary::arm_m_frontend::step_card(
            (*frontend).assume_init_mut(), (*state).assume_init_mut(),
        );
    }
    let _ = syscall::<15>(0, 0);
    loop { cortex_m::asm::udf(); }
}

#[cfg(feature = "mpu-card-mailbox-link-only")]
#[inline(never)]
fn card_cooperative_run() -> ! {
    loop {
        card_cooperative_turn();
    }
}

#[cfg(feature = "mpu-card-mailbox-link-only")]
fn card_cooperative_turn() {
    let (primask, basepri, faultmask): (u32, u32, u32);
    unsafe {
        core::arch::asm!("mrs {p}, primask", "mrs {b}, basepri", "mrs {f}, faultmask",
            p = out(reg) primask, b = out(reg) basepri, f = out(reg) faultmask,
            options(nomem, nostack));
    }
    if primask != 0 || basepri != 0 || faultmask != 0 || CARD_TURN_ACTIVE.swap(true, Ordering::AcqRel) {
        fail();
    }
    unsafe { manekey::boundary::arm_m_thread_once::run(card_user_turn, U_END, 0, 0) };
    if CARD_TURN_ACTIVE.load(Ordering::Acquire) { fail(); }


    service_native(unsafe { &mut *KERNEL_PTR });
    card_mailbox_usb_events();
    let owner = unsafe { (&mut *core::ptr::addr_of_mut!(CARD_HANDLER)).assume_init_mut() };

    let result = owner.pump(&CARD_MAILBOX, card_mailbox_clock);

















    if result.is_err() { fail(); }
}
















#[cfg(not(feature = "mpu-usb-ccid"))]
fn write_uart(bytes: &[u8]) {
    let _ = syscall::<2>(bytes.as_ptr() as u32, bytes.len() as u32);
}

#[unsafe(no_mangle)]
extern "C" fn unprivileged_frontend() -> ! {


    #[cfg(all(feature = "mpu-usb-ccid", not(feature = "mpu-card-apdu-link-only")))]
    unsafe {
        manekey::boundary::arm_m_frontend::run(&mut *core::ptr::addr_of_mut!(WORKSPACE))
    }
    #[cfg(all(
        feature = "mpu-card-apdu-link-only",
        not(feature = "mpu-card-only-link-only")
    ))]
    unsafe {
        manekey::boundary::arm_m_frontend::run_with_apdu(
            (&mut *core::ptr::addr_of_mut!(CARD_SHARED))
                .frontend
                .assume_init_mut(),
        )
    }
    #[cfg(feature = "mpu-card-only-link-only")]
    unsafe {
        manekey::boundary::arm_m_frontend::run_card(
            (&mut *core::ptr::addr_of_mut!(CARD_SHARED))
                .frontend
                .assume_init_mut(),
        )
    }
    #[cfg(not(feature = "mpu-usb-ccid"))]
    old_frontend()
}
#[cfg(not(feature = "mpu-usb-ccid"))]
fn old_frontend() -> ! {
    let workspace = unsafe { &mut *core::ptr::addr_of_mut!(WORKSPACE) };
    let backend = unsafe {
        SharedTrustedCallBackend::with_gate(
            &mut workspace.call,
            manekey::boundary::armv7_m_mpu::SvcTrustedCallGate,
        )
    };
    let mut arbiter = IngressArbiter::new(backend);
    let mut frontend = InterconnectCtap2Frontend::<{ TRUSTED_RESPONSE_MAX + 32 }>::new(0);
    #[cfg(feature = "mpu-usb-hid")]
    let usb_ingress = IngressId::new(IngressKind::UsbHid, 0);
    #[cfg(feature = "mpu-usb-hid")]
    let mut generation = syscall::<10>(0, 0);
    #[cfg(feature = "mpu-usb-hid")]
    let mut last_poll = syscall::<5>(0, 0);
    loop {
        let _ = frontend.poll_cancel(&mut arbiter);
        #[cfg(feature = "mpu-usb-hid")]
        {
            let next_generation = syscall::<10>(0, 0);
            if generation != next_generation {
                workspace.hid.on_link_lost(&mut arbiter, usb_ingress);
                generation = next_generation;
            }
            if workspace.hid.current_report().is_none()
                && syscall::<8>(workspace.report.as_mut_ptr() as u32, generation) == 64
            {
                workspace
                    .hid
                    .handle_report(&mut arbiter, usb_ingress, workspace.report);
            }
            let now = syscall::<5>(0, 0);
            // poll() replaces the egress queue, including with an empty result.
            // Drain every response first, even when crypto crossed a tick.
            if workspace.hid.current_report().is_none() && now.wrapping_sub(last_poll) >= 100 {
                workspace.hid.poll(&mut arbiter, usb_ingress);
                last_poll = now;
            }
            if let Some(report) = workspace.hid.current_report() {
                if syscall::<9>(report.as_ptr() as u32, generation) == trusted_status::OK {
                    workspace.hid.advance_report();
                }
            }
        }
        let value = syscall::<1>(0, 0);
        if value == u32::MAX {
            continue;
        }
        let byte = value as u8;















        match frontend.push_byte(&mut arbiter, byte, &mut workspace.response) {
            Ok(Some(InterconnectCtap2Outcome::Response { len })) => {
                write_uart(&workspace.response[..len])
            }
            Err(_) => frontend.disconnect(&mut arbiter),
            _ => {}
        }
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[cfg(not(feature = "mpu-card-mailbox-link-only"))]
unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!("mrs r0, psp", "mov r1, lr", "b svc_handler");
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[cfg(feature = "mpu-card-mailbox-link-only")]
unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!(
        "mrs r0, psp", "mov r1, lr", "push {{r3,lr}}", "bl svc_handler", "pop {{r3,lr}}",
        "ldr r1, =0xfffffff9", "cmp r0, r1", "bne 2f", "movs r1, #0",
        "msr control, r1", "isb", "2:", "mov lr, r0", "bx lr"
    );
}

#[unsafe(no_mangle)]
extern "C" fn svc_handler(stack: u32, exception_return: u32) -> u32 {
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    if exception_return != manekey::boundary::arm_m_thread_once::UNPRIVILEGED_PSP_RETURN
        || !CARD_TURN_ACTIVE.load(Ordering::Acquire)
    {
        fail();
    }
    // Only thread/PSP callers are admitted. The exception frame is untrusted;
    // check its complete basic/FP span before using stacked arguments or PC.
    let Some(frame) = manekey::boundary::armv7_m_mpu::checked_psp_frame(
        stack,
        exception_return,
        PSP_START,
        U_END,
    ) else {
        fail();
    };
    let frame = frame as *mut u32;
    let pc = unsafe { frame.add(6).read() };
    let xpsr = unsafe { frame.add(7).read() };
    if !manekey::boundary::armv7_m_mpu::valid_thread_xpsr(frame as u32, U_END, xpsr) {
        fail();
    }
    if pc & 1 != 0 || !(0x4002..PUBLIC_FLASH_END).contains(&pc) {
        fail();
    }
    let instruction = unsafe { ((pc - 2) as *const u16).read() };
    let Some(svc) = manekey::boundary::arm_m_mpu::svc_number(instruction) else {
        fail();
    };
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    if svc == 15 {
        if !CARD_TURN_ACTIVE.swap(false, Ordering::AcqRel) { fail(); }
        return manekey::boundary::arm_m_thread_once::PRIVILEGED_MSP_RETURN;
    }
    let kernel = unsafe { &mut *KERNEL_PTR };






    #[cfg(feature = "mpu-usb-hid")]
    cortex_m::peripheral::SCB::set_pendsv();
    let arg0 = unsafe { frame.read() };
    let arg1 = unsafe { frame.add(1).read() };


    let result = match svc {
        #[cfg(not(feature = "mpu-card-only-link-only"))]
        0 => unsafe { dispatch_trusted_call_from_shared(SHARED, arg0, &mut kernel.dispatcher) },
        1 => {
            #[cfg(feature = "mpu-usb-ccid")]
            {
                kernel.uart.read_event()
            }
            #[cfg(not(feature = "mpu-usb-ccid"))]
            {
                kernel.uart.read().map(u32::from).unwrap_or(u32::MAX)
            }
        }
        2 => {
            // The CPU is paused in SVC, DMA is not used, and every transmitted
            // byte must be caller-readable shared/PSP or public code Flash.
            let end = arg0.checked_add(arg1);
            let allowed = arg1 <= (TRUSTED_RESPONSE_MAX + 32) as u32
                && end.is_some_and(|end| {
                    (arg0 >= SHARED.start && end <= U_END)
                        || (arg0 >= 0x4000 && end <= PUBLIC_FLASH_END)
                });
            if allowed {
                kernel.uart.write(unsafe {
                    core::slice::from_raw_parts(arg0 as *const u8, arg1 as usize)
                });
                trusted_status::OK
            } else {
                trusted_status::INVALID_REQUEST
            }
        }













        5 => {
            #[cfg(all(feature = "mpu-card-owner-link-only", not(feature = "mpu-card-mailbox-link-only")))]
            service_native(kernel);
            entropy::MILLISECONDS.load(Ordering::Relaxed)
        }




        #[cfg(feature = "mpu-usb-hid")]
        8 | 9 => {
            // Fixed-size report only. Never let a driver retain a U pointer.
            if arg0 < SHARED.start || arg0.checked_add(64).is_none_or(|end| end > SHARED.end) {
                trusted_status::INVALID_REQUEST
            } else if arg1 != mpu_usb::generation() {
                trusted_status::BUSY
            } else if svc == 8 {
                if let Some(report) = mpu_usb::receive() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(report.as_ptr(), arg0 as *mut u8, 64);
                    }
                    64
                } else {
                    0
                }
            } else {
                let mut report = [0; 64];
                unsafe {
                    core::ptr::copy_nonoverlapping(arg0 as *const u8, report.as_mut_ptr(), 64);
                }
                if mpu_usb::send(report) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
        }
        #[cfg(feature = "mpu-usb-hid")]
        10 => mpu_usb::generation(),
        #[cfg(feature = "mpu-usb-ccid")]
        11 | 12 => {
            type Packet = manekey::transport::boundary_link::CopyPacket<64>;
            if arg0 & 3 != 0
                || arg0 < SHARED.start
                || arg0
                    .checked_add(core::mem::size_of::<Packet>() as u32)
                    .is_none_or(|end| end > SHARED.end)
            {
                trusted_status::INVALID_REQUEST
            } else if arg1 != mpu_usb::generation() {
                trusted_status::BUSY
            } else if svc == 11 {
                if let Some(packet) = mpu_usb::receive_ccid() {
                    let received = packet.len + 1; // Shared ABI: zero means no packet, one is ZLP.
                    #[cfg(feature = "mpu-card-owner-link-only")]
                    CARD_INPUT_GENERATION.store(arg1, Ordering::Relaxed);
                    unsafe {
                        (arg0 as *mut Packet).write(packet);
                    }
                    received
                } else {
                    0
                }
            } else {
                let packet = unsafe { (arg0 as *const Packet).read() };
                mpu_usb::send_ccid(packet)
            }
        }
        #[cfg(feature = "mpu-usb-ccid")]
        13 => mpu_usb::take_abort(),
        #[cfg(all(
            feature = "mpu-card-apdu-link-only",
            not(feature = "mpu-card-owner-link-only")
        ))]
        14 => unsafe {
            manekey::boundary::apdu_gateway::dispatch_from_shared_bounded_with_admission(
                SHARED,
                arg0,
                &mut *core::ptr::addr_of_mut!(CARD_HANDLER),
                &mut (),
                &mut *core::ptr::addr_of_mut!(CARD_PRIVATE),
                512,
                514,
                |_| true,
            )
        },
        #[cfg(feature = "mpu-card-owner-link-only")]
        14 => unsafe {
            if CARD_READY.load(Ordering::Acquire) {
                use manekey::frontend::apdu::ApduHandler;
                #[cfg(not(feature = "mpu-card-mailbox-link-only"))]
                let owner = (&mut *core::ptr::addr_of_mut!(CARD_HANDLER)).assume_init_mut();
                #[cfg(feature = "mpu-card-mailbox-link-only")]
                let owner = (&mut *core::ptr::addr_of_mut!(CARD_MAILBOX_FRONTEND)).assume_init_mut();
                let idle = !owner.owns_pending(&());
                manekey::boundary::apdu_gateway::dispatch_from_shared_bounded_with_admission(
                    SHARED,
                    arg0,
                    owner,
                    &mut (),
                    &mut *core::ptr::addr_of_mut!(CARD_PRIVATE),
                    512,
                    514,
                    |operation| {
                        if NATIVE_RESERVED.load(Ordering::Acquire) {
                            return false;
                        }
                        if idle
                            && operation
                                == manekey::boundary::apdu_gateway::apdu_operation::APDU_SUBMIT
                        {
                            CARD_GENERATION.store(
                                CARD_INPUT_GENERATION.load(Ordering::Relaxed),
                                Ordering::Relaxed,
                            );
                        }
                        true
                    },
                )
            } else {
                trusted_status::BUSY
            }
        },
        _ => trusted_status::INVALID_OPERATION,
    };
    #[cfg(feature = "physical-up")]
    ui::update_led(&mut kernel.led);
    unsafe {
        frame.write(result);
    }
    exception_return
}

fn fail() -> ! {
    cortex_m::interrupt::disable();








    loop {
        cortex_m::asm::wfi();
    }
}

#[cortex_m_rt::exception]
unsafe fn MemoryManagement() {
    fail()
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {










    let _ = info;
    fail()
}
