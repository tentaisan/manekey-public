
#![no_std]
#![no_main]



use core::{cell::RefCell, sync::atomic::AtomicBool};
use embassy_sync::blocking_mutex::Mutex;
#[cfg(not(feature = "direct-card-link-only"))]
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_usb::{Builder, Config};
use manekey::{
    application::{ApplicationId, snapshot::ObjectSnapshot},
    authorization::AuthorizationClock,
    crypto_service::entropy::HmacDrbgEntropy,
    frontend::ingress::{
        IngressArbiter,
        external_apdu::{ExternalApdu, FidoGate},
    },
    transport::usb::embassy::{
        CcidIoBuffers, CcidUsbClass, CcidUsbState, SharedUsbArbiter, run_ccid_ingress_loop,
    },
};
#[cfg(not(feature = "direct-card-link-only"))]
use manekey::boundary::apdu_mailbox::{Frontend, Shared, Worker};
#[cfg(any(
    feature = "piv-ecc-ap-only-experimental",
    feature = "piv-cooperative-ap-only-experimental"
))]
use manekey::{
    application::{ObjectBackend, ObjectKind},
    piv::{PivApplication, p256_backend::P256Backend},
};
#[cfg(feature = "piv-cooperative-ap-only-experimental")]
use manekey_mbedtls_rsa::CooperativeProvider;
#[cfg(any(
    feature = "piv-ecc-ap-only-experimental",
    feature = "piv-cooperative-ap-only-experimental"
))]
use manekey_platform_support::piv_only::{PivOnly, PivOnlyHandler};
use ra_hal::interrupt;
use static_cell::StaticCell;

#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
#[path = "../../ap_bootstrap.rs"]
mod ap_bootstrap;
#[path = "../../ccid_only.rs"]
mod ccid_only;
#[path = "../../ap_media.rs"]
mod ap_media_link;
#[path = "../../ap_roots.rs"]
mod ap_roots;
#[path = "../../boot.rs"]
mod boot;
#[path = "../../data_flash.rs"]
mod data_flash;
#[path = "../../entropy.rs"]
mod entropy;
#[path = "../../sce_wrapped.rs"]
mod sce_wrapped;
#[path = "../../sci2.rs"]
mod sci2;
#[path = "../../storage.rs"]
mod storage;
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
#[path = "../../ui.rs"]
mod ui;
#[path = "../../wrapped_keys.rs"]
mod wrapped_keys;
#[cfg(feature = "direct-card-link-only")]
#[path = "../../direct_card.rs"]
mod direct_card;

#[cfg(feature = "flash-managed-key-setup")]
compile_error!("cooperative PIV requires an existing FIDO root");
#[cfg(all(feature = "direct-card-link-only", any(
    feature = "piv-cooperative-ap-only-experimental",
    feature = "mpu-internal",
    not(any(feature = "piv-ecc-ap-only-bootstrap-link-only", feature = "openpgp-ecc-ap-only-bootstrap-link-only"))
)))]
compile_error!("direct card requires one ECC bootstrap profile and a thread executor");
#[cfg(any(
    feature = "code-flash-mutation-link-only",
    all(
        feature = "piv-mutation-link-only",
        not(feature = "piv-ecc-ap-only-bootstrap-link-only")
    ),
    all(
        feature = "openpgp-mutation-link-only",
        not(feature = "openpgp-ecc-ap-only-bootstrap-link-only")
    ),
    feature = "composite-mutation-link-only"
))]
compile_error!("AP-only must not enable Code Flash mutation");
#[cfg(any(
    all(feature = "task-piv-product", feature = "task-openpgp-product"),
    all(
        any(feature = "task-piv-product", feature = "task-openpgp-product"),
        any(any()                                  , any()                           , any()                    , any()                      , feature = "direct-card-link-only")
    )
))]
compile_error!("single-card task product cannot include another owner or diagnostics");





#[cfg(not(any(feature = "task-piv-product", feature = "task-openpgp-product", feature = "direct-piv-product", feature = "direct-openpgp-product")))]
#[unsafe(no_mangle)]
pub static MANEKEY_RA4M1_LINK_ONLY: u32 = 0x4d4b4c4f;
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(feature = "piv-cooperative-ap-only-experimental")]
const HEAP_BYTES: usize = 16 * 1024;
#[cfg(any(
    feature = "piv-ecc-ap-only-experimental",
    feature = "openpgp-ecc-ap-only-experimental"
))]
const HEAP_BYTES: usize = if cfg!(any(
    any()                       ,
    all(feature = "board-nano-r4", any(feature = "task-piv-product", feature = "task-openpgp-product"))
)) {
    10 * 1024
} else {
    12 * 1024
};
static mut HEAP_SPACE: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static FLASH: StaticCell<storage::SharedFlash> = StaticCell::new();
#[cfg(not(feature = "direct-card-link-only"))]
static AP_ENDPOINT: Shared<512, 514> = Shared::new();
static RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
static NATIVE: manekey_platform_support::composite_maintenance::Shared =
    manekey_platform_support::composite_maintenance::Shared::new();


static USB_EXECUTOR: embassy_executor::InterruptExecutor =
    embassy_executor::InterruptExecutor::new();
type Entropy = HmacDrbgEntropy<entropy::SceEntropy>;
#[cfg(feature = "piv-cooperative-ap-only-experimental")]
type Rsa = CooperativeProvider<Entropy, fn() -> bool>;
#[cfg(feature = "piv-cooperative-ap-only-experimental")]
type Piv = P256Backend<ap_media_link::Storage<4096>, Entropy, Clock, 3072, Rsa>;
#[cfg(feature = "piv-ecc-ap-only-experimental")]
type Piv = P256Backend<ap_media_link::Storage<4096>, Entropy, Clock, 3072>;
#[cfg(any(
    all(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ),
    all(
        feature = "openpgp-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ),
    all(
        feature = "openpgp-ecc-ap-only-experimental",
        feature = "piv-ecc-ap-only-experimental"
    )
))]
compile_error!("select exactly one AP-only profile");
#[cfg(any(
    feature = "piv-ecc-ap-only-experimental",
    feature = "piv-cooperative-ap-only-experimental"
))]
type Handler =
    PivOnlyHandler<manekey::frontend::apdu::ChainedApduHandler<PivApplication<512>, 512>>;
#[cfg(any(
    feature = "piv-ecc-ap-only-experimental",
    feature = "piv-cooperative-ap-only-experimental"
))]
#[cfg(not(feature = "direct-card-link-only"))]
type ApWorker = Worker<Handler, PivOnly<Piv>, 512, 514>;
#[cfg(feature = "openpgp-ecc-ap-only-experimental")]
type OpenPgp =
    manekey_platform_support::openpgp_only::EccBackend<ap_media_link::Storage<8192>, Entropy, 6144>;
#[cfg(feature = "openpgp-ecc-ap-only-experimental")]
type Handler = manekey_platform_support::openpgp_only::EccHandler<512, 512>;
#[cfg(feature = "openpgp-ecc-ap-only-experimental")]
#[cfg(not(feature = "direct-card-link-only"))]
type ApWorker =
    Worker<Handler, manekey_platform_support::openpgp_only::OpenPgpOnly<OpenPgp>, 512, 514>;
#[cfg(not(feature = "direct-card-link-only"))]
type ApFrontend = Frontend<'static, 512, 514>;
#[cfg(feature = "direct-card-link-only")]
type ApFrontend = direct_card::Frontend<ApOwner>;
#[cfg(feature = "direct-card-link-only")]
type ApOwner = manekey::boundary::direct_apdu::DirectApdu<Handler, CardContext>;
#[cfg(all(feature = "direct-card-link-only", feature = "piv-ecc-ap-only-experimental"))]
type CardContext = PivOnly<Piv>;
#[cfg(all(feature = "direct-card-link-only", feature = "openpgp-ecc-ap-only-experimental"))]
type CardContext = manekey_platform_support::openpgp_only::OpenPgpOnly<OpenPgp>;
#[cfg(feature = "direct-card-link-only")]
type ApWorker = ApOwner;
#[cfg(all(feature = "direct-card-link-only", feature = "piv-ecc-ap-only-bootstrap-link-only"))]
type CardContextForNative = PivOnly<Piv>;
#[cfg(all(feature = "direct-card-link-only", feature = "openpgp-ecc-ap-only-bootstrap-link-only"))]
type CardContextForNative = manekey_platform_support::openpgp_only::OpenPgpOnly<OpenPgp>;
#[cfg(feature = "direct-card-link-only")]
static DIRECT_OWNER: StaticCell<RefCell<ApOwner>> = StaticCell::new();
type Gate = FidoGate<'static, ccid_only::NoFido>;
#[cfg(not(feature = "direct-card-link-only"))]
type Arbiter = SharedUsbArbiter<Gate, CriticalSectionRawMutex>;
#[cfg(feature = "direct-card-link-only")]
// The USB frontend and native maintenance run on the same thread executor.
type Arbiter = SharedUsbArbiter<Gate, embassy_sync::blocking_mutex::raw::NoopRawMutex>;
type CcidHandler = ExternalApdu<ApFrontend, 512>;
static ARBITER: StaticCell<Arbiter> = StaticCell::new();

struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
#[cfg(not(feature = "direct-card-link-only"))]
fn now() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
struct Approved;
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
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
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
const NATIVE_OWNER: ApplicationId = if cfg!(feature = "piv-ecc-ap-only-bootstrap-link-only") {
    ApplicationId::Piv
} else {
    ApplicationId::OpenPgp
};
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only"
))]
#[cfg(not(feature = "direct-card-link-only"))]
fn initialize_native(
    worker: &mut ApWorker,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
) -> Result<(), manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    use manekey::authorization::{AuthorizationSession, Operation, VerificationFlow};
    use manekey_platform_support::composite_maintenance::Command;
    if request.owner != NATIVE_OWNER || !matches!(request.command, Command::Initialize { .. }) {
        return Err(ObjectError::Denied);
    }
    let context = worker.idle_context(&AP_ENDPOINT).ok_or(ObjectError::Denied)?;
    let session = AuthorizationSession::new(NATIVE_OWNER, 1);
    let scope = session.begin(Operation::Write, None).map_err(|_| ObjectError::Denied)?;
    let time = embassy_time::Instant::now().as_millis();
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, time, 1000).map_err(|_| ObjectError::Denied)?;
    let grant = flow.poll(scope, time).map_err(|_| ObjectError::Denied)?.ok_or(ObjectError::Denied)?;
    #[cfg(feature = "piv-ecc-ap-only-bootstrap-link-only")]
    let result = manekey_platform_support::native_maintenance::piv(&mut context.piv, request, &session, grant, time);
    #[cfg(feature = "openpgp-ecc-ap-only-bootstrap-link-only")]
    let result = manekey_platform_support::native_maintenance::openpgp(&mut context.openpgp, request, &session, grant, time);
    result
}

#[cfg(feature = "direct-card-link-only")]
fn initialize_native(
    worker: &mut ApWorker,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
) -> Result<(), manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    use manekey::authorization::{AuthorizationSession, Operation, VerificationFlow};
    use manekey_platform_support::composite_maintenance::Command;
    if request.owner != NATIVE_OWNER || !matches!(request.command, Command::Initialize { .. }) {
        return Err(ObjectError::Denied);
    }
    let session = AuthorizationSession::new(NATIVE_OWNER, 1);
    let scope = session
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let time = embassy_time::Instant::now().as_millis();
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, time, 1000)
        .map_err(|_| ObjectError::Denied)?;
    let grant = flow
        .poll(scope, time)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    let result = worker
        .with_idle_context(|context| initialize_native_context(context, request, &session, grant, time))
        .ok_or(ObjectError::Denied)?;
    result
}

#[cfg(feature = "direct-card-link-only")]
fn initialize_native_context(
    context: &mut CardContextForNative,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    time: u64,
) -> Result<(), manekey::application::ObjectError> {
    #[cfg(feature = "piv-ecc-ap-only-bootstrap-link-only")]
    let result = manekey_platform_support::native_maintenance::piv(
        &mut context.piv,
        request,
        session,
        grant,
        time,
    );
    #[cfg(feature = "openpgp-ecc-ap-only-bootstrap-link-only")]
    let result = manekey_platform_support::native_maintenance::openpgp(
        &mut context.openpgp,
        request,
        session,
        grant,
        time,
    );
    result
}
#[cfg(feature = "piv-cooperative-ap-only-experimental")]
fn live() -> bool {
    AP_ENDPOINT.request_is_live(now())
}
#[ra_hal::interrupt]
fn IEL4() {
    unsafe { USB_EXECUTOR.on_interrupt() }
}
ra_hal::bind_interrupts!(struct Irqs {
    IEL2 => ra_hal::usb::UsbInterruptHandler<ra_hal::peripherals::USBFS>;
});

#[embassy_executor::task]
async fn usb_task(
    driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>,
    arbiter: &'static Arbiter,
    frontend: ApFrontend,
) {
    #[cfg(not(feature = "openpgp-ecc-ap-only-experimental"))]
    let mut config = Config::new(0xcafe, 0x4012);
    #[cfg(feature = "openpgp-ecc-ap-only-experimental")]
    let mut config = Config::new(0xcafe, 0x401c);
    config.manufacturer = Some("ManeKey");
    #[cfg(feature = "piv-cooperative-ap-only-experimental")]
    {
        config.product = Some("RA4M1 PIV cooperative experiment");
    }
    #[cfg(feature = "piv-ecc-ap-only-experimental")]
    {
        config.product = Some("RA4M1 PIV ECC experiment");
    }
    #[cfg(feature = "openpgp-ecc-ap-only-experimental")]
    {
        config.product = Some("RA4M1 OpenPGP ECC experiment");
    }
    config.max_power = 100;
    let mut cd = [0; 256];
    let mut bos = [0; 256];
    let mut control = [0; 128];
    let mut state = CcidUsbState::new();
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    let mut maintenance = manekey_platform_support::composite_maintenance::UsbHandler::new(&NATIVE);
    let mut builder = Builder::new(driver, config, &mut cd, &mut bos, &mut [], &mut control);
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    builder.handler(&mut maintenance);
    let ccid = CcidUsbClass::new(
        &mut builder,
        &mut state,
        64,
        manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
    );
    let mut usb = builder.build();
    let r = ra_hal::pac::USBFS;
    for pipe in 1..=9 {
        r.pipesel()
            .modify(|v| v.set_pipesel(ra_hal::pac::usbfs::vals::Pipesel::from_bits(pipe)));
        if r.pipecfg().read().type_() == ra_hal::pac::usbfs::vals::Type::_01 {
            r.pipecfg().modify(|v| v.set_dblb(false));
        }
    }
    r.pipesel()
        .modify(|v| v.set_pipesel(ra_hal::pac::usbfs::vals::Pipesel::from_bits(0)));
    static BUFFERS: StaticCell<CcidIoBuffers<CcidHandler>> = StaticCell::new();
    let buffers = BUFFERS.init_with(|| CcidIoBuffers::with_apdu(ExternalApdu::new(frontend)));
    embassy_futures::join::join(usb.run(), run_ccid_ingress_loop(ccid, arbiter, buffers)).await;
}

#[inline(never)]
fn open_worker(keys: ap_roots::Keys, rng: Entropy, setup: bool) -> ApWorker {
    #[cfg(any(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ))]
    let storage = ap_media_link::piv_storage(&keys.wrapping).expect("PIV geometry");
    #[cfg(any(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ))]
    let mut objects =
        ObjectSnapshot::<_, 3072>::open(storage, ApplicationId::Piv).expect("PIV media");
    #[cfg(any(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ))]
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
    #[cfg(any(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ))]
    let backend = P256Backend::new(objects, keys.root, rng, Clock);
    #[cfg(feature = "piv-cooperative-ap-only-experimental")]
    let backend = {
        let rsa_entropy = Entropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
        let rsa = CooperativeProvider::new(rsa_entropy, live as fn() -> bool);
        backend.with_rsa(rsa)
    };
    #[cfg(feature = "piv-cooperative-ap-only-experimental")]
    let handler = PivOnlyHandler(
        PivApplication::<512>::new(manekey::piv::Interface::Contact).with_chaining::<512>(),
    );
    #[cfg(feature = "piv-cooperative-ap-only-experimental")]
    let worker: ApWorker = Worker::new(handler, PivOnly::new(backend));
    #[cfg(feature = "piv-ecc-ap-only-experimental")]
    let worker: ApWorker = {
        struct Provider(Option<Piv>);
        impl manekey_platform_support::composition::Provider for Provider {
            type Error = ();
            type Piv = Piv;
            fn piv(&mut self) -> Result<Piv, ()> {
                self.0.take().ok_or(())
            }
        }
        let parts = manekey_platform_support::composition::card_parts::<_, 512, 512>(&mut Provider(Some(
            backend,
        )))
        .expect("PIV owner");
        #[cfg(not(feature = "direct-card-link-only"))]
        { parts.into_worker() }
        #[cfg(feature = "direct-card-link-only")]
        { parts.into_direct() }
    };
    #[cfg(feature = "openpgp-ecc-ap-only-experimental")]
    let worker: ApWorker = {
        let storage = ap_media_link::openpgp_storage(&keys.wrapping).expect("OpenPGP geometry");
        let objects = ObjectSnapshot::<_, 6144>::open(storage, ApplicationId::OpenPgp)
            .expect("OpenPGP media");
        let backend = if setup {
            OpenPgp::open_ecc_only(objects, keys.root, rng).expect("OpenPGP setup")
        } else {
            OpenPgp::open_existing_ecc_only(objects, keys.root, rng).expect("existing OpenPGP")
        };
        struct Provider(Option<OpenPgp>);
        impl manekey_platform_support::composition::Provider for Provider {
            type Error = ();
            type OpenPgp = OpenPgp;
            fn openpgp(&mut self) -> Result<OpenPgp, ()> {
                self.0.take().ok_or(())
            }
        }
        let parts = manekey_platform_support::composition::card_parts::<_, 512, 512>(&mut Provider(Some(
            backend,
        )))
        .expect("OpenPGP owner");
        #[cfg(not(feature = "direct-card-link-only"))]
        { parts.into_worker() }
        #[cfg(feature = "direct-card-link-only")]
        { parts.into_direct() }
    };
    worker
}

// Keep the large frontend construction temporary off the active worker stack.
#[cfg(not(feature = "direct-card-link-only"))]
#[inline(never)]
fn start_usb(
    driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>,
    arbiter: &'static Arbiter,
) {
    let frontend = Frontend::new(&AP_ENDPOINT, now, 300_000).expect("AP mailbox");
    USB_EXECUTOR
        .start(ra_hal::interrupt::IEL4)
        .spawn(usb_task(driver, arbiter, frontend).unwrap());
}

#[embassy_executor::main]
async fn main(_spawner: embassy_executor::Spawner) {
    #[cfg(not(any(feature = "task-piv-product", feature = "task-openpgp-product", feature = "direct-piv-product", feature = "direct-openpgp-product")))]
    core::hint::black_box(&MANEKEY_RA4M1_LINK_ONLY);
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_SPACE) as usize, HEAP_BYTES) };
    boot::prepare_app_interrupts();
    let p = ra_hal::init(Default::default());
    let mut uart = sci2::Sci2::new(p.SCI2, p.P302, p.P301);





    entropy::start_watchdog();
    unsafe { cortex_m::interrupt::enable() };
    let mut rng = Entropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
    let flash = FLASH.init(RefCell::new(unsafe { data_flash::DataFlash::new() }));


    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]

    #[cfg(not(feature = "board-nano-r4"))]
    let button = ra_hal::gpio::Input::new_with_pull_up(p.P201, true);
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]

    #[cfg(feature = "board-nano-r4")]
    let button = ra_hal::gpio::Input::new_with_pull_up(p.P105, true);
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    #[cfg(not(feature = "board-nano-r4"))]
    let led = boot::board::led(p.P011);
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    #[cfg(feature = "board-nano-r4")]
    let led = boot::board::led(p.P204);
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    _spawner.spawn(ui::led_task(led).unwrap());
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]

    let mut presence = ui::physical_presence(button);


    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    let setup = {
        flash
            .borrow_mut()
            .prepare_code_flash_clock()
            .expect("FlashIF clock setup");


        #[cfg(feature = "piv-ecc-ap-only-bootstrap-link-only")]
        let blank = ap_media_link::piv_media_physically_blank;
        #[cfg(feature = "openpgp-ecc-ap-only-bootstrap-link-only")]
        let blank = ap_media_link::openpgp_media_physically_blank;


        ap_bootstrap::authorize_blank_media(flash, &mut rng, &mut presence, &ui::STATUS, blank)
            .await
    };
    #[cfg(not(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    )))]
    let setup = false;


    let assets = wrapped_keys::open(flash, &mut rng, false).expect("existing root journal");


    let root = assets.load_root().expect("existing root");
    #[cfg(any(
        feature = "piv-ecc-ap-only-experimental",
        feature = "piv-cooperative-ap-only-experimental"
    ))]
    let keys = ap_roots::piv(&root).expect("PIV root");
    #[cfg(feature = "openpgp-ecc-ap-only-experimental")]
    let keys = ap_roots::openpgp(&root).expect("OpenPGP root");
    #[cfg(not(feature = "direct-card-link-only"))]
    let mut worker = open_worker(keys, rng, setup);
    #[cfg(feature = "direct-card-link-only")]
    let owner = &*DIRECT_OWNER.init(RefCell::new(open_worker(keys, rng, setup)));


    let arbiter = ARBITER.init(Mutex::new(RefCell::new(IngressArbiter::new(
        FidoGate::new(ccid_only::NoFido, &RESERVED),
    ))));
    cortex_m::interrupt::disable();
    let driver = ra_hal::usb::Usbfs::new(p.USBFS, p.P914, p.P915, p.P407, Irqs);
    unsafe {
        let mut core = cortex_m::Peripherals::steal();
        cortex_m::peripheral::NVIC::mask(ra_hal::interrupt::IEL4);
        ra_hal::pac::ICU
            .ielsr(4)
            .write_value(ra_hal::pac::icu::regs::Ielsr(0));
        cortex_m::peripheral::NVIC::unpend(ra_hal::interrupt::IEL4);
        core.NVIC.set_priority(ra_hal::interrupt::IEL1, 0x20);
        core.NVIC.set_priority(ra_hal::interrupt::IEL2, 0x40);
        core.NVIC.set_priority(ra_hal::interrupt::IEL4, 0x80);
    }
    #[cfg(not(feature = "direct-card-link-only"))]
    start_usb(driver, arbiter);
    #[cfg(feature = "direct-card-link-only")]
    _spawner.spawn(usb_task(driver, arbiter, direct_card::Frontend(owner)).unwrap());
    unsafe { cortex_m::interrupt::enable() };
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    let mut pending_native: Option<
        manekey_platform_support::composite_maintenance::NativeRequest,
    > = None;
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only"
    ))]
    let mut native_fault = false;


    loop {
        #[cfg(any(
            feature = "piv-ecc-ap-only-bootstrap-link-only",
            feature = "openpgp-ecc-ap-only-bootstrap-link-only"
        ))]
        {
            use core::sync::atomic::Ordering;
            use manekey::authorization::request_queue::Status;
            use manekey::presence::{
                PresenceCondition, PresenceStatus, PresenceUiHint, UserPresence,
            };
            if !native_fault && pending_native.is_none() {
                let next = arbiter.lock(|cell| {
                    if cell.borrow().is_busy() {
                        None
                    } else {
                        NATIVE.take_mark_active(&RESERVED)
                    }
                });
                if let Some(request) = next {
                    let valid = request.owner == NATIVE_OWNER
                        && matches!(
                            request.command,
                            manekey_platform_support::composite_maintenance::Command::Initialize { .. }
                        );
                    if valid
                        && (cfg!(any()                        ) || !presence.is_present())
                        && presence.begin_confirmation(PresenceCondition::Touch)
                    {
                        ui::STATUS.set(PresenceUiHint::TouchRequired);
                        pending_native = Some(request);
                    } else {
                        NATIVE.complete(request.owner, request.ticket, Status::Denied);
                        RESERVED.store(false, Ordering::Release);
                    }
                }
            }
            if let Some(request) = &pending_native {
                let status = if !NATIVE.is_live(request.owner, request.ticket) {
                    Some(Status::Denied)
                } else {
                    match presence.poll() {
                        PresenceStatus::Pending => None,
                        PresenceStatus::TimedOut => Some(Status::Denied),
                        PresenceStatus::Confirmed => {
                            let result =
                                NATIVE.commit_if_live(request.owner, request.ticket, || {
                                    #[cfg(not(feature = "direct-card-link-only"))]
                                    { initialize_native(&mut worker, request) }
                                    #[cfg(feature = "direct-card-link-only")]
                                    { initialize_native(&mut owner.borrow_mut(), request) }
                                });
                            if matches!(result, Some(Err(_))) {
                                native_fault = true;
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
                    let request = pending_native.take().unwrap();
                    presence.cancel();
                    ui::STATUS.set(PresenceUiHint::Idle);
                    NATIVE.complete(request.owner, request.ticket, status);
                    drop(request);
                    if !native_fault {
                        RESERVED.store(false, Ordering::Release);
                    }
                }
            }
            if native_fault || pending_native.is_some() {






                embassy_time::Timer::after_millis(1).await;
                continue;
            }
        }





        #[cfg(not(feature = "direct-card-link-only"))]
        worker.pump(&AP_ENDPOINT, now).expect("AP worker fault");





        match uart.read() {













            _ => {}
        }
        embassy_time::Timer::after_millis(1).await;
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
















    let _ = info;
    loop {




        cortex_m::asm::wfi();
    }
}
