#![no_std]
#![no_main]

use core::fmt::Write;
use embassy_futures::join::join;
#[cfg(feature = "usb-ccid")]
use embassy_futures::join::join3;
use embassy_usb::{
    Builder, Config,
    class::hid::{Config as HidConfig, HidBootProtocol, HidReaderWriter, HidSubclass, State},
};
use manekey::ctaphid::{
    descriptor::REPORT_DESCRIPTOR,
    entropy::HmacDrbgEntropy,
    pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
    storage::Storage,
    trusted::TrustedDispatcher,
    user_verification::UnavailableUserVerification,
};
#[cfg(not(feature = "physical-up"))]
use manekey::presence::AlwaysPresent;
#[cfg(feature = "usb-ccid")]
use manekey::transport::usb::embassy::{
    CcidIoBuffers, CcidUsbClass, CcidUsbState, run_ccid_ingress_loop,
};
use manekey::{
    frontend::ingress::IngressArbiter,
    transport::usb::embassy::{SharedUsbArbiter, UsbIngressFrontend, run_hid_ingress_loop},
};
use manekey::{
    presence::NoPresenceObserver,
    user_interface::{AtomicUiStatus, UiPresenceObserver},
};
#[cfg(feature = "piv-cooperative-product-experimental")]
use ra_hal::interrupt;
use static_cell::StaticCell;
#[cfg(feature = "ap-existing-product-experimental")]
#[path = "../../ap_media.rs"]
mod ap_media_link;
#[cfg(feature = "ap-root-contract-experimental")]
#[path = "../../ap_roots.rs"]
mod ap_roots;
#[cfg(all(
    any(
        feature = "piv-mutation-link-only",
        feature = "openpgp-mutation-link-only"
    ),
    feature = "dual-task"
))]
compile_error!("AP mutation experiment requires a single foreground owner");
#[cfg(all(
    feature = "ap-existing-product-experimental",
    any(
        feature = "internal-uart",
        all(
            feature = "dual-task",
            not(feature = "piv-cooperative-product-experimental")
        )
    )
))]
compile_error!("AP experiment requires the single foreground USB owner");
#[cfg(all(
    feature = "openpgp-existing-product-experimental",
    feature = "piv-existing-product-experimental"
))]
compile_error!("select one existing AP experiment");
#[cfg(all(
    feature = "ap-existing-product-experimental",
    not(any(
        feature = "openpgp-existing-product-experimental",
        feature = "piv-existing-product-experimental",
        feature = "composite-existing-link-experimental"
    ))
))]
compile_error!("select an existing AP experiment");
#[cfg(all(
    feature = "composite-existing-link-experimental",
    any(
        feature = "openpgp-existing-product-experimental",
        feature = "piv-existing-product-experimental"
    )
))]
compile_error!("select only one AP composition");
#[cfg(feature = "ap-existing-product-experimental")]
#[global_allocator]
static AP_ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(feature = "ap-existing-product-experimental")]
const AP_HEAP_BYTES: usize = if cfg!(any(
    feature = "piv-mutation-link-only",
    feature = "openpgp-mutation-link-only"
)) {
    8 * 1024
} else {
    12 * 1024
};
#[cfg(feature = "ap-existing-product-experimental")]
static mut AP_HEAP: [u8; AP_HEAP_BYTES] = [0; AP_HEAP_BYTES];
#[cfg(feature = "ap-root-contract-experimental")]
#[unsafe(no_mangle)]
pub static MANEKEY_RA4M1_LINK_ONLY: u32 = 0x4d4b4c4f;
#[path = "../../boot.rs"]
mod boot;
#[path = "../../data_flash.rs"]
mod data_flash;
#[path = "../../entropy.rs"]
mod entropy;



#[cfg(feature = "internal-uart")]
#[path = "../../internal_uart.rs"]
mod internal_uart;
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
use sci2::Sci2;

#[cfg(feature = "physical-up")]
type Presence = ui::PhysicalPresence;
#[cfg(not(feature = "physical-up"))]
type Presence = AlwaysPresent;
#[cfg(not(feature = "mldsa-native-experimental"))]
type KeyStore = key_store::Keys;
#[cfg(feature = "mldsa-native-experimental")]
type KeyStore = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    key_store::Keys,
    manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
>;
#[cfg(not(feature = "physical-up"))]
static STATUS: AtomicUiStatus = AtomicUiStatus::new();

struct Clock;
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
#[cfg(any(
    feature = "piv-existing-product-experimental",
    feature = "composite-existing-link-experimental"
))]
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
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
    KeyStore,
    HmacDrbgEntropy<entropy::SceEntropy>,
    UiPresenceObserver<NoPresenceObserver, &'static AtomicUiStatus>,
>;
static FLASH: StaticCell<storage::SharedFlash> = StaticCell::new();
#[cfg(feature = "dual-task")]
use manekey::{
    boundary::{
        mailbox::{LocalMailboxTransport, LocalMailboxWorker, MailboxEndpoint},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
};
#[cfg(feature = "dual-task")]
type Backend = MailboxTrustedBackend<
    LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
>;
#[cfg(not(feature = "dual-task"))]
type Backend = Dispatcher;
#[cfg(feature = "dual-task")]
type Worker = LocalMailboxWorker<Dispatcher, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>;
#[cfg(feature = "dual-task")]
static MAILBOX: MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX> = MailboxEndpoint::new();
#[cfg(feature = "dual-task")]
#[embassy_executor::task]
async fn trusted_task(worker: &'static mut Worker) {
    loop {
        let _ = worker.pump_once(&MAILBOX);
        embassy_time::Timer::after_millis(2).await;
    }
}
#[cfg(not(feature = "ap-existing-product-experimental"))]
type UsbBackend = Backend;
#[cfg(feature = "ap-existing-product-experimental")]
type UsbBackend = manekey::frontend::ingress::external_apdu::FidoGate<'static, Backend>;
#[cfg(feature = "ap-existing-product-experimental")]
static AP_RESERVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "composite-existing-link-experimental")]
type CompositePiv = manekey::piv::p256_backend::P256Backend<
    ap_media_link::Storage<4096>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    Clock,
    3072,
>;
#[cfg(feature = "composite-existing-link-experimental")]
type CompositePgp = manekey_platform_support::openpgp_only::EccBackend<
    ap_media_link::Storage<8192>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    6144,
>;
#[cfg(feature = "composite-existing-link-experimental")]
type ApDirect = manekey::boundary::direct_apdu::DirectApdu<
    manekey_platform_support::composite::Router<
        CompositePiv,
        CompositePgp,
        manekey_platform_support::composite::NoObserver,
        512,
    >,
    manekey_platform_support::composite::Applications<CompositePiv, CompositePgp>,
>;
#[cfg(feature = "openpgp-existing-product-experimental")]
type ApDirect = manekey_platform_support::openpgp_only::EccDirect<
    ap_media_link::Storage<8192>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    6144,
    512,
    512,
>;
#[cfg(all(
    feature = "piv-existing-product-experimental",
    not(feature = "piv-cooperative-product-experimental")
))]
type ApDirect = manekey::boundary::direct_apdu::DirectApdu<
    manekey_platform_support::piv_only::PivOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<512>, 512>,
    >,
    manekey_platform_support::piv_only::PivOnly<
        manekey::piv::p256_backend::P256Backend<
            ap_media_link::Storage<4096>,
            HmacDrbgEntropy<entropy::SceEntropy>,
            Clock,
            3072,
        >,
    >,
>;
#[cfg(feature = "piv-cooperative-product-experimental")]
type ApDirect = manekey::boundary::apdu_mailbox::Frontend<'static, 512, 514>;
#[cfg(feature = "piv-cooperative-product-experimental")]
type ApRsa =
    manekey_mbedtls_rsa::CooperativeProvider<HmacDrbgEntropy<entropy::SceEntropy>, fn() -> bool>;
#[cfg(feature = "piv-cooperative-product-experimental")]
type ApPiv = manekey::piv::p256_backend::P256Backend<
    ap_media_link::Storage<4096>,
    HmacDrbgEntropy<entropy::SceEntropy>,
    Clock,
    3072,
    ApRsa,
>;
#[cfg(feature = "piv-cooperative-product-experimental")]
type ApWorker = manekey::boundary::apdu_mailbox::Worker<
    manekey_platform_support::piv_only::PivOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<512>, 512>,
    >,
    manekey_platform_support::piv_only::PivOnly<ApPiv>,
    512,
    514,
>;
#[cfg(feature = "piv-cooperative-product-experimental")]
static AP_ENDPOINT: manekey::boundary::apdu_mailbox::Shared<512, 514> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(feature = "piv-cooperative-product-experimental")]
static USB_EXECUTOR: embassy_executor::InterruptExecutor =
    embassy_executor::InterruptExecutor::new();
#[cfg(feature = "piv-cooperative-product-experimental")]
fn ap_now() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(feature = "piv-cooperative-product-experimental")]
fn ap_live() -> bool {
    AP_ENDPOINT.request_is_live(ap_now())
}
#[cfg(feature = "piv-cooperative-product-experimental")]
#[ra_hal::interrupt]
fn IEL4() {
    unsafe { USB_EXECUTOR.on_interrupt() }
}
#[cfg(feature = "ap-existing-product-experimental")]
type ApHandler = manekey::frontend::ingress::external_apdu::ExternalApdu<ApDirect, 512>;
#[cfg(feature = "piv-cooperative-product-experimental")]
type UsbArbiter =
    SharedUsbArbiter<UsbBackend, embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex>;
#[cfg(not(feature = "piv-cooperative-product-experimental"))]
type UsbArbiter = SharedUsbArbiter<UsbBackend>;
static ARBITER: StaticCell<UsbArbiter> = StaticCell::new();
ra_hal::bind_interrupts!(struct Irqs {
    IEL2 => ra_hal::usb::UsbInterruptHandler<ra_hal::peripherals::USBFS>;
});

#[cfg(feature = "piv-cooperative-product-experimental")]
#[embassy_executor::task]
async fn cooperative_usb(
    driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>,
    arbiter: &'static UsbArbiter,
    ap: ApDirect,
) {
    let mut config = Config::new(0xcafe, 0x4011);
    config.manufacturer = Some("ManeKey");
    config.product = Some("ManeKey RA4M1 cooperative experiment");
    config.serial_number = Some("ra4m1-fido");
    config.max_power = 100;
    let mut cd = [0; 256];
    let mut bos = [0; 256];
    let mut control = [0; 128];
    let mut state = State::new();
    let mut ccid_state = CcidUsbState::new();
    let mut builder = Builder::new(driver, config, &mut cd, &mut bos, &mut [], &mut control);
    let hid = HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        &mut state,
        HidConfig {
            hid_subclass: HidSubclass::No,
            hid_boot_protocol: HidBootProtocol::None,
            report_descriptor: REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: 5,
            max_packet_size: 64,
        },
    );
    let ccid = CcidUsbClass::new(
        &mut builder,
        &mut ccid_state,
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
    let mut app = UsbIngressFrontend::new(arbiter);
    static BUFFERS: StaticCell<CcidIoBuffers<ApHandler>> = StaticCell::new();
    let buffers = BUFFERS.init_with(|| {
        CcidIoBuffers::with_apdu(manekey::frontend::ingress::external_apdu::ExternalApdu::new(ap))
    });
    join3(
        usb.run(),
        run_hid_ingress_loop(hid, &mut app),
        run_ccid_ingress_loop(ccid, arbiter, buffers),
    )
    .await;
}

#[cfg(any(
    feature = "composite-bootstrap-link-only",
    feature = "piv-mutation-link-only",
    feature = "openpgp-mutation-link-only"
))]
#[path = "../../ap_bootstrap.rs"]
mod ap_bootstrap;
#[cfg(any(
    feature = "composite-bootstrap-link-only",
    feature = "piv-mutation-link-only",
    feature = "openpgp-mutation-link-only"
))]
use ap_bootstrap::authorize_blank_media;

#[embassy_executor::main]
async fn main(_spawner: embassy_executor::Spawner) {
    #[cfg(feature = "ap-root-contract-experimental")]
    core::hint::black_box(&MANEKEY_RA4M1_LINK_ONLY);
    #[cfg(feature = "ap-existing-product-experimental")]
    unsafe {
        AP_ALLOCATOR.init(core::ptr::addr_of_mut!(AP_HEAP) as usize, AP_HEAP_BYTES)
    };
    boot::prepare_app_interrupts();
    let p = ra_hal::init(Default::default());
    let mut uart = Sci2::new(p.SCI2, p.P302, p.P301);
    #[cfg(not(feature = "physical-up"))]
    uart.write(b"RA4M1 FIDO boot Always-UP\r\n");
    #[cfg(feature = "physical-up")]
    uart.write(b"RA4M1 FIDO boot physical-UP\r\n");
    #[cfg(not(feature = "physical-up"))]
    let (presence, status) = (AlwaysPresent, &STATUS);
    #[cfg(feature = "physical-up")]
    let (mut presence, status) = {
        use ra_hal::gpio::Input;
        #[cfg(not(feature = "board-nano-r4"))]
        let button = Input::new_with_pull_up(p.P201, true);
        #[cfg(feature = "board-nano-r4")]
        let button = Input::new_with_pull_up(p.P105, true);
        #[cfg(not(feature = "board-nano-r4"))]
        let led = boot::board::led(p.P011);
        #[cfg(feature = "board-nano-r4")]
        let led = boot::board::led(p.P204);
        _spawner.spawn(ui::led_task(led).unwrap());
        (ui::physical_presence(button), &ui::STATUS)
    };
    entropy::start_watchdog();
    unsafe { cortex_m::interrupt::enable() };
    let mut rng = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
    uart.write(b"RA4M1 entropy ready\r\n");
    // One Flash owner; borrowed only by the single foreground dispatcher.
    let flash = FLASH.init(core::cell::RefCell::new(unsafe {
        data_flash::DataFlash::new()
    }));
    let mut records = Storage::new(storage::Journal::credentials(flash));
    #[cfg(feature = "piv-mutation-link-only")]
    let piv_setup = authorize_blank_media(
        flash,
        &mut rng,
        &mut presence,
        status,
        ap_media_link::piv_media_physically_blank,
    )
    .await;
    #[cfg(all(
        feature = "piv-existing-product-experimental",
        not(feature = "piv-mutation-link-only")
    ))]
    let piv_setup = false;
    #[cfg(feature = "openpgp-mutation-link-only")]
    let pgp_setup = authorize_blank_media(
        flash,
        &mut rng,
        &mut presence,
        status,
        ap_media_link::openpgp_media_physically_blank,
    )
    .await;
    #[cfg(all(
        feature = "openpgp-existing-product-experimental",
        not(feature = "openpgp-mutation-link-only")
    ))]
    let pgp_setup = false;
    #[cfg(feature = "composite-bootstrap-link-only")]
    let setup = authorize_blank_media(
        flash,
        &mut rng,
        &mut presence,
        status,
        ap_media_link::ap_media_physically_blank,
    )
    .await;
    #[cfg(all(
        feature = "composite-existing-link-experimental",
        not(feature = "composite-bootstrap-link-only")
    ))]
    let setup = false;
    #[cfg(feature = "piv-cooperative-product-experimental")]
    let mut ap_worker: Option<ApWorker> = None;
    #[cfg(feature = "composite-existing-link-experimental")]
    #[inline(never)]
    fn open_composite(
        flash: &'static storage::SharedFlash,
        rng: &mut HmacDrbgEntropy<entropy::SceEntropy>,
        setup: bool,
    ) -> (ApDirect, wrapped_keys::Assets) {
        extern crate alloc;
        use alloc::boxed::Box;
        use manekey::application::{
            ApplicationId, ObjectBackend, ObjectKind, snapshot::ObjectSnapshot,
        };
        let assets = wrapped_keys::open(flash, rng, false).expect("existing wrapped root");
        let root = assets.load_root().expect("existing root");
        let (piv_storage, piv_root) = ap_media_link::piv_from_master(&root).expect("PIV geometry");
        let (pgp_storage, pgp_root) =
            ap_media_link::openpgp_from_master(&root).expect("OpenPGP geometry");
        let mut piv_objects = ObjectSnapshot::<_, 3072>::open(piv_storage, ApplicationId::Piv)
            .expect("existing PIV media");
        for id in [
            manekey::piv::PIN_STATE_OBJECT,
            manekey::piv::ADMIN_KEY_OBJECT,
        ] {
            if !setup {
                assert_eq!(
                    piv_objects.kind(ApplicationId::Piv, id),
                    Ok(ObjectKind::PrivateState),
                    "existing PIV metadata"
                );
            }
        }
        let piv_entropy = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
        let pgp_entropy = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
        let piv = CompositePiv::new(piv_objects, piv_root, piv_entropy, Clock);
        let pgp_objects = ObjectSnapshot::<_, 6144>::open(pgp_storage, ApplicationId::OpenPgp)
            .expect("existing OpenPGP media");
        let pgp = if setup {
            CompositePgp::open_ecc_only(pgp_objects, pgp_root, pgp_entropy)
        } else {
            CompositePgp::open_existing_ecc_only(pgp_objects, pgp_root, pgp_entropy)
        }
        .expect("OpenPGP media");
        let apps =
            manekey_platform_support::composite::Applications::new(Box::new(piv), Box::new(pgp));
        let router = manekey_platform_support::composite::router::<
            CompositePiv,
            CompositePgp,
            manekey_platform_support::composite::NoObserver,
            512,
        >();
        (
            manekey::boundary::direct_apdu::DirectApdu::new(router, apps),
            assets,
        )
    }
    #[cfg(feature = "composite-existing-link-experimental")]
    let (ap, assets) = open_composite(flash, &mut rng, setup);
    #[cfg(feature = "openpgp-existing-product-experimental")]
    let (ap, assets) = {
        // Validate AP state before FIDO's managed-key reconcile can change records.
        let assets = wrapped_keys::open(flash, &mut rng, false).expect("existing wrapped root");
        let root = assets.load_root().expect("existing root");
        let (storage, ap_root) = ap_media_link::openpgp_from_master(&root).expect("AP geometry");
        let entropy = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
        let ap = if pgp_setup {
            let objects = manekey::application::snapshot::ObjectSnapshot::<_, 6144>::open(
                storage,
                manekey::application::ApplicationId::OpenPgp,
            )
            .expect("OpenPGP media");
            let backend = manekey_platform_support::openpgp_only::EccBackend::open_ecc_only(
                objects, ap_root, entropy,
            )
            .expect("OpenPGP setup");
            let handler = manekey_platform_support::openpgp_only::OpenPgpOnlyHandler(
                manekey::openpgp::OpenPgpApplication::<512>::new().with_chaining::<512>(),
            );
            manekey::boundary::direct_apdu::DirectApdu::new(
                handler,
                manekey_platform_support::openpgp_only::OpenPgpOnly::new(backend),
            )
        } else {
            manekey_platform_support::openpgp_only::open_existing_ecc::<_, _, 6144, 512, 512>(
                storage, ap_root, entropy,
            )
            .expect("existing OpenPGP")
        };
        (ap, assets)
    };
    #[cfg(feature = "piv-existing-product-experimental")]
    #[inline(never)]
    fn open_piv(
        flash: &'static storage::SharedFlash,
        rng: &mut HmacDrbgEntropy<entropy::SceEntropy>,
        piv_setup: bool,
        #[cfg(feature = "piv-cooperative-product-experimental")] ap_worker: &mut Option<ApWorker>,
    ) -> (ApDirect, wrapped_keys::Assets) {
        use manekey::application::{
            ApplicationId, ObjectBackend, ObjectKind, snapshot::ObjectSnapshot,
        };
        let assets = wrapped_keys::open(flash, rng, false).expect("existing wrapped root");
        let root = assets.load_root().expect("existing root");
        let (storage, ap_root) = ap_media_link::piv_from_master(&root).expect("AP geometry");
        let mut objects = ObjectSnapshot::<_, 3072>::open(storage, ApplicationId::Piv)
            .expect("existing PIV media");
        for id in [
            manekey::piv::PIN_STATE_OBJECT,
            manekey::piv::ADMIN_KEY_OBJECT,
        ] {
            if !piv_setup {
                assert_eq!(
                    objects.kind(ApplicationId::Piv, id),
                    Ok(ObjectKind::PrivateState),
                    "existing PIV metadata"
                );
            }
        }
        let entropy = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
        let backend =
            manekey::piv::p256_backend::P256Backend::new(objects, ap_root, entropy, Clock);
        #[cfg(feature = "piv-cooperative-product-experimental")]
        let backend = {
            let rsa_entropy = HmacDrbgEntropy::new(entropy::SceEntropy::new().unwrap()).unwrap();
            backend.with_rsa(manekey_mbedtls_rsa::CooperativeProvider::new(
                rsa_entropy,
                ap_live as fn() -> bool,
            ))
        };
        let handler = manekey_platform_support::piv_only::PivOnlyHandler(
            manekey::piv::PivApplication::<512>::new(manekey::piv::Interface::Contact)
                .with_chaining::<512>(),
        );
        #[cfg(not(feature = "piv-cooperative-product-experimental"))]
        let ap = manekey::boundary::direct_apdu::DirectApdu::new(
            handler,
            manekey_platform_support::piv_only::PivOnly::new(backend),
        );
        #[cfg(feature = "piv-cooperative-product-experimental")]
        let ap = {
            *ap_worker = Some(manekey::boundary::apdu_mailbox::Worker::new(
                handler,
                manekey_platform_support::piv_only::PivOnly::new(backend),
            ));
            manekey::boundary::apdu_mailbox::Frontend::new(&AP_ENDPOINT, ap_now, 300_000)
                .expect("AP mailbox")
        };
        (ap, assets)
    }
    #[cfg(feature = "piv-existing-product-experimental")]
    let (ap, assets) = open_piv(
        flash,
        &mut rng,
        piv_setup,
        #[cfg(feature = "piv-cooperative-product-experimental")]
        &mut ap_worker,
    );
    #[cfg(feature = "ap-existing-product-experimental")]
    let key_store = key_store::open_existing_assets(assets, &mut records).expect("RA managed keys");
    #[cfg(not(feature = "ap-existing-product-experimental"))]
    let key_store = key_store::open(flash, &mut rng, &mut records).expect("RA managed keys");
    #[cfg(feature = "mldsa-native-experimental")]
    let key_store = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        key_store,
        manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
    );
    let arbiter: &'static UsbArbiter = ARBITER.init_with(|| {
        let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
            records,
            presence,
            UnavailableUserVerification,
            Pin::new_with_crypto_and_clock(
                JournaledPinUvAuthStorage::new(storage::Journal::pin(flash)),
                pin_crypto::client_pin(),
                Clock,
            ),
            key_store,
            rng,
            manekey::transport::USB_TRANSPORTS,
            UiPresenceObserver::new(NoPresenceObserver, status),
        );
        #[cfg(feature = "dual-task")]
        let dispatcher = {
            static WORKER: StaticCell<Worker> = StaticCell::new();
            _spawner.spawn(trusted_task(WORKER.init_with(|| Worker::new(dispatcher))).unwrap());
            MailboxTrustedBackend::new(LocalMailboxTransport::new(&MAILBOX))
        };
        #[cfg(feature = "ap-existing-product-experimental")]
        let dispatcher =
            manekey::frontend::ingress::external_apdu::FidoGate::new(dispatcher, &AP_RESERVED);
        embassy_sync::blocking_mutex::Mutex::new(core::cell::RefCell::new(IngressArbiter::new(
            dispatcher,
        )))
    });
    uart.write(b"RA4M1 storage ready\r\n");
    // Inherited USB status must not dispatch before the new driver is initialized.
    cortex_m::interrupt::disable();
    let driver = ra_hal::usb::Usbfs::new(p.USBFS, p.P914, p.P915, p.P407, Irqs);
    uart.write(b"RA4M1 USB driver ready\r\n");
    #[cfg(feature = "piv-cooperative-product-experimental")]
    {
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
        USB_EXECUTOR
            .start(ra_hal::interrupt::IEL4)
            .spawn(cooperative_usb(driver, arbiter, ap).unwrap());
        unsafe { cortex_m::interrupt::enable() };
        let mut worker = ap_worker.take().expect("AP worker");
        loop {
            worker.pump(&AP_ENDPOINT, ap_now).expect("AP worker fault");
            embassy_time::Timer::after_millis(1).await;
        }
    }
    #[cfg(not(feature = "piv-cooperative-product-experimental"))]
    {
        let mut config = Config::new(0xcafe, 0x4011);
        config.manufacturer = Some("ManeKey");
        #[cfg(not(feature = "physical-up"))]
        {
            config.product = Some("ManeKey RA4M1 Always-UP test");
        }
        #[cfg(feature = "physical-up")]
        {
            config.product = Some("ManeKey RA4M1 FIDO");
        }
        config.serial_number = Some("ra4m1-fido");
        config.max_power = 100;
        let mut cd = [0; 256];
        let mut bos = [0; 256];
        let mut control = [0; 128];
        let mut state = State::new();
        #[cfg(feature = "usb-ccid")]
        let mut ccid_state = CcidUsbState::new();
        let mut builder = Builder::new(driver, config, &mut cd, &mut bos, &mut [], &mut control);
        let hid = HidReaderWriter::<_, 64, 64>::new(
            &mut builder,
            &mut state,
            HidConfig {
                hid_subclass: HidSubclass::No,
                hid_boot_protocol: HidBootProtocol::None,
                report_descriptor: REPORT_DESCRIPTOR,
                request_handler: None,
                poll_ms: 5,
                max_packet_size: 64,
            },
        );
        #[cfg(feature = "usb-ccid")]
        let ccid = CcidUsbClass::new(
            &mut builder,
            &mut ccid_state,
            64,
            manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
        );
        let mut usb = builder.build();
        #[cfg(all(
            feature = "usb-bulk-single-buffer",
            not(any()                                   )
        ))]
        {
            // HAL 0.3.1 multi-packet CCID requires single-buffered bulk pipes.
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
        }
        uart.write(b"RA4M1 USB builder ready\r\n");


        unsafe { cortex_m::interrupt::enable() };
        let mut app = UsbIngressFrontend::new(arbiter);
        let usb_run = async {
            #[cfg(feature = "usb-ccid")]
            {
                #[cfg(not(feature = "ap-existing-product-experimental"))]
                static BUFFERS: StaticCell<CcidIoBuffers> = StaticCell::new();
                #[cfg(feature = "ap-existing-product-experimental")]
                static BUFFERS: StaticCell<CcidIoBuffers<ApHandler>> = StaticCell::new();
                #[cfg(not(feature = "ap-existing-product-experimental"))]
                let buffers = BUFFERS.init_with(CcidIoBuffers::new);
                #[cfg(feature = "ap-existing-product-experimental")]
                let buffers = BUFFERS.init_with(|| {
                    CcidIoBuffers::with_apdu(
                        manekey::frontend::ingress::external_apdu::ExternalApdu::new(ap),
                    )
                });
                join3(
                    usb.run(),
                    run_hid_ingress_loop(hid, &mut app),
                    run_ccid_ingress_loop(ccid, arbiter, buffers),
                )
                .await;
            }
            #[cfg(not(feature = "usb-ccid"))]
            join(usb.run(), run_hid_ingress_loop(hid, &mut app)).await;
        };
        #[cfg(not(feature = "internal-uart"))]
        let commands = async {
            loop {







                embassy_time::Timer::after_millis(1).await;
            }
        };
        #[cfg(feature = "internal-uart")]
        let commands = internal_uart::run(uart, arbiter);
        join(usb_run, commands).await;
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    cortex_m::interrupt::disable();



















    {
        let _ = info;
        loop {
            cortex_m::asm::wfi();
        }
    }
}
