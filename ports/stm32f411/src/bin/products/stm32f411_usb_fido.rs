#![no_std]
#![no_main]

#![cfg_attr(
    any(
        feature = "composite-migration-probe",
        feature = "composite-public-fixture"
    ),
    allow(unreachable_code, unused_variables, unused_mut)
)]



#[cfg(all(feature = "composite-interrupt-usb-common-experimental", not(any(feature = "composite-interrupt-usb-worker-experimental", feature = "composite-interrupt-usb-direct-experimental", feature = "f411-dual-restartable-rsa-common"))))]
compile_error!("select an interrupt USB worker and RSA provider profile");
#[cfg(all(feature = "f411-dual-restartable-rsa-common", any(feature = "composite-interrupt-usb-worker-experimental", feature = "composite-interrupt-usb-direct-experimental", feature = "f411-direct-restartable-rsa-common")))]
compile_error!("dual RSA analysis cannot combine with other RSA runtime profiles");
#[cfg(all(feature = "f411-dual-restartable-rsa-common", not(any(feature = "f411-dual-restartable-rsa-link-analysis", feature = "f411-dual-restartable-rsa-fixture"))))]
compile_error!("dual RSA common requires an explicit experimental profile");
#[cfg(all(feature = "f411-dual-restartable-rsa-link-analysis", feature = "f411-dual-restartable-rsa-fixture"))]
compile_error!("dual RSA analysis and fixture are mutually exclusive");
#[cfg(all(feature = "f411-direct-restartable-rsa-common", not(any(any()                                                , feature = "f411-direct-restartable-rsa-embedded-analysis", feature = "f411-direct-restartable-rsa-fixture", feature = "f411-direct-rsa-runtime-fixture"))))]
compile_error!("restartable RSA typecheck is not an executable USB runtime");
#[cfg(all(feature = "f411-direct-restartable-rsa-fixture", any(any()                                                , feature = "f411-direct-restartable-rsa-embedded-analysis", feature = "dual-task")))]
compile_error!("restartable RSA fixture requires the Direct experimental runtime");
#[cfg(all(feature = "f411-direct-rsa-runtime-fixture", any(feature = "f411-direct-restartable-rsa-fixture", any()                                                , feature = "f411-direct-restartable-rsa-embedded-analysis", feature = "dual-task", any()                                 )))]
compile_error!("RSA runtime fixture excludes other RSA fixtures, diagnostics and dual-task");



#[cfg(all(feature = "f411-direct-ecc-3ap", feature = "dual-task"))]
compile_error!("the Direct ECC candidate cannot enable dual-task");
#[cfg(all(feature = "composite-interrupt-usb-direct-experimental", feature = "dual-task"))]
compile_error!("the Direct FIDO interrupt experiment cannot enable dual-task");
#[cfg(all(
    feature = "f411-direct-ecc-3ap",
    feature = "composite-interrupt-usb-common-experimental"
))]
compile_error!("the Direct ECC diagnostic excludes the interrupt USB worker");

#[cfg(feature = "mpu-composite-compact-journal-probe")]
compile_error!("compact journal probing is restricted to the link-only MPU binary");

#[cfg(feature = "composite-runtime-experimental")]
extern crate alloc;




#[cfg(all(feature = "composite-runtime-experimental", not(any()                                 )))]
#[path = "composite_heap.rs"]
mod composite_heap;

#[cfg(feature = "composite-link-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_LINK_ONLY: u32 = 0x4d4b4c4f;

use core::sync::atomic::{AtomicU32, Ordering};
use embassy_executor::Spawner;
use embassy_futures::join::join;
#[cfg(not(feature = "usb-only"))]
use embassy_stm32::usart;
use embassy_stm32::{bind_interrupts, gpio, peripherals, usb};
use embassy_usb::class::hid::{HidBootProtocol, HidReaderWriter, HidSubclass, State};
use manekey::{
    ctaphid::{
        crypto::SoftwareClientPinCrypto,
        descriptor::{CtaphidUsbDeviceInfo, REPORT_DESCRIPTOR, REPORT_SIZE},
        entropy::HmacDrbgEntropy,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    frontend::ingress::IngressArbiter,
    presence::NoPresenceObserver,
    transport::usb::embassy::{SharedUsbArbiter, UsbIngressFrontend, run_hid_ingress_loop},
    user_interface::{AtomicUiStatus, UiPresenceObserver},
};
use manekey_stm32f411::{
    entropy::ExperimentalEntropy,
    storage::{Journal, SharedFlash},
};
use static_cell::StaticCell;


#[cfg(all(
    feature = "composite-runtime-experimental",
    any(
        feature = "flash-managed-key-setup",
        feature = "ml-dsa-fips204",
        feature = "ml-dsa-native",
        feature = "ml-dsa-scratch"
    )
))]
compile_error!("experimental composite runtime is existing-only and does not include ML-DSA");

#[cfg(any(not(feature = "physical-up"), any()                                 ))]
use manekey::presence::AlwaysPresent;
#[cfg(feature = "usb-ccid")]
use manekey::transport::usb::embassy::{
    CcidIoBuffers, CcidUsbClass, CcidUsbState,
};
#[cfg(all(feature = "usb-ccid", not(feature = "f411-direct-restartable-rsa-common")))]
use manekey::transport::usb::embassy::run_ccid_ingress_loop;
#[cfg(all(feature = "f411-direct-restartable-rsa-common", not(any(feature = "f411-direct-rsa-yield-experimental", feature = "f411-direct-rsa-runtime-yield-fixture"))))]
use manekey::transport::usb::embassy::run_ccid_ingress_loop_split_cadence_experimental;
#[cfg(any(feature = "f411-direct-rsa-yield-experimental", feature = "f411-direct-rsa-runtime-yield-fixture"))]
use manekey::transport::usb::embassy::run_ccid_ingress_loop_yielding_experimental;
#[cfg(all(feature = "physical-up", not(any()                                 )))]
type Presence = manekey_stm32f411::ui::PhysicalPresence;
#[cfg(any(not(feature = "physical-up"), any()                                 ))]
type Presence = AlwaysPresent;

struct TokenClock;
impl PinUvAuthTokenClock for TokenClock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
#[cfg(not(feature = "composite-runtime-experimental"))]
type SelectedKeys = manekey_stm32f411::key_store::KeyStore;
#[cfg(feature = "composite-runtime-experimental")]
type SelectedKeys = manekey::ctaphid::managed_key_store::ManagedPrivateKeyStore<
    manekey::ctaphid::flash_key_storage::FlashKeyStorage<
        manekey_stm32f411::composite_runtime::KeyPages,
    >,
    manekey::ctaphid::crypto::SoftwareEs256,
>;
#[cfg(not(feature = "composite-runtime-experimental"))]
type Source = ExperimentalEntropy;
#[cfg(feature = "composite-runtime-experimental")]
type Source = manekey_stm32f411::composite_runtime::SharedEntropy;
type Dispatcher = TrustedDispatcher<
    Journal,
    Presence,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<
        JournaledPinUvAuthStorage<Journal>,
        SoftwareClientPinCrypto,
        TokenClock,
    >,
    SelectedKeys,
    HmacDrbgEntropy<Source>,
    UiPresenceObserver<NoPresenceObserver, &'static AtomicUiStatus>,
>;
#[cfg(feature = "dual-task")]
use manekey::{
    boundary::{
        mailbox::{LocalMailboxTransport, LocalMailboxWorker, MailboxEndpoint},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
};
#[cfg(all(feature = "dual-task", not(feature = "composite-runtime-experimental")))]
type Backend = MailboxTrustedBackend<
    LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
>;
#[cfg(all(
    not(feature = "dual-task"),
    not(feature = "composite-runtime-experimental")
))]
type Backend = Dispatcher;
#[cfg(all(feature = "composite-runtime-experimental", not(feature = "dual-task")))]
type Backend =
    manekey::frontend::ingress::external_apdu::FidoGate<'static, &'static mut Dispatcher>;
#[cfg(all(feature = "composite-runtime-experimental", feature = "dual-task"))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<
    'static,
    MailboxTrustedBackend<LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>>,
>;
#[cfg(feature = "composite-runtime-experimental")]
static APDU_RESERVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(all(
    feature = "composite-interrupt-usb-common-experimental",
    not(feature = "composite-interrupt-usb-direct-experimental")
))]
type UsbMutex = embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
#[cfg(feature = "composite-interrupt-usb-direct-experimental")]



type UsbMutex = embassy_sync::blocking_mutex::raw::PanicRawMutex;
#[cfg(not(feature = "composite-interrupt-usb-common-experimental"))]
type UsbMutex = embassy_sync::blocking_mutex::raw::NoopRawMutex;
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
static USB_EXECUTOR: embassy_executor::InterruptExecutor = embassy_executor::InterruptExecutor::new();
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
static APDU_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1024> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
use embassy_stm32::pac::interrupt;
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
#[embassy_stm32::pac::interrupt]
fn EXTI0() {
    unsafe { USB_EXECUTOR.on_interrupt() }
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
fn apdu_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
fn apdu_request_live() -> bool {
    APDU_SHARED.request_is_live(apdu_clock())
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
type ApduRouter = manekey_platform_support::composite::Router<
    manekey_stm32f411::composite_runtime::Piv,
    manekey_stm32f411::composite_runtime::Pgp,
    manekey_platform_support::composite::NoObserver,
    1024,
>;
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
type ApduWorker = manekey::boundary::apdu_mailbox::Worker<
    ApduRouter,
    manekey_stm32f411::composite_runtime::Apps,
    1024,
    1024,
>;
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
#[inline(never)]
fn spawn_apdu_worker(
    spawner: Spawner,
    apps: manekey_stm32f411::composite_runtime::Apps,
) {
    let router = manekey_platform_support::composite::router::<_, _, _, 1024>();
    let worker = alloc::boxed::Box::leak(alloc::boxed::Box::new(ApduWorker::new(router, apps)));
    spawner.spawn(apdu_worker_task(worker).unwrap());
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
#[embassy_executor::task]
async fn apdu_worker_task(worker: &'static mut ApduWorker) {
    loop {
        if worker.pump(&APDU_SHARED, apdu_clock).is_err() {
            PRODUCT_STAGE.store(0xdead_0001, Ordering::Release);
            core::future::pending::<()>().await;
        }
        embassy_time::Timer::after_millis(2).await;
    }
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
#[embassy_executor::task]
async fn launch_interrupt_3ap(
    spawner: Spawner,
    usb: embassy_stm32::Peri<'static, peripherals::USB_OTG_FS>,
    dp: embassy_stm32::Peri<'static, peripherals::PA12>,
    dm: embassy_stm32::Peri<'static, peripherals::PA11>,
    arbiter: &'static SharedUsbArbiter<Backend, UsbMutex>,
    apps: manekey_stm32f411::composite_runtime::Apps,
) {
    spawn_apdu_worker(spawner, apps);
    unsafe {
        let mut core = cortex_m::Peripherals::steal();
        cortex_m::peripheral::NVIC::mask(interrupt::EXTI0);
        cortex_m::peripheral::NVIC::unpend(interrupt::EXTI0);
        core.NVIC.set_priority(interrupt::EXTI0, 0x80);
    }
    let usb_spawner = USB_EXECUTOR.start(interrupt::EXTI0);
    usb_spawner.spawn(composite_usb_task(usb, dp, dm, arbiter).unwrap());
}









































#[cfg(feature = "dual-task")]
static MAILBOX: MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX> = MailboxEndpoint::new();
#[cfg(feature = "dual-task")]
#[cfg(not(feature = "composite-runtime-experimental"))]
type WorkerService = Dispatcher;
#[cfg(all(feature = "dual-task", feature = "composite-runtime-experimental"))]
type WorkerService = manekey::boundary::mailbox::BorrowedMailboxService<'static, Dispatcher>;
#[cfg(feature = "dual-task")]
#[embassy_executor::task]
async fn trusted_task(
    worker: &'static mut LocalMailboxWorker<WorkerService, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
) {
    loop {
        let _ = worker.pump_once(&MAILBOX);
        embassy_time::Timer::after_millis(2).await;
    }
}

#[cfg(not(feature = "f411-blank-fresh-root-core"))]
bind_interrupts!(struct Irqs {
    OTG_FS => usb::InterruptHandler<peripherals::USB_OTG_FS>;
    #[cfg(not(feature = "usb-only"))]
    USART2 => usart::BufferedInterruptHandler<peripherals::USART2>;
});
#[cfg(feature = "f411-blank-fresh-root-core")]
use manekey_stm32f411::mpu_usb::Irqs;
#[cfg(all(feature = "composite-runtime-experimental", not(feature = "composite-interrupt-usb-common-experimental")))]

#[inline(never)]
fn composite_buffers(
    apps: manekey_stm32f411::composite_runtime::Apps,
) -> alloc::boxed::Box<
    CcidIoBuffers<impl manekey::frontend::ccid::CcidApduHandler<IngressArbiter<Backend>>>,
> {
    let direct = manekey::boundary::direct_apdu::DirectApdu::new(
        manekey_platform_support::composite::router::<_, _, _, 1024>(),
        apps,
    );
    alloc::boxed::Box::new(CcidIoBuffers::with_apdu(
        manekey::frontend::ingress::external_apdu::ccid_three_app_router::<_, 1024>(direct),
    ))
}
#[cfg(feature = "composite-interrupt-usb-common-experimental")]
#[inline(never)]
fn composite_mailbox_buffers() -> alloc::boxed::Box<
    CcidIoBuffers<impl manekey::frontend::ccid::CcidApduHandler<IngressArbiter<Backend>>>,
> {
    let frontend = manekey::boundary::apdu_mailbox::FrontendInto::new(
        &APDU_SHARED, apdu_clock, 1_200_000,
    ).expect("valid APDU deadline");
    alloc::boxed::Box::new(CcidIoBuffers::with_apdu(
        manekey::frontend::ingress::external_apdu::ccid_three_app_router::<_, 1024>(frontend),
    ))
}
#[cfg(feature = "composite-runtime-experimental")]
#[cfg(feature = "f411-blank-fresh-root-core")]

static SETUP_OR_NORMAL_OUT: StaticCell<[u8; 256]> = StaticCell::new();

#[cfg(feature = "composite-runtime-experimental")]
#[embassy_executor::task]
async fn composite_usb_task(
    usb_peripheral: embassy_stm32::Peri<'static, peripherals::USB_OTG_FS>,
    dp: embassy_stm32::Peri<'static, peripherals::PA12>,
    dm: embassy_stm32::Peri<'static, peripherals::PA11>,
    arbiter: &'static SharedUsbArbiter<Backend, UsbMutex>,
    #[cfg(not(feature = "composite-interrupt-usb-common-experimental"))]
    apps: manekey_stm32f411::composite_runtime::Apps,
) {
    let mut app = UsbIngressFrontend::new(arbiter);
    #[cfg(not(feature = "f411-blank-fresh-root-core"))]
    let mut out_storage = [0; 256];
    #[cfg(not(feature = "f411-blank-fresh-root-core"))]
    let out = &mut out_storage;
    #[cfg(feature = "f411-blank-fresh-root-core")]
    let out = SETUP_OR_NORMAL_OUT.init([0; 256]);
    let mut usb_config = usb::Config::default();
    usb_config.vbus_detection = false;
    let driver = usb::Driver::new_fs(usb_peripheral, dp, dm, Irqs, out, usb_config);
    #[cfg(feature = "f411-blank-fresh-root-core")]
    let driver = manekey_stm32f411::mpu_usb::setup_pump::normal_driver(driver);
    let identity = CtaphidUsbDeviceInfo::new(
        if cfg!(feature = "f411-standalone-setup") {
            "ManeKey F411 standalone"
        } else {
            "ManeKey F411 experimental entropy FIDO"
        },
        "stm32f411-p0",
    );
    let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
    config.manufacturer = Some(identity.manufacturer);
    config.product = Some(identity.product);
    config.serial_number = identity.serial_number;
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    #[cfg(not(feature = "f411-blank-fresh-root-core"))]
    let (mut descriptors, mut bos, mut control, mut state, mut ccid_state) = ([0; 256], [0; 256], [0; 256], State::new(), CcidUsbState::new());
    #[cfg(not(feature = "f411-blank-fresh-root-core"))]
    let (descriptors, bos, control, state, ccid_state) = (&mut descriptors, &mut bos, &mut control, &mut state, &mut ccid_state);
    #[cfg(feature = "f411-blank-fresh-root-core")]
    let (descriptors, bos, control, state, ccid_state) = {
        static DESCRIPTORS: StaticCell<[u8; 256]> = StaticCell::new();
        static BOS: StaticCell<[u8; 256]> = StaticCell::new();
        static CONTROL: StaticCell<[u8; 256]> = StaticCell::new();
        static STATE: StaticCell<State<'static>> = StaticCell::new();
        static CCID: StaticCell<CcidUsbState<'static>> = StaticCell::new();
        (DESCRIPTORS.init([0; 256]), BOS.init([0; 256]), CONTROL.init([0; 256]), STATE.init(State::new()), CCID.init(CcidUsbState::new()))
    };
    let mut builder = embassy_usb::Builder::new(
        driver,
        config,
        descriptors,
        bos,
        &mut [],
        control,
    );
    let hid = HidReaderWriter::<_, REPORT_SIZE, REPORT_SIZE>::new(
        &mut builder,
        state,
        embassy_usb::class::hid::Config {
            hid_subclass: HidSubclass::No,
            hid_boot_protocol: HidBootProtocol::None,
            poll_ms: identity.poll_ms,
            max_packet_size: 64,
            request_handler: None,
            report_descriptor: REPORT_DESCRIPTOR,
        },
    );
    let ccid = CcidUsbClass::new(
        &mut builder,
        ccid_state,
        64,
        manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
    );
    let mut device = builder.build();
    PRODUCT_STAGE.store(3, Ordering::Relaxed);
    #[cfg(not(feature = "composite-interrupt-usb-common-experimental"))]
    let mut buffers = composite_buffers(apps);
    #[cfg(feature = "composite-interrupt-usb-common-experimental")]
    let mut buffers = composite_mailbox_buffers();
    #[cfg(all(feature = "f411-direct-restartable-rsa-common", not(any(feature = "f411-direct-rsa-yield-experimental", feature = "f411-direct-rsa-runtime-yield-fixture"))))]
    let ccid_run = run_ccid_ingress_loop_split_cadence_experimental(
        ccid, arbiter, &mut buffers,
        core::num::NonZeroU32::new(1).unwrap(),
        core::num::NonZeroU32::new(100).unwrap(),
    );
    #[cfg(any(feature = "f411-direct-rsa-yield-experimental", feature = "f411-direct-rsa-runtime-yield-fixture"))]
    let ccid_run = run_ccid_ingress_loop_yielding_experimental(
        ccid, arbiter, &mut buffers,
        core::num::NonZeroU32::new(1).unwrap(),
        core::num::NonZeroU32::new(100).unwrap(),
    );
    #[cfg(not(feature = "f411-direct-restartable-rsa-common"))]
    let ccid_run = run_ccid_ingress_loop(ccid, arbiter, &mut buffers);
    join(
        device.run(),
        join(
            run_hid_ingress_loop(hid, &mut app),
            ccid_run,
        ),
    )
    .await;
}
#[unsafe(no_mangle)]
pub static PRODUCT_STAGE: AtomicU32 = AtomicU32::new(0);



#[cfg(feature = "f411-direct-ecc-3ap")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_DIRECT_ECC_3AP: u32 = 0x4d4b4544;
#[cfg(any(any()                                                , feature = "f411-direct-restartable-rsa-embedded-analysis", feature = "f411-dual-restartable-rsa-link-analysis"))]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_RSA_ANALYSIS_HALT: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "f411-direct-restartable-rsa-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_RSA_FIXTURE: u32 = 0x4d4b5246;
#[cfg(feature = "f411-direct-rsa-runtime-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_RSA_RUNTIME_FIXTURE: u32 = 0x4d4b5255;
#[cfg(feature = "f411-dual-restartable-rsa-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_DUAL_RSA_FIXTURE: u32 = 0x4d4b4452;












#[cfg(feature = "f411-direct-standalone")]
#[used]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_DIRECT_STANDALONE: u32 = 0x4d4b4453;
#[cfg(feature = "f411-dual-standalone")]
#[used]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_DUAL_STANDALONE: u32 = 0x4d4b5550;





#[cfg(feature = "f411-blank-fresh-root-core")]
#[embassy_executor::task]
async fn blank_setup_task(
    flash: &'static SharedFlash,
    mut presence: Presence,
    source: manekey_stm32f411::composite_runtime::SharedEntropy,
    mut led: gpio::Output<'static>,
    usb: embassy_stm32::Peri<'static, peripherals::USB_OTG_FS>,
    dp: embassy_stm32::Peri<'static, peripherals::PA12>,
    dm: embassy_stm32::Peri<'static, peripherals::PA11>,
) {
    let mut config = embassy_stm32::usb::Config::default();
    config.vbus_detection = false;
    let driver = embassy_stm32::usb::Driver::new_fs(
        usb, dp, dm, manekey_stm32f411::mpu_usb::Irqs, SETUP_OR_NORMAL_OUT.init([0; 256]), config,
    );
    manekey_stm32f411::mpu_usb::setup_pump::start(driver);
    manekey_stm32f411::composite_setup::run(flash, &mut presence, source, &mut led);
}

#[embassy_executor::main]


async fn main(spawner: Spawner) {
    #[cfg(feature = "f411-direct-standalone")]
    core::hint::black_box(&MANEKEY_F411_DIRECT_STANDALONE);
    #[cfg(feature = "f411-dual-standalone")]
    core::hint::black_box(&MANEKEY_F411_DUAL_STANDALONE);








    #[cfg(feature = "f411-dual-restartable-rsa-fixture")]
    core::hint::black_box(&MANEKEY_F411_DUAL_RSA_FIXTURE);
    #[cfg(feature = "f411-direct-restartable-rsa-fixture")]
    core::hint::black_box(&MANEKEY_F411_RSA_FIXTURE);
    #[cfg(feature = "f411-direct-rsa-runtime-fixture")]
    core::hint::black_box(&MANEKEY_F411_RSA_RUNTIME_FIXTURE);
    #[cfg(any(any()                                                , feature = "f411-direct-restartable-rsa-embedded-analysis", feature = "f411-dual-restartable-rsa-link-analysis"))]
    if MANEKEY_F411_RSA_ANALYSIS_HALT.load(Ordering::Relaxed) == 0 {
        loop { cortex_m::asm::wfi(); }
    }
    #[cfg(feature = "f411-direct-ecc-3ap")]
    core::hint::black_box(&MANEKEY_F411_DIRECT_ECC_3AP);












    #[cfg(feature = "composite-runtime-experimental")]
    core::hint::black_box(&MANEKEY_F411_LINK_ONLY);
    PRODUCT_STAGE.store(1, Ordering::Relaxed);
    let p = embassy_stm32::init(manekey_stm32f411::board::config());


    #[cfg(feature = "f411-blank-fresh-root-core")]
    let mut led = gpio::Output::new(p.PA5, gpio::Level::Low, gpio::Speed::Low);
    #[cfg(not(feature = "f411-blank-fresh-root-core"))]
    spawner.spawn(manekey_stm32f411::ui::led_task(gpio::Output::new(
        p.PA5, gpio::Level::Low, gpio::Speed::Low,
    )).unwrap());
    #[cfg(all(feature = "physical-up", not(any()                                 )))]
    #[allow(unused_mut)]
    let mut presence =
        manekey_stm32f411::ui::physical_presence(gpio::Input::new(p.PC13, gpio::Pull::Up));
    #[cfg(any(not(feature = "physical-up"), any()                                 ))]
    #[allow(unused_mut)]
    let mut presence = AlwaysPresent;
    #[cfg(not(feature = "composite-runtime-experimental"))]
    let mut source = ExperimentalEntropy::new(p.ADC1, p.TIM5);
    #[cfg(feature = "composite-runtime-experimental")]
    let mut source = {
        static ENTROPY: StaticCell<
            critical_section::Mutex<core::cell::RefCell<ExperimentalEntropy>>,
        > = StaticCell::new();
        manekey_stm32f411::composite_runtime::SharedEntropy(ENTROPY.init(
            critical_section::Mutex::new(core::cell::RefCell::new(ExperimentalEntropy::new(
                p.ADC1, p.TIM5,
            ))),
        ))
    };
    #[allow(unused_mut)]
    let mut owned_flash = embassy_stm32::flash::Flash::new_blocking(p.FLASH);




























    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    let flash = FLASH.init(critical_section::Mutex::new(core::cell::RefCell::new(
        owned_flash,
    )));


    #[cfg(all(feature = "composite-runtime-experimental", not(any()                                 )))]
    composite_heap::init();
    #[cfg(feature = "f411-blank-fresh-root-core")]
    {
        let root = manekey_stm32f411::storage::existing_device_secret(flash).ok().map(zeroize::Zeroizing::new);
        let root_missing = root.is_none();
        let initialized = if let Some(root) = root {
            let key = manekey_stm32f411::composite_shared::media_key(&root).expect("media key");
            manekey_stm32f411::composite_shared::qualify_existing_banks(
                &manekey_stm32f411::composite_runtime::ManagedMedia(flash), &key, *b"F4MUX001",
            ).is_ok()
        } else { false };
        if !initialized {
            manekey_stm32f411::composite_runtime::verify_blank_fresh(flash, root_missing)
                .expect("blank setup media");
            spawner.spawn(blank_setup_task(flash, presence, source, led, p.USB_OTG_FS, p.PA12, p.PA11).unwrap());
            return;
        }
    }
    #[cfg(feature = "f411-blank-fresh-root-core")]
    spawner.spawn(manekey_stm32f411::ui::led_task(led).unwrap());
    #[cfg(feature = "f411-direct-ecc-3ap")]
    let (manager, apps) = {
        let root = zeroize::Zeroizing::new(
            manekey_stm32f411::storage::existing_device_secret(flash).expect("existing root"),
        );
        static MANAGER: StaticCell<manekey_stm32f411::composite_runtime::Manager> =
            StaticCell::new();
        let manager: &'static manekey_stm32f411::composite_runtime::Manager = MANAGER.init(
            manekey_stm32f411::composite_runtime::open_manager(flash, &root)
                .expect("existing shared media"),
        );
        let apps = manekey_stm32f411::composite_runtime::open_apps(manager, &root, source)
            .expect("existing ECC applications");
        (manager, apps)
    };
    manekey_stm32f411::storage::initialize_records(flash).expect("paired records");
    let mut records = Storage::new(Journal::credentials(flash));
    #[cfg(not(feature = "composite-runtime-experimental"))]
    let keys =
        manekey_stm32f411::key_store::open(flash, &mut source, &mut records).expect("key store");
    #[cfg(feature = "composite-runtime-experimental")]
    let (keys, apps) = {
        #[cfg(not(feature = "f411-direct-ecc-3ap"))]
        let root = zeroize::Zeroizing::new(
            manekey_stm32f411::storage::existing_device_secret(flash).expect("existing root"),
        );
        #[cfg(not(feature = "f411-direct-ecc-3ap"))]
        static MANAGER: StaticCell<manekey_stm32f411::composite_runtime::Manager> =
            StaticCell::new();
        #[cfg(not(feature = "f411-direct-ecc-3ap"))]
        let manager = MANAGER.init(
            manekey_stm32f411::composite_runtime::open_manager(flash, &root)
                .expect("existing shared media"),
        );
        #[cfg(not(feature = "f411-direct-ecc-3ap"))]
        let apps = manekey_stm32f411::composite_runtime::open_apps(
            manager, &root, source,
            #[cfg(feature = "composite-interrupt-usb-common-experimental")]
            apdu_request_live,
        )
            .expect("existing applications");
        let pages =
            manekey_stm32f411::composite_runtime::key_pages(manager).expect("managed pages");
        let keys =
            manekey_stm32f411::key_store::open_managed_pages(pages, &mut source, &mut records)
                .expect("existing keys");
        (keys, apps)
    };
    PRODUCT_STAGE.store(2, Ordering::Relaxed);
    #[cfg(not(feature = "composite-runtime-experimental"))]
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        records,
        presence,
        UnavailableUserVerification,
        StoredPinUvAuthProvider::new_with_clock(
            JournaledPinUvAuthStorage::new(Journal::pin(flash)),
            TokenClock,
        ),
        keys,
        HmacDrbgEntropy::new(source).expect("experimental DRBG health"),
        manekey::transport::USB_TRANSPORTS,
        UiPresenceObserver::new(NoPresenceObserver, &manekey_stm32f411::ui::STATUS),
    );
    #[cfg(feature = "composite-runtime-experimental")]
    let dispatcher = {
        static DISPATCHER: StaticCell<core::mem::MaybeUninit<Dispatcher>> = StaticCell::new();
        let slot = DISPATCHER.init(core::mem::MaybeUninit::uninit());
        TrustedDispatcher::initialize_in_place_with_storage_and_observer(
            slot,
            |destination| destination.write(records),
            presence,
            UnavailableUserVerification,
            StoredPinUvAuthProvider::new_with_clock(
                JournaledPinUvAuthStorage::new(Journal::pin(flash)),
                TokenClock,
            ),
            keys,
            HmacDrbgEntropy::new(source).expect("experimental DRBG health"),
            manekey::transport::USB_TRANSPORTS,
            UiPresenceObserver::new(NoPresenceObserver, &manekey_stm32f411::ui::STATUS),
        )
    };
    #[cfg(all(feature = "composite-runtime-experimental", not(feature = "dual-task")))]
    let dispatcher =
        manekey::frontend::ingress::external_apdu::FidoGate::new(dispatcher, &APDU_RESERVED);
    #[cfg(feature = "dual-task")]
    let dispatcher = {
        static WORKER: StaticCell<
            LocalMailboxWorker<WorkerService, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
        > = StaticCell::new();
        #[cfg(not(feature = "composite-runtime-experimental"))]
        spawner.spawn(trusted_task(WORKER.init(LocalMailboxWorker::new(dispatcher))).unwrap());
        #[cfg(feature = "composite-runtime-experimental")]
        spawner.spawn(trusted_task(WORKER.init(LocalMailboxWorker::from_ref(dispatcher))).unwrap());
        MailboxTrustedBackend::new(LocalMailboxTransport::new(&MAILBOX))
    };
    #[cfg(all(feature = "composite-runtime-experimental", feature = "dual-task"))]
    let dispatcher =
        manekey::frontend::ingress::external_apdu::FidoGate::new(dispatcher, &APDU_RESERVED);
    static ARBITER: StaticCell<SharedUsbArbiter<Backend, UsbMutex>> = StaticCell::new();
    let arbiter: &'static SharedUsbArbiter<Backend, UsbMutex> =
        ARBITER.init(embassy_sync::blocking_mutex::Mutex::new(
            core::cell::RefCell::new(IngressArbiter::new(dispatcher)),
        ));
    #[cfg(feature = "composite-runtime-experimental")]
    {
        #[cfg(feature = "composite-interrupt-usb-common-experimental")]
        {


            spawner.spawn(launch_interrupt_3ap(
                spawner, p.USB_OTG_FS, p.PA12, p.PA11, arbiter, apps,
            ).unwrap());
        }
        #[cfg(not(feature = "composite-interrupt-usb-common-experimental"))]
        spawner.spawn(composite_usb_task(p.USB_OTG_FS, p.PA12, p.PA11, arbiter, apps).unwrap());
        core::future::pending::<()>().await;
    }
    #[cfg(not(feature = "composite-runtime-experimental"))]
    {
        let mut app = UsbIngressFrontend::new(arbiter);
        #[cfg(not(feature = "usb-only"))]
        static TX: StaticCell<[u8; 1024]> = StaticCell::new();
        #[cfg(not(feature = "usb-only"))]
        static RX: StaticCell<[u8; 1024]> = StaticCell::new();
        #[cfg(not(feature = "usb-only"))]
        let mut uart = usart::BufferedUart::new(
            p.USART2,
            p.PA2,
            p.PA3,
            Irqs,
            TX.init([0; 1024]),
            RX.init([0; 1024]),
            usart::Config::default(),
        )
        .unwrap();
        let mut out = [0; 256];
        let mut usb_config = usb::Config::default();
        usb_config.vbus_detection = false;
        let driver = usb::Driver::new_fs(p.USB_OTG_FS, p.PA12, p.PA11, Irqs, &mut out, usb_config);
        let identity =
            CtaphidUsbDeviceInfo::new("ManeKey F411 experimental entropy FIDO", "stm32f411-p0");
        let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
        config.manufacturer = Some(identity.manufacturer);
        config.product = Some(identity.product);
        config.serial_number = identity.serial_number;
        config.max_packet_size_0 = 64;
        config.composite_with_iads = false;
        let mut descriptors = [0; 256];
        let mut bos = [0; 256];

        let mut control = [0; 256];
        let mut state = State::new();
        #[cfg(feature = "usb-ccid")]
        let mut ccid_state = CcidUsbState::new();
        let mut builder = embassy_usb::Builder::new(
            driver,
            config,
            &mut descriptors,
            &mut bos,
            &mut [],
            &mut control,
        );
        let hid = HidReaderWriter::<_, REPORT_SIZE, REPORT_SIZE>::new(
            &mut builder,
            &mut state,
            embassy_usb::class::hid::Config {
                hid_subclass: HidSubclass::No,
                hid_boot_protocol: HidBootProtocol::None,
                poll_ms: identity.poll_ms,
                max_packet_size: 64,
                request_handler: None,
                report_descriptor: REPORT_DESCRIPTOR,
            },
        );
        #[cfg(feature = "usb-ccid")]
        let ccid = CcidUsbClass::new(
            &mut builder,
            &mut ccid_state,
            64,
            manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
        );
        let mut device = builder.build();
        PRODUCT_STAGE.store(3, Ordering::Relaxed);
        #[cfg(not(feature = "usb-only"))]
        uart.blocking_write(b"MK F411 normal worker ready\r\n")
            .unwrap();
        let usb_run = async {
            #[cfg(feature = "usb-ccid")]
            {
                static BUFFERS: StaticCell<CcidIoBuffers> = StaticCell::new();
                let buffers = BUFFERS.init(CcidIoBuffers::new());
                join(
                    device.run(),
                    join(
                        run_hid_ingress_loop(hid, &mut app),
                        run_ccid_ingress_loop(ccid, arbiter, buffers),
                    ),
                )
                .await;
            }
            #[cfg(not(feature = "usb-ccid"))]
            join(device.run(), run_hid_ingress_loop(hid, &mut app)).await;
        };
        #[cfg(not(feature = "usb-only"))]
        join(
            usb_run,
            manekey_stm32f411::internal_uart::run(uart, arbiter),
        )
        .await;
        #[cfg(feature = "usb-only")]
        usb_run.await;
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {


    PRODUCT_STAGE.store(0xdead, Ordering::Relaxed);
    loop {
        cortex_m::asm::nop();
    }
}
