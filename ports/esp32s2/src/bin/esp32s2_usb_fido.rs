#![no_std]
#![no_main]
#![cfg_attr(feature = "s2-3ap-resource-base", feature(asm_experimental_arch))]

#[cfg(all(feature = "ap-three-app-task", feature = "ap-three-app-direct"))]
compile_error!("select exactly one S2 3AP boundary");
#[cfg(all(
    feature = "ap-three-app-base",
    not(any(feature = "ap-three-app-task", feature = "ap-three-app-direct"))
))]
compile_error!("select an S2 3AP boundary");





#[cfg(all(
    feature = "ap-three-app-base",
    feature = "up-always-present",
    not(any()                             )
))]
compile_error!("S2 3AP automatic presence is restricted to the disposable test build");
#[cfg(all(feature = "ap-three-app-base", feature = "flash-managed-key-setup"))]
compile_error!("S2 3AP runtime must not create or replace FIDO managed keys");






#[cfg(feature = "ap-three-app-base")]
extern crate alloc;
#[cfg(feature = "ap-three-app-base")]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "ap-three-app-task")]
use manekey::boundary::apdu_mailbox;
#[cfg(feature = "ap-three-app-base")]
use manekey::frontend::ingress::external_apdu::{ExternalApdu, FidoGate, ccid_three_app_router};

#[cfg(feature = "ap-three-app-base")]
const AP_REQUEST: usize = 1024;
#[cfg(feature = "ap-three-app-base")]
const AP_RESPONSE: usize = 1026;
#[cfg(feature = "ap-three-app-base")]
const AP_BANK: usize = 8192;
#[cfg(feature = "ap-three-app-base")]
const AP_OBJECTS: usize = AP_BANK - 64;
#[cfg(feature = "ap-three-app-task")]
static AP_SHARED: apdu_mailbox::Shared<AP_REQUEST, AP_RESPONSE> = apdu_mailbox::Shared::new();
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ap-three-app-base")]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ap-three-app-task")]
type ApduFrontend = apdu_mailbox::FrontendInto<'static, AP_REQUEST, AP_RESPONSE>;
#[cfg(feature = "ap-three-app-task")]
type CcidRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    ExternalApdu<ApduFrontend, AP_RESPONSE>,
>;
#[cfg(feature = "ap-three-app-direct")]
type DirectApps = esp32s2::ap_composite::Apps<
    'static,
    esp32s2::entropy::EspEntropy,
    esp32s2::entropy::EspEntropy,
    ApClock,
    AP_BANK,
    AP_OBJECTS,
>;
#[cfg(feature = "ap-three-app-direct")]
type DirectRouter = esp32s2::ap_composite::AppRouter<
    'static,
    esp32s2::entropy::EspEntropy,
    esp32s2::entropy::EspEntropy,
    ApClock,
    AP_BANK,
    AP_OBJECTS,
    1024,
    1024,
>;
#[cfg(feature = "ap-three-app-direct")]
struct DirectHandle(
    &'static mut manekey::boundary::direct_apdu::DirectApdu<DirectRouter, DirectApps>,
);
#[cfg(feature = "ap-three-app-direct")]
impl manekey::frontend::apdu::ApduHandler<()> for DirectHandle {
    fn handle_apdu<'a>(
        &'a mut self,
        context: &mut (),
        command: &[u8],
    ) -> manekey::frontend::apdu::ApduOutcome<'a> {
        self.0.handle_apdu(context, command)
    }
    fn poll_deferred<'a>(
        &'a mut self,
        context: &mut (),
    ) -> Option<manekey::frontend::apdu::ApduReply<'a>> {
        self.0.poll_deferred(context)
    }
    fn poll_cancel(&mut self, context: &mut ()) {
        self.0.poll_cancel(context);
    }
    fn response_consumed(&mut self, context: &mut ()) {
        self.0.response_consumed(context);
    }
    fn owns_pending(&self, context: &()) -> bool {
        self.0.owns_pending(context)
    }
    fn disconnect(&mut self, context: &mut ()) {
        self.0.disconnect(context);
    }
    fn cancel_exchange(&mut self, context: &mut ()) {
        self.0.cancel_exchange(context);
    }
}
#[cfg(feature = "ap-three-app-direct")]
type CcidRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    ExternalApdu<DirectHandle, AP_RESPONSE>,
>;
#[cfg(feature = "ap-three-app-base")]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
fn ap_rsa_live() -> bool {
















    #[cfg(feature = "ap-three-app-task")]
    {
        AP_SHARED.request_is_live(ap_clock())
    }
    #[cfg(feature = "ap-three-app-direct")]
    {
        AP_RESERVED.load(Ordering::Acquire) && !AP_FAULT.load(Ordering::Acquire)
    }
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
#[unsafe(no_mangle)]
extern "C" fn manekey_s3_rsa_request_live() -> u32 {
    u32::from(ap_rsa_live())
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
fn ap_rsa_timeout(command: &[u8]) -> Option<u32> {
    if manekey::piv::is_rsa_key_generation_apdu(command)
        || manekey::openpgp::is_key_generation_apdu(command)
    {
        Some(600_000)
    } else {
        None
    }
}
#[cfg(feature = "ap-three-app-base")]
struct ApClock;
#[cfg(feature = "ap-three-app-base")]
impl manekey::authorization::AuthorizationClock for ApClock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}



#[cfg(feature = "usb-ccid-experimental")]
use core::cell::RefCell;
use embassy_executor::Spawner;
#[cfg(feature = "usb-ccid-experimental")]
use embassy_sync::blocking_mutex::{Mutex, raw::NoopRawMutex};
#[cfg(any(
    any()                                ,
    feature = "usb-dual-task",
    any()
))]
use embassy_time::Timer;
use esp_alloc as _;
use esp_backtrace as _;
#[cfg(not(feature = "up-always-present"))]
use esp_hal::gpio::{Level, Output};
#[cfg(all(
    feature = "experimental-ml-dsa-fips204",
    not(feature = "ml-dsa-integrated-layout")
))]
use esp_hal::ram;
use esp_hal::{
    interrupt::software::SoftwareInterruptControl,
    rng::TrngSource,
    timer::timg::TimerGroup,
    usb::otg::{
        Usb,
        embassy_usb_device::{Config as UsbConfig, Driver},
    },
};
use esp_println::println;
use esp32s2::board::{USB_DM_GPIO, USB_DP_GPIO, USB_IDENTITY};
#[cfg(all(
    not(feature = "up-always-present"),
    any(feature = "usb-ccid-experimental", feature = "usb-dual-task")
))]
use esp32s2::fido::EspUiSharedTrustedDispatcher;
#[cfg(not(feature = "client-pin-flash"))]
use esp32s2::fido::build_usb_dispatcher_with_ui_from_parts;
#[cfg(all(feature = "client-pin-flash", not(feature = "up-always-present")))]
use esp32s2::fido::build_usb_flash_dispatcher_with_ui_from_parts;
#[cfg(feature = "up-always-present")]
use esp32s2::fido::{
    EspAlwaysSharedTrustedDispatcher, build_shared_dispatcher_with_observer_from_parts,
};
#[cfg(feature = "client-pin-flash")]
use esp32s2::storage::{SharedEspFlash, new_shared_esp_flash};
#[cfg(not(feature = "usb-ccid-experimental"))]
use esp32s2::usb_hid::run_esp_usb_hid;
#[cfg(not(feature = "up-always-present"))]
use esp32s2::{board::USER_LED_ACTIVE_HIGH, presence::EspGpioUserPresence, ui::EspGpioUiOutput};
#[cfg(feature = "usb-ccid-experimental")]
use esp32s2::{
    usb_composite::{CcidIoBuffers, run_esp_usb_ingress},
    usb_ingress::{SharedArbiter, UsbIngressFrontend},
};
#[cfg(not(feature = "usb-ccid-experimental"))]
use manekey::ctaphid::CtaphidFrontend;






#[cfg(feature = "usb-ccid-experimental")]
use manekey::frontend::ingress::IngressArbiter;
#[cfg(feature = "usb-dual-task")]
use manekey::{
    boundary::{
        mailbox::{LocalMailboxTransport, LocalMailboxWorker, MailboxEndpoint},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
};
use static_cell::StaticCell;

#[cfg(feature = "up-always-present")]
type S2Dispatcher = EspAlwaysSharedTrustedDispatcher;
#[cfg(all(
    not(feature = "up-always-present"),
    any(feature = "usb-ccid-experimental", feature = "usb-dual-task")
))]
type S2Dispatcher = EspUiSharedTrustedDispatcher<EspGpioUiOutput>;
#[cfg(feature = "internal-uart")]
use esp32s2::internal_ingress::{SharedInternalIngressFrontend, run_internal_uart};
#[cfg(feature = "internal-uart")]
use manekey::transport::interconnect::{HEADER_LEN, TRAILER_LEN};

static EP_OUT_BUFFER: StaticCell<[u8; 1024]> = StaticCell::new();
#[cfg(feature = "usb-dual-task")]
type S2Worker = LocalMailboxWorker<S2Dispatcher, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>;
#[cfg(feature = "usb-dual-task")]
static MAILBOX: MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX> = MailboxEndpoint::new();
#[cfg(feature = "usb-dual-task")]
static WORKER: StaticCell<S2Worker> = StaticCell::new();
#[cfg(all(feature = "usb-ccid-experimental", feature = "usb-dual-task"))]
type S2MailboxBackend = MailboxTrustedBackend<
    LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
>;


#[cfg(feature = "client-pin-flash")]
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
#[cfg(all(
    feature = "usb-ccid-experimental",
    not(feature = "usb-dual-task"),
    not(feature = "ap-three-app-base")
))]
static ARBITER: StaticCell<SharedArbiter<S2Dispatcher>> = StaticCell::new();
#[cfg(all(feature = "usb-ccid-experimental", feature = "usb-dual-task"))]
#[cfg(not(feature = "ap-three-app-base"))]
static ARBITER: StaticCell<SharedArbiter<S2MailboxBackend>> = StaticCell::new();
#[cfg(feature = "ap-three-app-task")]
type S2ThreeAppBackend = FidoGate<'static, S2MailboxBackend>;
#[cfg(feature = "ap-three-app-direct")]
type S2ThreeAppBackend = FidoGate<'static, S2Dispatcher>;
#[cfg(feature = "ap-three-app-base")]
static ARBITER: StaticCell<SharedArbiter<S2ThreeAppBackend>> = StaticCell::new();
#[cfg(all(feature = "usb-ccid-experimental", not(feature = "ap-three-app-base")))]
static CCID_BUFFERS: StaticCell<CcidIoBuffers> = StaticCell::new();
#[cfg(feature = "ap-three-app-base")]
static CCID_BUFFERS: StaticCell<CcidIoBuffers<CcidRouter>> = StaticCell::new();

#[cfg(all(
    feature = "internal-uart",
    feature = "usb-dual-task",
    not(feature = "ap-three-app-base")
))]
type S2Backend = S2MailboxBackend;
#[cfg(all(feature = "internal-uart", feature = "ap-three-app-base"))]
type S2Backend = S2ThreeAppBackend;
#[cfg(all(
    feature = "internal-uart",
    not(feature = "usb-dual-task"),
    not(feature = "ap-three-app-base")
))]
type S2Backend = S2Dispatcher;
#[cfg(feature = "internal-uart")]
const INTERNAL_FRAME_MAX: usize = 1024 + HEADER_LEN + TRAILER_LEN;
#[cfg(feature = "internal-uart")]
const INTERNAL_RESPONSE_MAX: usize =
    manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
#[cfg(feature = "internal-uart")]
type InternalFrontend = SharedInternalIngressFrontend<S2Backend, INTERNAL_FRAME_MAX>;
#[cfg(feature = "internal-uart")]
static INTERNAL: StaticCell<InternalFrontend> = StaticCell::new();
#[cfg(feature = "internal-uart")]
static INTERNAL_RESPONSE: StaticCell<[u8; INTERNAL_RESPONSE_MAX]> = StaticCell::new();
#[cfg(feature = "internal-uart")]
#[embassy_executor::task]
async fn internal_uart_task(
    uart: esp_hal::uart::Uart<'static, esp_hal::Async>,
    frontend: &'static mut InternalFrontend,
    response: &'static mut [u8; INTERNAL_RESPONSE_MAX],
) {
    run_internal_uart(uart, frontend, response).await;
}

#[cfg(all(
    feature = "usb-dual-task",
    any(
        feature = "experimental-ml-dsa-fips204",
        feature = "experimental-ml-dsa-fips204-scratch",
        feature = "experimental-ml-dsa-mldsa-native"
    ),
    not(feature = "ml-dsa-memory-layout")
))]
compile_error!("S2 dual-task ML-DSA requires the integrated memory layout");

#[cfg(feature = "usb-dual-task")]
#[embassy_executor::task]
async fn trusted_task(worker: &'static mut S2Worker) {
    loop {
        let _ = worker.pump_once(&MAILBOX);
        Timer::after_millis(2).await;
    }
}









































































































































esp_bootloader_esp_idf::esp_app_desc!();

#[esp_hal::main]

async fn main(spawner: Spawner) {
    let peripherals = esp_hal::init(esp_hal::Config::default());

    #[cfg(all(feature = "ml-dsa-memory-layout", not(feature = "ap-three-app-base")))]
    esp_alloc::heap_allocator!(#[unsafe(link_section = ".ml_dsa_heap")] size: 8 * 1024);
    #[cfg(feature = "ap-three-app-base")]
    esp_alloc::heap_allocator!(#[unsafe(link_section = ".ml_dsa_heap")] size: 64 * 1024);
    #[cfg(all(
        feature = "experimental-ml-dsa-fips204",
        not(feature = "ml-dsa-memory-layout")
    ))]
    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 32 * 1024);
    #[cfg(all(
        not(feature = "experimental-ml-dsa-fips204"),
        not(feature = "ml-dsa-memory-layout")
    ))]
    esp_alloc::heap_allocator!(size: 64 * 1024);








    let _ = spawner;









    println!("MANEKEY ESP32-S2 USB FIDO");








    println!("USB FS D+ GPIO{USB_DP_GPIO}, D- GPIO{USB_DM_GPIO}");
    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);






    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    let usb = Usb::new_fs(peripherals.USB_FS, peripherals.GPIO20, peripherals.GPIO19);
    let driver = Driver::new(usb, EP_OUT_BUFFER.init([0; 1024]), UsbConfig::default());
    #[cfg(feature = "client-pin-flash")]
    let flash = FLASH.init(new_shared_esp_flash(peripherals.FLASH));
    #[cfg(feature = "up-always-present")]
    let dispatcher = build_shared_dispatcher_with_observer_from_parts(
        flash,
        manekey::presence::AlwaysPresent,
        peripherals.SHA,
        peripherals.AES,
        manekey::transport::USB_TRANSPORTS,
        esp32s2::presence::EspTextPresenceObserver,
    );
    #[cfg(all(feature = "client-pin-flash", not(feature = "up-always-present")))]
    let dispatcher = build_usb_flash_dispatcher_with_ui_from_parts(
        flash,
        EspGpioUserPresence::from_gpio0(peripherals.GPIO0),
        EspGpioUiOutput::new(
            Output::new(peripherals.GPIO13, Level::Low, Default::default()),
            USER_LED_ACTIVE_HIGH,
        ),
        peripherals.SHA,
        peripherals.AES,
    );
    #[cfg(not(feature = "client-pin-flash"))]
    let dispatcher = build_usb_dispatcher_with_ui_from_parts(
        peripherals.FLASH,
        EspGpioUserPresence::from_gpio0(peripherals.GPIO0),
        EspGpioUiOutput::new(
            Output::new(peripherals.GPIO13, Level::Low, Default::default()),
            USER_LED_ACTIVE_HIGH,
        ),
        peripherals.SHA,
        peripherals.AES,
    );
    println!("ESP32-S2 USB FIDO initialized");
    #[cfg(feature = "ap-rsa-hw-base")]
    esp32s2::crypto::initialize_rsa_modexp(peripherals.RSA);
    #[cfg(feature = "ap-three-app-base")]
    let ap_worker = {
        use esp32s2::{
            ap_composite,
            flash_region::{EspFlashRegion, EspFlashStorageSource},
            object_flash::EspObjectFlash,
        };
        use manekey::storage_region::FixedPageRegion;
        use manekey_platform_support::object_media::{binding::Binding, profiles};
        let reserved = [EspFlashRegion {
            base: 0x3fa000,
            len: 0x6000,
            source: EspFlashStorageSource::Fallback,
        }];
        let [piv, pgp] = ap_composite::resolve_media_partitions(flash, &reserved)
            .expect("explicit AP media partitions required");
        if piv.len < 0x6000 || pgp.len < 0x6000 {
            panic!("AP media partition too small");
        }
        let binding = |profile: manekey_platform_support::object_media::profiles::Profile,
                       base: u32| {
            Binding::<AP_BANK, AP_OBJECTS>::new(profile.layout(
                FixedPageRegion::new(base as usize, 4096, 2),
                FixedPageRegion::new(base as usize + 8192, AP_BANK, 2),
            ))
        };
        let piv_flash = EspObjectFlash::new(flash, piv).expect("PIV flash");
        let pgp_flash = EspObjectFlash::new(flash, pgp).expect("OpenPGP flash");
        let piv_binding = binding(profiles::PIV, piv.base);
        let pgp_binding = binding(profiles::OPENPGP, pgp.base);







































        let apps = ap_composite::open_existing(
            piv_flash,
            piv_binding,
            esp32s2::entropy::build_trng_entropy(),
            ApClock,
            pgp_flash,
            pgp_binding,
            esp32s2::entropy::build_trng_entropy(),
            &reserved,
            #[cfg(feature = "ap-rsa-hw-cooperative-base")]
            ap_rsa_live,
        );
        let apps = apps.expect("AP media unavailable or partially initialized");
        #[cfg(feature = "ap-three-app-task")]
        let owner = alloc::boxed::Box::leak(alloc::boxed::Box::new(ap_composite::worker::<
            _,
            _,
            _,
            AP_BANK,
            AP_OBJECTS,
            1024,
            1024,
            AP_REQUEST,
            AP_RESPONSE,
        >(apps)));
        #[cfg(feature = "ap-three-app-direct")]
        let owner = DirectHandle(alloc::boxed::Box::leak(alloc::boxed::Box::new(
            manekey::boundary::direct_apdu::DirectApdu::new(
                manekey_platform_support::composite::router_with_chaining_capacity(),
                apps,
            ),
        )));
        owner
    };
    #[cfg(feature = "usb-dual-task")]
    let backend = {
        spawner.spawn(trusted_task(WORKER.init(S2Worker::new(dispatcher))).unwrap());
        MailboxTrustedBackend::new(LocalMailboxTransport::new(&MAILBOX))
    };
    #[cfg(not(feature = "usb-dual-task"))]
    let backend = dispatcher;
    #[cfg(feature = "ap-three-app-base")]
    let backend = FidoGate::with_fault(backend, &AP_RESERVED, &AP_FAULT);
    #[cfg(feature = "usb-ccid-experimental")]
    {
        let arbiter = ARBITER.init(Mutex::<NoopRawMutex, _>::new(RefCell::new(
            IngressArbiter::new(backend),
        )));
        let mut usb_fido = UsbIngressFrontend::new(arbiter);
        #[cfg(feature = "internal-uart")]
        {
            use esp_hal::uart::{Config, RxConfig, Uart};
            let uart = Uart::new(
                peripherals.UART0,
                Config::default()
                    .with_baudrate(115_200)
                    .with_rx(RxConfig::default().with_fifo_full_threshold(1)),
            )
            .expect("S2 UART0 configuration")
            .with_tx(peripherals.GPIO43)
            .with_rx(peripherals.GPIO44)
            .into_async();
            spawner.spawn(
                internal_uart_task(
                    uart,
                    INTERNAL.init(InternalFrontend::new(0, arbiter)),
                    INTERNAL_RESPONSE.init([0; INTERNAL_RESPONSE_MAX]),
                )
                .expect("create Internal UART task"),
            );
            println!("S2 Internal UART0 GPIO43 TX/GPIO44 RX 115200 8N1");
        }
        #[cfg(not(feature = "ap-three-app-base"))]
        let ccid = CCID_BUFFERS.init(CcidIoBuffers::new());
        #[cfg(feature = "ap-three-app-task")]
        let ccid = {
            let frontend = ApduFrontend::new(&AP_SHARED, ap_clock, 60_000).expect("APDU mailbox");
            #[cfg(feature = "ap-rsa-hw-cooperative-base")]
            let frontend = frontend.with_timeout_selector(ap_rsa_timeout);
            CCID_BUFFERS.init(CcidIoBuffers::with_apdu(ccid_three_app_router(frontend)))
        };
        #[cfg(feature = "ap-three-app-direct")]
        let ccid = CCID_BUFFERS.init(CcidIoBuffers::with_apdu(ccid_three_app_router(ap_worker)));



        let usb_identity = &USB_IDENTITY;
        let usb = run_esp_usb_ingress(driver, &mut usb_fido, usb_identity, true, ccid);
        #[cfg(feature = "ap-three-app-task")]
        {
            use manekey::boundary::{
                apdu_mailbox::pump_mailbox_when_fido_idle, mailbox::MailboxState,
            };
            let ap_task = async move {
                loop {
                    if !AP_FAULT.load(Ordering::Acquire) && AP_RESERVED.load(Ordering::Acquire) {
                        let idle = match MAILBOX.state() {
                            Ok(state) => state == MailboxState::Idle,
                            Err(_) => {
                                AP_FAULT.store(true, Ordering::Release);
                                false
                            }
                        };
                        if pump_mailbox_when_fido_idle(
                            !idle, ap_worker, &AP_SHARED, ap_clock, &AP_FAULT,
                        )
                        .is_err()
                        {
                            AP_RESERVED.store(true, Ordering::Release);
                            AP_FAULT.store(true, Ordering::Release);
                        }
                    }
                    Timer::after_millis(2).await;
                }
            };
            embassy_futures::join::join(usb, ap_task).await;
            unreachable!()
        }
        #[cfg(not(feature = "ap-three-app-task"))]
        usb.await
    }
    #[cfg(not(feature = "usb-ccid-experimental"))]
    let ctaphid = CtaphidFrontend::with_trusted_backend(backend);
    #[cfg(not(feature = "usb-ccid-experimental"))]
    run_esp_usb_hid(driver, ctaphid, &USB_IDENTITY).await
}
