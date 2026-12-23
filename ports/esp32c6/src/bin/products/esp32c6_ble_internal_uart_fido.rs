





#![no_std]
#![no_main]

#[cfg(feature = "ap-three-app-base")]
extern crate esp32c6 as manekey_esp32;
#[cfg(feature = "ap-three-app-base")]
#[path = "../../../../esp-common/src/three_app_owner.rs"]
mod wroom_3ap;

#[cfg(feature = "log-uart")]
compile_error!("internal UART uses D6/D7; build this product with log-jtag-serial, not log-uart");







#[cfg(all(
    any(
        feature = "experimental-ml-dsa-fips204",
        feature = "experimental-ml-dsa-mldsa-native"
    ),
    not(any(
        feature = "ml-dsa-integrated-layout",
        feature = "ml-dsa-native-integrated-layout"
    ))
))]
compile_error!("C6 internal UART ML-DSA requires its explicit integrated layout feature");

#[cfg(all(
    feature = "experimental-ml-dsa-fips204",
    feature = "experimental-ml-dsa-mldsa-native"
))]
compile_error!("select exactly one C6 ML-DSA backend");

use core::cell::RefCell;
#[cfg(feature = "ap-three-app-base")]
use core::sync::atomic::AtomicBool;
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
use core::sync::atomic::Ordering;

use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::Mutex;
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::{
    Async,
    clock::CpuClock,
    gpio::{Level, Output},
    rng::TrngSource,
    uart::{ClockSource, Config as UartConfig, RxConfig, Uart},
};
use esp_println::println;


use esp32c6::{
    ble_fido::{
        BLE_PACKET_LEN, EspBleHostResources, build_ble_controller,
        run_ble_peripheral_encrypted_with_bond_store_using_resources, start_ble_rtos,
    },
    ble_ingress::{SharedArbiter, SharedBleIngressFrontend},
    fido::{EspSharedTrustedDispatcher, build_ble_dispatcher_from_shared_flash},
    internal_ingress::SharedInternalIngressFrontend,
    storage::{EspFlashBondStore, new_shared_esp_flash},
};





use manekey::{
    ctaphid::trusted::TRUSTED_RESPONSE_MAX,
    frontend::{
        ingress::{IngressArbiter, IngressId, IngressKind},
        internal::INTERNAL_CTAP2_CHANNEL,
    },
    transport::interconnect::{HEADER_LEN, TRAILER_LEN},
};
use static_cell::StaticCell;

const UART_INSTANCE: u8 = 0;
const UART_FRAME_MAX: usize = 1024 + HEADER_LEN + TRAILER_LEN;
const UART_RESPONSE_FRAME_MAX: usize = TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
const BLE_INGRESS: IngressId = IngressId::new(IngressKind::Ble, 0);

#[cfg(all(not(feature = "ble-dual-task"), not(feature = "ap-three-app-base")))]
type Backend = EspSharedTrustedDispatcher;
#[cfg(feature = "ble-dual-task")]
type MailboxBackend = manekey::boundary::mailbox_backend::MailboxTrustedBackend<
    manekey::boundary::mailbox::LocalMailboxTransport<
        'static,
        { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX },
        TRUSTED_RESPONSE_MAX,
    >,
>;
#[cfg(all(feature = "ble-dual-task", not(feature = "ap-three-app-base")))]
type Backend = MailboxBackend;
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, MailboxBackend>;
#[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
type Backend =
    manekey::frontend::ingress::external_apdu::FidoGate<'static, EspSharedTrustedDispatcher>;
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1026> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<wroom_3ap::Handle, 1026>,
>;
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<
        manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1026>,
        1026,
    >,
>;
#[cfg(feature = "ap-three-app-base")]
type CardLink = manekey::frontend::chunk_usb_link::ChunkUsbLink<'static, CardRouter>;
type InternalFrontend = SharedInternalIngressFrontend<Backend, UART_FRAME_MAX>;

static FLASH: StaticCell<esp32c6::storage::SharedEspFlash<'static>> = StaticCell::new();
static ARBITER: StaticCell<SharedArbiter<Backend>> = StaticCell::new();
static INTERNAL: StaticCell<InternalFrontend> = StaticCell::new();
static UART_RESPONSE: StaticCell<[u8; UART_RESPONSE_FRAME_MAX]> = StaticCell::new();
static RESOURCES: StaticCell<EspBleHostResources> = StaticCell::new();
#[cfg(feature = "ble-dual-task")]
static MAILBOX: esp32c6::mailbox::EspMailboxEndpoint = esp32c6::mailbox::EspMailboxEndpoint::new();
#[cfg(feature = "ble-dual-task")]
static WORKER: StaticCell<esp32c6::mailbox::EspLocalTrustedWorker<EspSharedTrustedDispatcher>> =
    StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();



















































































#[embassy_executor::task]
async fn internal_uart_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut InternalFrontend,
    response: &'static mut [u8; UART_RESPONSE_FRAME_MAX],
    #[cfg(feature = "ap-three-app-base")] arbiter: &'static SharedArbiter<Backend>,
    #[cfg(feature = "ap-three-app-base")] flash: &'static esp32c6::storage::SharedEspFlash<'static>,
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))] spawner: Spawner,
) {
    #[cfg(feature = "ap-three-app-base")]
    {
        use manekey::frontend::ingress::external_apdu::ccid_three_app_router;
        static LINK: StaticCell<CardLink> = StaticCell::new();
        static HID_REQUEST: StaticCell<[u8; 1024]> = StaticCell::new();
        static HID_RESPONSE: StaticCell<[u8; TRUSTED_RESPONSE_MAX]> = StaticCell::new();
        static CCID_REQUEST: StaticCell<[u8; 1040]> = StaticCell::new();
        static CCID_RESPONSE: StaticCell<[u8; 1040]> = StaticCell::new();
        #[cfg(not(feature = "ble-dual-task"))]
        let card = wroom_3ap::open(flash);
        #[cfg(feature = "ble-dual-task")]
        let card = {
            spawner.spawn(ap_task(wroom_3ap::worker(flash)).unwrap());
            manekey::boundary::apdu_mailbox::FrontendInto::new(&AP_SHARED, ap_clock, 60_000)
                .expect("APDU mailbox")
        };
        let link = LINK.init_with(|| {
            manekey::frontend::chunk_usb_link::ChunkUsbLink::new(
                HID_REQUEST.init([0; 1024]),
                HID_RESPONSE.init([0; TRUSTED_RESPONSE_MAX]),
                1,
                CCID_REQUEST.init([0; 1040]),
                CCID_RESPONSE.init([0; 1040]),
                ccid_three_app_router(card),
            )
        });
        esp32c6::chunk_uart::run_multiplexed(uart, arbiter, frontend, link, response).await;
    }
    #[cfg(not(feature = "ap-three-app-base"))]
    {











        esp32c6::internal_ingress::run_internal_uart(uart, frontend, response).await;
    }
}

#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
#[embassy_executor::task]
async fn ap_task(worker: &'static mut wroom_3ap::Worker) {
    use manekey::boundary::{apdu_mailbox::pump_mailbox_when_fido_idle, mailbox::MailboxState};
    loop {
        if !AP_FAULT.load(Ordering::Acquire) && AP_RESERVED.load(Ordering::Acquire) {
            let idle = match MAILBOX.state() {
                Ok(state) => state == MailboxState::Idle,
                Err(_) => {
                    AP_FAULT.store(true, Ordering::Release);
                    false
                }
            };
            if pump_mailbox_when_fido_idle(!idle, worker, &AP_SHARED, ap_clock, &AP_FAULT).is_err()
            {
                AP_RESERVED.store(true, Ordering::Release);
                AP_FAULT.store(true, Ordering::Release);
            }
        }
        embassy_time::Timer::after_millis(2).await;
    }
}

#[cfg(feature = "ble-dual-task")]
#[embassy_executor::task]
async fn trusted_task(
    worker: &'static mut esp32c6::mailbox::EspLocalTrustedWorker<EspSharedTrustedDispatcher>,
) {
    esp32c6::mailbox::run_local_trusted_worker(worker, &MAILBOX).await;
}

#[embassy_executor::task]
async fn status_led(mut led: Output<'static>) {
    loop {
        let active =
            esp32c6::board::UI_STATUS.get() == manekey::presence::PresenceUiHint::TouchRequired;
        led.set_level(if active { Level::Low } else { Level::High });
        embassy_time::Timer::after_millis(2).await;
    }
}


































































#[esp_rtos::main]

async fn main(spawner: Spawner) {
    esp_println::logger::init_logger(log::LevelFilter::Info);
    println!("MANEKEY ESP32-C6 BLE/internal-UART FIDO boot");
    println!(
        "internal UART: 115200 8N1, D6/GPIO16 TX, D7/GPIO17 RX, MK CTAP2 channel={INTERNAL_CTAP2_CHANNEL}"
    );




    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    #[cfg(any(
        feature = "ml-dsa-integrated-layout",
        feature = "ml-dsa-native-integrated-layout"
    ))]
    esp_alloc::heap_allocator!(#[unsafe(link_section = ".ml_dsa_heap")] size: 32 * 1024);
    #[cfg(all(
        feature = "ap-three-app-base",
        any(
            feature = "ml-dsa-integrated-layout",
            feature = "ml-dsa-native-integrated-layout"
        )
    ))]
    esp_alloc::heap_allocator!(size: 32 * 1024);
    #[cfg(not(any(
        feature = "ml-dsa-integrated-layout",
        feature = "ml-dsa-native-integrated-layout"
    )))]
    esp_alloc::heap_allocator!(size: 96 * 1024);



    #[allow(unused_mut)]
    let mut led = Output::new(peripherals.GPIO21, Level::Low, Default::default());


    start_ble_rtos(peripherals.TIMG0, peripherals.SW_INTERRUPT);


    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);

    #[cfg(feature = "ap-rsa-hw-base")]
    esp32c6::crypto::initialize_rsa_modexp(peripherals.RSA);



























    let flash = FLASH.init(new_shared_esp_flash(peripherals.FLASH));
    let dispatcher = build_ble_dispatcher_from_shared_flash(
        flash,
        peripherals.GPIO2,
        peripherals.SHA,
        peripherals.AES,
        peripherals.ECC,
    );
    #[cfg(feature = "ble-dual-task")]
    let backend = {
        spawner.spawn(
            trusted_task(WORKER.init(esp32c6::mailbox::EspLocalTrustedWorker::new(dispatcher)))
                .unwrap(),
        );
        MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
            &MAILBOX,
        ))
    };
    #[cfg(not(feature = "ble-dual-task"))]
    let backend = dispatcher;
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
    let backend = Backend::with_fault(backend, &AP_RESERVED, &AP_FAULT);
    #[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
    let backend = Backend::new(backend, &AP_RESERVED);
    let arbiter = ARBITER.init(Mutex::new(RefCell::new(IngressArbiter::new(backend))));
    let ble_fido = SharedBleIngressFrontend::new(BLE_PACKET_LEN, BLE_INGRESS, arbiter);
    let internal = INTERNAL.init(InternalFrontend::new(UART_INSTANCE, arbiter));
    let response = UART_RESPONSE.init([0; UART_RESPONSE_FRAME_MAX]);
    let uart_config = UartConfig::default()
        .with_baudrate(115_200)
        .with_clock_source(ClockSource::Xtal)

        .with_rx(RxConfig::default().with_fifo_full_threshold(1));
    let uart = Uart::new(peripherals.UART0, uart_config)
        .expect("UART0 configuration")
        .with_tx(peripherals.GPIO16)
        .with_rx(peripherals.GPIO17)
        .into_async();
    let bond_store = EspFlashBondStore::new(flash);
    let resources = RESOURCES.init(EspBleHostResources::new());
    let controller = build_ble_controller(peripherals.BT);



    spawner.spawn(
        internal_uart_task(
            uart,
            internal,
            response,
            #[cfg(feature = "ap-three-app-base")]
            arbiter,
            #[cfg(feature = "ap-three-app-base")]
            flash,
            #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
            spawner,
        )
        .expect("create internal UART task"),
    );
    spawner.spawn(
        status_led(Output::new(
            peripherals.GPIO15,
            Level::High,
            Default::default(),
        ))
        .unwrap(),
    );
    run_ble_peripheral_encrypted_with_bond_store_using_resources(
        controller, led, ble_fido, bond_store, resources,
    )
    .await;
}
