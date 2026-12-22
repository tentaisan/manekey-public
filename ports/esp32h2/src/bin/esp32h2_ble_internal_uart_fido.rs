
#![no_std]
#![no_main]









#[cfg(feature = "ap-three-app-base")]
extern crate esp32h2 as manekey_esp32;
#[cfg(feature = "ap-three-app-base")]
#[path = "../../../esp-common/src/three_app_owner.rs"]
mod three_app;

#[cfg(feature = "ml-dsa-mldsa-native-backend")]
compile_error!("H2 BLE ML-DSA requires a separate runtime memory qualification");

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
    uart::{ClockSource, Config, RxConfig, Uart},
};
use esp32h2::{
    ble_fido::{
        BLE_PACKET_LEN, EspBleHostResources, build_ble_controller,
        run_ble_peripheral_encrypted_with_bond_store_using_resources, start_ble_rtos,
    },
    ble_ingress::{SharedArbiter, SharedBleIngressFrontend},
    fido::{EspSharedTrustedDispatcher, build_boot_dispatcher_with_observer},
    internal_ingress::SharedInternalIngressFrontend,
    storage::{EspFlashBondStore, SharedEspFlash, new_shared_esp_flash},
};
use manekey::{
    ctaphid::trusted::TRUSTED_RESPONSE_MAX,
    frontend::ingress::{IngressArbiter, IngressId, IngressKind},
    transport::interconnect::{HEADER_LEN, TRAILER_LEN},
};
use static_cell::StaticCell;

#[cfg(all(not(feature = "ble-dual-task"), not(feature = "ap-three-app-base")))]
type Backend = Dispatcher;
type Dispatcher = EspSharedTrustedDispatcher<esp32h2::board_ui::StatusPixel>;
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
#[cfg(all(feature = "ble-dual-task", feature = "ap-three-app-base"))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, MailboxBackend>;
#[cfg(all(not(feature = "ble-dual-task"), feature = "ap-three-app-base"))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, Dispatcher>;
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1026> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
type Card = manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1026>;
#[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
type Card = three_app::Handle;
#[cfg(feature = "ap-three-app-base")]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<Card, 1026>,
>;
#[cfg(feature = "ap-three-app-base")]
type CardLink = manekey::frontend::chunk_usb_link::ChunkUsbLink<'static, CardRouter>;
const FRAME_MAX: usize = 1024 + HEADER_LEN + TRAILER_LEN;
const RESPONSE_MAX: usize = TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
type Internal = SharedInternalIngressFrontend<Backend, FRAME_MAX>;
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
static ARBITER: StaticCell<SharedArbiter<Backend>> = StaticCell::new();
static INTERNAL: StaticCell<Internal> = StaticCell::new();
static RESPONSE: StaticCell<[u8; RESPONSE_MAX]> = StaticCell::new();
static RESOURCES: StaticCell<EspBleHostResources> = StaticCell::new();
#[cfg(feature = "ble-dual-task")]
static MAILBOX: esp32h2::mailbox::EspMailboxEndpoint = esp32h2::mailbox::EspMailboxEndpoint::new();
#[cfg(feature = "ble-dual-task")]
static WORKER: StaticCell<esp32h2::mailbox::EspLocalTrustedWorker<Dispatcher>> = StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();



































#[embassy_executor::task]
async fn uart_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut Internal,
    response: &'static mut [u8; RESPONSE_MAX],
    #[cfg(feature = "ap-three-app-base")] arbiter: &'static SharedArbiter<Backend>,
    #[cfg(feature = "ap-three-app-base")] flash: &'static SharedEspFlash<'static>,
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))] spawner: Spawner,
) {
    #[cfg(not(feature = "ap-three-app-base"))]
    esp32h2::internal_ingress::run_internal_uart(uart, frontend, response).await;
    #[cfg(feature = "ap-three-app-base")]
    {
        static LINK: StaticCell<CardLink> = StaticCell::new();
        static HID_REQUEST: StaticCell<[u8; 1024]> = StaticCell::new();
        static HID_RESPONSE: StaticCell<[u8; TRUSTED_RESPONSE_MAX]> = StaticCell::new();
        static CCID_REQUEST: StaticCell<[u8; 1040]> = StaticCell::new();
        static CCID_RESPONSE: StaticCell<[u8; 1040]> = StaticCell::new();
        #[cfg(not(feature = "ble-dual-task"))]
        let card = three_app::open(flash);
        #[cfg(feature = "ble-dual-task")]
        let card = {
            spawner.spawn(ap_task(three_app::worker(flash)).unwrap());
            Card::new(&AP_SHARED, ap_clock, 60_000).expect("APDU mailbox")
        };
        let link = LINK.init_with(|| {
            CardLink::new(
                HID_REQUEST.init([0; 1024]),
                HID_RESPONSE.init([0; TRUSTED_RESPONSE_MAX]),
                1,
                CCID_REQUEST.init([0; 1040]),
                CCID_RESPONSE.init([0; 1040]),
                manekey::frontend::ingress::external_apdu::ccid_three_app_router(card),
            )
        });
        esp32h2::chunk_uart::run_multiplexed(uart, arbiter, frontend, link, response).await;
    }
}

#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
#[embassy_executor::task]
async fn ap_task(worker: &'static mut three_app::Worker) {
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
async fn trusted_task(worker: &'static mut esp32h2::mailbox::EspLocalTrustedWorker<Dispatcher>) {
    esp32h2::mailbox::run_local_trusted_worker(worker, &MAILBOX).await;
}

#[esp_rtos::main]
async fn main(spawner: Spawner) {


    esp_println::logger::init_logger(log::LevelFilter::Info);
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));























































    #[cfg(not(feature = "ap-three-app-base"))]
    esp_alloc::heap_allocator!(size: 48 * 1024);
    #[cfg(feature = "ap-three-app-base")]
    esp_alloc::heap_allocator!(size: 64 * 1024);
    start_ble_rtos(p.TIMG0, p.SW_INTERRUPT);
    let _source = TrngSource::new(p.RNG, p.ADC1);
    #[cfg(feature = "h2-ap-hw-ecc")]
    assert!(
        esp_hal::efuse::chip_revision() >= esp_hal::efuse::ChipRevision::from_combined(102),
        "H2 HW ECC requires revision 1.2 or later"
    );
    #[cfg(feature = "h2-ap-hw-ecc")]
    let mut ecc = esp_hal::ecc::EccBackend::new(
        p.ECC,
        esp_hal::ecc::Config::default().with_enhanced_security(true),
    );
    #[cfg(feature = "h2-ap-hw-ecc")]
    let _ecc_driver = ecc.start();
    #[cfg(feature = "h2-ap-hw-ecc")]
    {
        let stage = esp32h2::ecc_point::self_test_stage();
        assert_eq!(stage, 0, "H2 ECC self-test failed");
        esp_println::println!("H2 ECC self-test passed");
    }





























    let flash = FLASH.init(new_shared_esp_flash(p.FLASH));
    let pixel = esp32h2::board_ui::StatusPixel::new(p.RMT, p.GPIO8);
    let dispatcher = build_boot_dispatcher_with_observer(
        flash,
        p.GPIO9,
        p.SHA,
        p.AES,
        manekey::transport::BLE_TRANSPORTS,
        pixel,
    );
    #[cfg(feature = "ble-dual-task")]
    let backend = {
        spawner.spawn(
            trusted_task(WORKER.init(esp32h2::mailbox::EspLocalTrustedWorker::new(dispatcher)))
                .unwrap(),
        );
        MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
            &MAILBOX,
        ))
    };
    #[cfg(not(feature = "ble-dual-task"))]
    let backend = dispatcher;
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
    let backend = manekey::frontend::ingress::external_apdu::FidoGate::with_fault(
        backend,
        &AP_RESERVED,
        &AP_FAULT,
    );
    #[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
    let backend = manekey::frontend::ingress::external_apdu::FidoGate::new(backend, &AP_RESERVED);
    let arbiter = ARBITER.init(Mutex::new(RefCell::new(IngressArbiter::new(backend))));
    let ble =
        SharedBleIngressFrontend::new(BLE_PACKET_LEN, IngressId::new(IngressKind::Ble, 0), arbiter);
    let frontend = INTERNAL.init(Internal::new(0, arbiter));
    let response = RESPONSE.init([0; RESPONSE_MAX]);
    let uart = Uart::new(
        p.UART0,
        Config::default()
            .with_baudrate(115_200)
            .with_clock_source(ClockSource::Xtal)
            .with_rx(RxConfig::default().with_fifo_full_threshold(1)),
    )
    .expect("COM UART0")
    .with_tx(p.GPIO24)
    .with_rx(p.GPIO23)
    .into_async();
    spawner.spawn(
        uart_task(
            uart,
            frontend,
            response,
            #[cfg(feature = "ap-three-app-base")]
            arbiter,
            #[cfg(feature = "ap-three-app-base")]
            flash,
            #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
            spawner,
        )
        .unwrap(),
    );
    let bond = EspFlashBondStore::new(flash);
    let resources = RESOURCES.init(EspBleHostResources::new());
    let controller = build_ble_controller(p.BT);

    let led = Output::new(p.GPIO10, Level::Low, Default::default());
    esp_println::println!("H2 shared UART/BLE ready; BOOT GPIO9; Direct/task is not isolation");
    run_ble_peripheral_encrypted_with_bond_store_using_resources(
        controller, led, ble, bond, resources,
    )
    .await;
}
