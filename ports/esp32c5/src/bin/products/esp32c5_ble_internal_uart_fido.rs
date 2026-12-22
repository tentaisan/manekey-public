
#![no_std]
#![no_main]

#[cfg(feature = "ap-three-app-base")]
extern crate esp32c5 as manekey_esp32;
#[cfg(feature = "ap-three-app-base")]
#[path = "../../../../esp-common/src/three_app_owner.rs"]
mod wroom_3ap;

#[cfg(feature = "log-uart")]
compile_error!("Internal UART owns UART0; use log-jtag-serial");



use core::cell::RefCell;
#[cfg(feature = "ap-three-app-base")]
use core::sync::atomic::{AtomicBool, Ordering};
use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::Mutex;
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::{
    Async,
    clock::CpuClock,
    gpio::{Level, Output},
    peripherals::{GPIO27, RMT},
    uart::{ClockSource, Config as UartConfig, RxConfig, Uart},
};
use esp_println::println;
use esp32c5::{
    ble_fido::{
        BLE_PACKET_LEN, EspBleHostResources, build_ble_controller,
        run_ble_peripheral_encrypted_with_bond_store_using_resources, start_ble_rtos,
    },
    ble_ingress::{SharedArbiter, SharedBleIngressFrontend},
    board_ui::run_status_pixel,
    fido::{EspSharedTrustedDispatcher, build_ble_dispatcher_from_shared_flash},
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
#[cfg(all(feature = "ble-dual-task", feature = "ap-three-app-base"))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, MailboxBackend>;
#[cfg(all(not(feature = "ble-dual-task"), feature = "ap-three-app-base"))]
type Backend =
    manekey::frontend::ingress::external_apdu::FidoGate<'static, EspSharedTrustedDispatcher>;
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
static AP_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1026> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<
        manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1026>,
        1026,
    >,
>;
#[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<wroom_3ap::Handle, 1026>,
>;
#[cfg(feature = "ap-three-app-base")]
type CardLink = manekey::frontend::chunk_usb_link::ChunkUsbLink<'static, CardRouter>;
type InternalFrontend = SharedInternalIngressFrontend<Backend, { 1024 + HEADER_LEN + TRAILER_LEN }>;
const RESPONSE_MAX: usize = TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
static ARBITER: StaticCell<SharedArbiter<Backend>> = StaticCell::new();
static INTERNAL: StaticCell<InternalFrontend> = StaticCell::new();
static RESPONSE: StaticCell<[u8; RESPONSE_MAX]> = StaticCell::new();
static RESOURCES: StaticCell<EspBleHostResources> = StaticCell::new();
#[cfg(feature = "ble-dual-task")]
static MAILBOX: esp32c5::mailbox::EspMailboxEndpoint = esp32c5::mailbox::EspMailboxEndpoint::new();
#[cfg(feature = "ble-dual-task")]
static WORKER: StaticCell<esp32c5::mailbox::EspLocalTrustedWorker<EspSharedTrustedDispatcher>> =
    StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();


















































#[embassy_executor::task]
async fn internal_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut InternalFrontend,
    response: &'static mut [u8; RESPONSE_MAX],
    #[cfg(feature = "ap-three-app-base")] arbiter: &'static SharedArbiter<Backend>,
    #[cfg(feature = "ap-three-app-base")] flash: &'static SharedEspFlash<'static>,
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))] spawner: Spawner,
) {
    #[cfg(not(feature = "ap-three-app-base"))]
    esp32c5::internal_ingress::run_internal_uart(uart, frontend, response).await;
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


        esp32c5::chunk_uart::run_multiplexed(uart, arbiter, frontend, link, response).await;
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
#[embassy_executor::task]
async fn status_pixel(rmt: RMT<'static>, pin: GPIO27<'static>) {
    run_status_pixel(rmt, pin).await;
}
#[cfg(feature = "ble-dual-task")]
#[embassy_executor::task]
async fn trusted_task(
    worker: &'static mut esp32c5::mailbox::EspLocalTrustedWorker<EspSharedTrustedDispatcher>,
) {
    esp32c5::mailbox::run_local_trusted_worker(worker, &MAILBOX).await;
}

#[esp_rtos::main]

async fn main(spawner: Spawner) {
    esp_println::logger::init_logger(log::LevelFilter::Info);
    println!("MANEKEY C5 BLE/Internal shared ingress boot");


    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    #[cfg(any(feature = "ble-ml-dsa-native", feature = "ml-dsa-integrated-layout"))]
    esp_alloc::heap_allocator!(#[unsafe(link_section = ".ml_dsa_heap")] size: 32 * 1024);
    #[cfg(not(any(feature = "ble-ml-dsa-native", feature = "ml-dsa-integrated-layout")))]
    esp_alloc::heap_allocator!(size: 48 * 1024);
    #[cfg(all(
        feature = "ap-three-app-base",
        any(feature = "ble-ml-dsa-native", feature = "ml-dsa-integrated-layout")
    ))]
    esp_alloc::heap_allocator!(size: 32 * 1024);
    let activity = Output::new(p.GPIO24, Level::Low, Default::default());
    start_ble_rtos(p.TIMG0, p.SW_INTERRUPT);



    let controller = build_ble_controller(p.BT);
    #[cfg(feature = "ap-rsa-hw-base")]
    esp32c5::crypto::initialize_rsa_modexp(p.RSA);
    let flash = FLASH.init(new_shared_esp_flash(p.FLASH));
    let trusted = build_ble_dispatcher_from_shared_flash(flash, p.GPIO28, p.SHA, p.AES);
    #[cfg(feature = "ble-dual-task")]
    let backend = {
        spawner.spawn(
            trusted_task(WORKER.init(esp32c5::mailbox::EspLocalTrustedWorker::new(trusted)))
                .unwrap(),
        );
        MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
            &MAILBOX,
        ))
    };
    #[cfg(not(feature = "ble-dual-task"))]
    let backend = trusted;
    #[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
    let backend = Backend::with_fault(backend, &AP_RESERVED, &AP_FAULT);
    #[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-task")))]
    let backend = Backend::new(backend, &AP_RESERVED);
    let arbiter = ARBITER.init(Mutex::new(RefCell::new(IngressArbiter::new(backend))));
    let ble =
        SharedBleIngressFrontend::new(BLE_PACKET_LEN, IngressId::new(IngressKind::Ble, 0), arbiter);
    let internal = INTERNAL.init(InternalFrontend::new(0, arbiter));
    let response = RESPONSE.init([0; RESPONSE_MAX]);
    let config = UartConfig::default()
        .with_baudrate(115_200)
        .with_clock_source(ClockSource::Xtal)
        .with_rx(RxConfig::default().with_fifo_full_threshold(1));
    let uart = Uart::new(p.UART0, config)
        .expect("UART0 config")
        .with_tx(p.GPIO11)
        .with_rx(p.GPIO12)
        .into_async();
    spawner.spawn(
        internal_task(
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
        .unwrap(),
    );
    spawner.spawn(status_pixel(p.RMT, p.GPIO27).unwrap());
    println!("C5 MK UART GPIO11 TX/GPIO12 RX; BLE arbiter ready");
    run_ble_peripheral_encrypted_with_bond_store_using_resources(
        controller,
        activity,
        ble,
        EspFlashBondStore::new(flash),
        RESOURCES.init(EspBleHostResources::new()),
    )
    .await;
}
