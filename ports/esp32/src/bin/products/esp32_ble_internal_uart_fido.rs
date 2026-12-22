

#![no_std]
#![no_main]



















use core::cell::RefCell;
#[cfg(feature = "ble-dual-core")]
use core::sync::atomic::AtomicU32;


use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::Mutex;
use esp_backtrace as _;
use esp_hal::{
    Async,
    clock::CpuClock,
    gpio::{Level, Output},
    rng::TrngSource,
    uart::{Config as UartConfig, RxConfig, Uart},
};
use esp_println::println;
use manekey::{
    ctaphid::trusted::{TRUSTED_RESPONSE_MAX, TrustedDispatcher},
    frontend::ingress::{IngressArbiter, IngressId, IngressKind},
    transport::interconnect::{HEADER_LEN, TRAILER_LEN},
    user_interface::UiPresenceObserver,
};
#[cfg(not(feature = "ap-three-app-base"))]
use manekey_esp32::internal_ingress::run_internal_uart;
use manekey_esp32::{
    ble_fido::{
        BLE_PACKET_LEN, EspBleHostResources, build_ble_controller,
        run_ble_peripheral_encrypted_with_bond_store_using_resources, start_ble_rtos,
    },
    ble_ingress::SharedBleIngressFrontend,
    board_ui::presence_led,
    ingress::SharedArbiter,
    internal_ingress::SharedInternalIngressFrontend,
    presence::EspTextPresenceObserver,
    shared_fido::{
        EspPinUvAuth, SelectedSharedEspKeyStore, build_shared_dispatcher_with_observer_from_parts,
    },
    storage::{EspFlashBondStore, SharedEspFlashCredentialStorage},
};
use static_cell::StaticCell;
#[cfg(feature = "ap-three-app-base")]
#[path = "../../../../esp-common/src/three_app_owner.rs"]
mod wroom_3ap;
#[cfg(feature = "ap-three-app-base")]
use core::sync::atomic::AtomicBool;
#[cfg(any(
    feature = "ble-dual-core",
    all(feature = "ble-dual-task", feature = "ap-three-app-base")
))]
extern crate alloc;
#[cfg(any(
    feature = "ble-dual-core",
    all(feature = "ble-dual-task", feature = "ap-three-app-base")
))]
use alloc::boxed::Box;
#[cfg(feature = "ble-dual-core")]
use esp_hal::system::{CpuControl, Stack};
#[cfg(not(feature = "ble-dual-core"))]
use manekey_esp32::storage::new_shared_esp_flash;
#[cfg(feature = "ble-dual-core")]
use manekey_esp32::{app_core::AppCoreTrustedWorker, storage::new_multicore_shared_esp_flash};

#[cfg(feature = "up-always-present")]
use manekey::presence::AlwaysPresent;
#[cfg(not(feature = "up-always-present"))]
use manekey_esp32::board_ui::presence_button;
#[cfg(all(feature = "ble-dual-core", not(feature = "board-wroom-32e")))]
compile_error!("NodeMCU rev1 Internal product is single-core only");
#[cfg(all(feature = "ble-dual-core", feature = "ble-dual-task"))]
compile_error!("dual-task and dual-core are separate boundary configurations");
#[cfg(all(feature = "ap-three-app-base", feature = "flash-managed-key-setup"))]
compile_error!("WROOM 3AP requires existing FIDO managed keys");


#[cfg(all(feature = "board-wroom-32e", feature = "board-devkit-v1"))]
compile_error!("WROOM-32E and DEVKIT V1 are separate storage profiles");
#[cfg(all(feature = "flash-managed-keys", feature = "board-devkit-v1"))]
compile_error!("NodeMCU managed geometry is not the DEVKIT V1 OTA layout");






#[cfg(feature = "up-always-present")]
type Presence = AlwaysPresent;
#[cfg(not(feature = "up-always-present"))]
type Presence = manekey_esp32::presence::EspGpioUserPresence<'static>;
type Dispatcher = TrustedDispatcher<
    SharedEspFlashCredentialStorage<'static>,
    Presence,
    manekey::ctaphid::user_verification::UnavailableUserVerification,
    EspPinUvAuth,
    SelectedSharedEspKeyStore,
    manekey_esp32::entropy::EspEntropy,
    UiPresenceObserver<EspTextPresenceObserver, manekey_esp32::ui::EspGpioUiOutput>,
>;
#[cfg(any(feature = "ble-dual-task", feature = "ble-dual-core"))]
type MailboxBackend = manekey::boundary::mailbox_backend::MailboxTrustedBackend<
    manekey::boundary::mailbox::LocalMailboxTransport<
        'static,
        { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX },
        TRUSTED_RESPONSE_MAX,
    >,
>;
#[cfg(all(
    any(feature = "ble-dual-task", feature = "ble-dual-core"),
    not(feature = "ap-three-app-base")
))]
type Backend = MailboxBackend;
#[cfg(all(
    not(any(feature = "ble-dual-task", feature = "ble-dual-core")),
    not(feature = "ap-three-app-base")
))]
type Backend = Dispatcher;
#[cfg(all(
    feature = "ap-three-app-base",
    not(any(feature = "ble-dual-task", feature = "ble-dual-core"))
))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, Dispatcher>;
#[cfg(all(
    feature = "ap-three-app-base",
    any(feature = "ble-dual-task", feature = "ble-dual-core")
))]
type Backend = manekey::frontend::ingress::external_apdu::FidoGate<'static, MailboxBackend>;
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(all(
    feature = "ap-three-app-base",
    any(feature = "ble-dual-task", feature = "ble-dual-core")
))]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(
    feature = "ap-three-app-base",
    any(feature = "ble-dual-task", feature = "ble-dual-core")
))]
static AP_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1026> =
    manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(all(
    feature = "ap-three-app-base",
    not(any(feature = "ble-dual-task", feature = "ble-dual-core"))
))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<wroom_3ap::Handle, 1026>,
>;
#[cfg(all(
    feature = "ap-three-app-base",
    any(feature = "ble-dual-task", feature = "ble-dual-core")
))]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<
        manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1026>,
        1026,
    >,
>;
#[cfg(feature = "ap-three-app-base")]
type CardLink = manekey::frontend::chunk_usb_link::ChunkUsbLink<'static, CardRouter>;
const FRAME_MAX: usize = 1024 + HEADER_LEN + TRAILER_LEN;
const RESPONSE_MAX: usize = TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
type Internal = SharedInternalIngressFrontend<Backend, FRAME_MAX>;
#[cfg(any(feature = "ble-dual-task", feature = "ble-dual-core"))]
static MAILBOX: manekey_esp32::mailbox::EspMailboxEndpoint =
    manekey_esp32::mailbox::EspMailboxEndpoint::new();
#[cfg(feature = "ble-dual-core")]
static APP_CORE_MARKER: AtomicU32 = AtomicU32::new(0);


#[cfg(feature = "ble-dual-core")]
type PreparedWorker = manekey::boundary::mailbox::LocalMailboxWorker<
    Dispatcher,
    { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX },
    TRUSTED_RESPONSE_MAX,
>;
#[cfg(all(feature = "ble-dual-core", not(feature = "ap-three-app-base")))]
static APP_WORKER: StaticCell<PreparedWorker> = StaticCell::new();
#[cfg(feature = "ble-dual-core")]
const _: () = assert!(
    core::mem::size_of::<Stack<{ 32 * 1024 }>>() + 40 * 1024 + 256 <= 96 * 1024,
    "APP stack must preserve the existing BLE heap budget"
);
#[cfg(all(feature = "ble-dual-task", feature = "ap-three-app-base"))]
const _: () = assert!(
    core::mem::size_of::<manekey_esp32::mailbox::EspLocalTrustedWorker<Dispatcher>>() + 24 * 1024
        <= 96 * 1024,
    "3AP task worker must preserve at least the observed Direct heap sample"
);
#[cfg(all(feature = "ble-dual-core", feature = "ap-three-app-base"))]
const _: () = assert!(
    core::mem::size_of::<Stack<{ 32 * 1024 }>>()
        + core::mem::size_of::<PreparedWorker>()
        + 24 * 1024
        <= 96 * 1024,
    "3AP APP stack and worker must preserve at least the observed Direct heap sample"
);
static ARBITER: StaticCell<SharedArbiter<Backend>> = StaticCell::new();
static INTERNAL: StaticCell<Internal> = StaticCell::new();
static RESPONSE: StaticCell<[u8; RESPONSE_MAX]> = StaticCell::new();
esp_bootloader_esp_idf::esp_app_desc!();



































































#[cfg(not(feature = "ap-three-app-base"))]
#[embassy_executor::task]
async fn uart_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut Internal,
    response: &'static mut [u8; RESPONSE_MAX],
) {
    run_internal_uart(uart, frontend, response).await;
}

#[cfg(feature = "ap-three-app-base")]
#[embassy_executor::task]
async fn uart_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut Internal,
    response: &'static mut [u8; RESPONSE_MAX],
    arbiter: &'static SharedArbiter<Backend>,
    flash: &'static manekey_esp32::storage::SharedEspFlash<'static>,
    #[cfg(any(any()                              , feature = "ble-dual-task"))] spawner: Spawner,
    #[cfg(feature = "ble-dual-core")] fido_worker: &'static mut PreparedWorker,
    #[cfg(feature = "ble-dual-core")] cpu: esp_hal::peripherals::CPU_CTRL<'static>,
) {
    use manekey::frontend::ingress::external_apdu::ccid_three_app_router;
    static LINK: StaticCell<CardLink> = StaticCell::new();
    static HID_REQUEST: StaticCell<[u8; 1024]> = StaticCell::new();
    static HID_RESPONSE: StaticCell<[u8; TRUSTED_RESPONSE_MAX]> = StaticCell::new();
    static CCID_REQUEST: StaticCell<[u8; 1040]> = StaticCell::new();
    static CCID_RESPONSE: StaticCell<[u8; 1040]> = StaticCell::new();






    #[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
    let card = wroom_3ap::open(flash);
    #[cfg(feature = "ble-dual-task")]
    let card = {
        let worker = wroom_3ap::worker(flash);
        spawner.spawn(ap_task(worker).unwrap());
        manekey::boundary::apdu_mailbox::FrontendInto::new(&AP_SHARED, ap_clock, 60_000)
            .expect("APDU mailbox")
    };
    #[cfg(feature = "ble-dual-core")]
    let (card, _core_guard) = {
        #[cfg(feature = "wroom-cooperative-flash")]
        manekey_esp32::flash_rendezvous::install_core0();
        let worker = wroom_3ap::worker(flash);
        let stack = Box::leak(Box::new(Stack::<{ 32 * 1024 }>::new()));
        let mut control = CpuControl::new(cpu);
        let (guard, marker) = AppCoreTrustedWorker::new(stack, &MAILBOX, &APP_CORE_MARKER)
            .start_prepared_with_apdu(
                &mut control,
                fido_worker,
                worker,
                &AP_SHARED,
                &AP_RESERVED,
                &AP_FAULT,
                ap_clock,
                4,
            )
            .expect("APP core start failed");
        println!("ESP32 3AP APP worker marker={marker}");
















        let frontend =
            manekey::boundary::apdu_mailbox::FrontendInto::new(&AP_SHARED, ap_clock, 60_000)
                .expect("APDU mailbox");
        (frontend, guard)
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
    manekey_esp32::chunk_uart::run_multiplexed(uart, arbiter, frontend, link, response).await;
}

#[cfg(all(
    feature = "ap-three-app-base",
    any(feature = "ble-dual-task", feature = "ble-dual-core")
))]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

#[cfg(all(feature = "ap-three-app-base", feature = "ble-dual-task"))]
#[embassy_executor::task]
async fn ap_task(worker: &'static mut wroom_3ap::Worker) {
    use core::sync::atomic::Ordering;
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
async fn ble_task(
    bt: esp_hal::peripherals::BT<'static>,
    led: esp_hal::peripherals::GPIO25<'static>,
    mut frontend: SharedBleIngressFrontend<Backend>,
    flash: &'static manekey_esp32::storage::SharedEspFlash<'static>,
) {
    static RESOURCES: StaticCell<EspBleHostResources> = StaticCell::new();
    let resources = RESOURCES.init_with(EspBleHostResources::new);
    run_ble_peripheral_encrypted_with_bond_store_using_resources(
        build_ble_controller(bt),
        Output::new(led, Level::Low, Default::default()),
        &mut frontend,
        EspFlashBondStore::new(flash),
        resources,
    )
    .await;
}

#[cfg(feature = "ble-dual-task")]
#[embassy_executor::task]
async fn trusted_task(
    worker: &'static mut manekey_esp32::mailbox::EspLocalTrustedWorker<Dispatcher>,
) {
    manekey_esp32::mailbox::run_local_trusted_worker(worker, &MAILBOX).await;
}




























































#[esp_rtos::main]
async fn main(spawner: Spawner) {
    esp_println::logger::init_logger(log::LevelFilter::Info);



















    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::_160MHz));


































    #[cfg(feature = "board-wroom-32e")]
    assert!(
        esp_hal::efuse::chip_revision().major >= 3,
        "WROOM-32E profile requires revision 3 or newer"
    );

    #[cfg(all(not(feature = "ble-dual-core"), not(feature = "ap-three-app-base")))]
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 40 * 1024);
    #[cfg(all(feature = "ap-three-app-base", not(feature = "ble-dual-core")))]
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 96 * 1024);

    #[cfg(feature = "ble-dual-core")]
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 96 * 1024);
    start_ble_rtos(p.TIMG0, p.SW_INTERRUPT);
    let _entropy = TrngSource::new(p.RNG, p.ADC1);
    #[cfg(feature = "ap-three-app-base")]
    manekey_esp32::crypto::initialize_rsa_modexp(p.RSA);





    static FLASH: StaticCell<manekey_esp32::storage::SharedEspFlash<'static>> = StaticCell::new();
    #[cfg(not(feature = "ble-dual-core"))]
    let flash = FLASH.init_with(|| new_shared_esp_flash(p.FLASH));
    #[cfg(feature = "ble-dual-core")]
    let flash = FLASH.init_with(|| new_multicore_shared_esp_flash(p.FLASH));
    #[cfg(feature = "up-always-present")]
    let presence = {
        let _ = p.GPIO0;
        AlwaysPresent
    };
    #[cfg(not(feature = "up-always-present"))]
    let presence = presence_button(p.GPIO0);
    let dispatcher = build_shared_dispatcher_with_observer_from_parts(
        flash,
        presence,
        p.SHA,
        p.AES,
        manekey::transport::BLE_TRANSPORTS,
        UiPresenceObserver::new(EspTextPresenceObserver, presence_led(p.GPIO2)),
    );
    #[cfg(feature = "ble-dual-task")]
    let backend = {
        #[cfg(not(feature = "ap-three-app-base"))]
        static WORKER: StaticCell<manekey_esp32::mailbox::EspLocalTrustedWorker<Dispatcher>> =
            StaticCell::new();
        #[cfg(not(feature = "ap-three-app-base"))]
        let worker =
            WORKER.init_with(|| manekey_esp32::mailbox::EspLocalTrustedWorker::new(dispatcher));
        #[cfg(feature = "ap-three-app-base")]
        let worker = Box::leak(Box::new(
            manekey_esp32::mailbox::EspLocalTrustedWorker::new(dispatcher),
        ));
        spawner.spawn(trusted_task(worker).unwrap());
        MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
            &MAILBOX,
        ))
    };
    #[cfg(all(feature = "ble-dual-core", not(feature = "ap-three-app-base")))]
    let (_app_core_guard, backend) = {
        let worker = APP_WORKER.init_with(|| PreparedWorker::new(dispatcher));
        let stack = Box::leak(Box::new(Stack::<{ 32 * 1024 }>::new()));
        let mut control = CpuControl::new(p.CPU_CTRL);
        let (guard, marker) = AppCoreTrustedWorker::new(stack, &MAILBOX, &APP_CORE_MARKER)
            .start_prepared(&mut control, worker, 4)
            .expect("APP trusted worker start failed");
        println!("ESP32 prepared APP worker marker={marker}");
        (
            guard,
            MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
                &MAILBOX,
            )),
        )
    };
    #[cfg(all(feature = "ble-dual-core", feature = "ap-three-app-base"))]
    let fido_worker = Box::leak(Box::new(PreparedWorker::new(dispatcher)));
    #[cfg(all(feature = "ble-dual-core", feature = "ap-three-app-base"))]
    let backend = MailboxBackend::new(manekey::boundary::mailbox::LocalMailboxTransport::new(
        &MAILBOX,
    ));
    #[cfg(all(
        not(any(feature = "ble-dual-task", feature = "ble-dual-core")),
        not(feature = "ap-three-app-base")
    ))]
    let backend = dispatcher;
    #[cfg(all(
        feature = "ap-three-app-base",
        not(any(feature = "ble-dual-task", feature = "ble-dual-core"))
    ))]
    let backend = Backend::new(dispatcher, &AP_RESERVED);
    #[cfg(all(
        feature = "ap-three-app-base",
        any(feature = "ble-dual-task", feature = "ble-dual-core")
    ))]
    let backend = Backend::with_fault(backend, &AP_RESERVED, &AP_FAULT);
    let arbiter = ARBITER.init_with(|| Mutex::new(RefCell::new(IngressArbiter::new(backend))));
    let internal = INTERNAL.init_with(|| Internal::new(2, arbiter));
    let uart = Uart::new(
        p.UART2,
        UartConfig::default()
            .with_baudrate(115_200)
            .with_rx(RxConfig::default().with_fifo_full_threshold(1)),
    )
    .unwrap()
    .with_tx(p.GPIO17)
    .with_rx(p.GPIO16)
    .into_async();
    #[cfg(not(feature = "ap-three-app-base"))]
    spawner.spawn(uart_task(uart, internal, RESPONSE.init([0; RESPONSE_MAX])).unwrap());
    #[cfg(feature = "ap-three-app-base")]
    {
        spawner.spawn(
            uart_task(
                uart,
                internal,
                RESPONSE.init([0; RESPONSE_MAX]),
                arbiter,
                flash,
                #[cfg(any(any()                              , feature = "ble-dual-task"))]
                spawner,
                #[cfg(feature = "ble-dual-core")]
                fido_worker,
                #[cfg(feature = "ble-dual-core")]
                p.CPU_CTRL,
            )
            .unwrap(),
        );
    }
    let ble =
        SharedBleIngressFrontend::new(BLE_PACKET_LEN, IngressId::new(IngressKind::Ble, 0), arbiter);
    println!(
        "ESP32 Internal UART2 P17 TX/P16 RX + BLE ready; always-up={}",
        cfg!(feature = "up-always-present")
    );
    spawner.spawn(ble_task(p.BT, p.GPIO25, ble, flash).unwrap());
    core::future::pending::<()>().await;
}
