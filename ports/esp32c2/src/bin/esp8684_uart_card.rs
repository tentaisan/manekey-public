
#![no_std]
#![no_main]

#[cfg(any(
    all(feature = "ap-single-piv", feature = "ap-single-openpgp"),
    not(any(feature = "ap-single-piv", feature = "ap-single-openpgp"))
))]
compile_error!("select exactly one single-card application");

use core::{cell::RefCell, sync::atomic::AtomicBool};
use embassy_sync::blocking_mutex::Mutex;
use esp_alloc as _;
use esp_hal::{
    clock::CpuClock,
    interrupt::software::SoftwareInterruptControl,
    rng::TrngSource,
    timer::timg::TimerGroup,
    uart::{Config, RxConfig, Uart},
};
use esp8684::{
    ap_single,
    entropy::EspEntropy,
    flash_region::{EspFlashRegion, EspFlashStorageSource},
    ingress::SharedArbiter,
    storage::{SharedEspFlash, new_shared_esp_flash},
};
use manekey::{
    ctaphid::trusted::{TrustedBackend, TrustedResult},
    frontend::{
        chunk_usb_link::ChunkUsbLink,
        ingress::{
            IngressArbiter,
            external_apdu::{ExternalApdu, FidoGate},
        },
    },
};
use static_cell::StaticCell;

struct NoFido;
impl TrustedBackend for NoFido {
    fn submit_cbor<'a>(&'a mut self, _: &[u8]) -> TrustedResult<'a> {
        TrustedResult::InvalidRequest
    }
    fn submit_u2f<'a>(&'a mut self, _: &[u8]) -> TrustedResult<'a> {
        TrustedResult::InvalidRequest
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        None
    }
    fn cancel(&mut self) -> bool {
        true
    }
    fn is_busy(&self) -> bool {
        false
    }
}

#[cfg(feature = "ap-single-piv")]
struct Clock;
#[cfg(feature = "ap-single-piv")]
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}

#[cfg(all(feature = "ap-single-piv", not(feature = "ap-single-task")))]
type Owner = ap_single::PivDirect<'static, EspEntropy, Clock>;
#[cfg(all(feature = "ap-single-openpgp", not(feature = "ap-single-task")))]
type Owner = ap_single::OpenPgpDirect<'static, EspEntropy>;
#[cfg(feature = "ap-single-task")]
type Owner = manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1026>;
#[cfg(all(feature = "ap-single-task", feature = "ap-single-piv"))]
type Worker = ap_single::PivWorker<'static, EspEntropy, Clock>;
#[cfg(all(feature = "ap-single-task", feature = "ap-single-openpgp"))]
type Worker = ap_single::OpenPgpWorker<'static, EspEntropy>;
#[cfg(feature = "ap-single-task")]
static AP_SHARED: manekey::boundary::apdu_mailbox::Shared<1024, 1026> =
    manekey::boundary::apdu_mailbox::Shared::new();
type Gate = FidoGate<'static, NoFido>;
type Card = ExternalApdu<Owner, 1026>;
static RESERVED: AtomicBool = AtomicBool::new(false);
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
static ARBITER: StaticCell<SharedArbiter<Gate>> = StaticCell::new();
static LINK: StaticCell<ChunkUsbLink<'static, Card>> = StaticCell::new();
static HID_REQUEST: StaticCell<[u8; 1024]> = StaticCell::new();
static HID_RESPONSE: StaticCell<[u8; 1024]> = StaticCell::new();
static CCID_REQUEST: StaticCell<[u8; 1040]> = StaticCell::new();
static CCID_RESPONSE: StaticCell<[u8; 1040]> = StaticCell::new();

const MEDIA_RESERVED: [EspFlashRegion; 2] = [
    EspFlashRegion {
        base: 0x50000,
        len: 0x1000,
        source: EspFlashStorageSource::Fallback,
    },
    EspFlashRegion {
        base: 0x1f9000,
        len: 0x7000,
        source: EspFlashStorageSource::Fallback,
    },
];

esp_bootloader_esp_idf::esp_app_desc!();

#[cfg(feature = "ap-single-task")]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

#[cfg(feature = "ap-single-task")]
#[embassy_executor::task]
async fn ap_worker(mut worker: Worker) {
    loop {
        if worker.pump(&AP_SHARED, ap_clock).is_err() {
            break;
        }
        embassy_time::Timer::after_millis(2).await;
    }
}



















































































































#[esp_rtos::main]
async fn main(_spawner: embassy_executor::Spawner) {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));


    let mut uart = Uart::new(
        p.UART0,
        Config::default()
            .with_baudrate(115_200)
            .with_rx(RxConfig::default().with_fifo_full_threshold(1)),
    )
    .expect("COM UART0")
    .with_tx(p.GPIO20)
    .with_rx(p.GPIO19);


    esp_alloc::heap_allocator!(size: 32 * 1024);
    let timer = TimerGroup::new(p.TIMG0);
    let sw = SoftwareInterruptControl::new(p.SW_INTERRUPT);
    esp_rtos::start(timer.timer0, sw.software_interrupt0);
    #[cfg(feature = "ap-single-hw-sha")]
    {
        esp8684::card_sha::init(p.SHA);
        let mut hash =
            manekey::crypto_service::hash::SharedSha256Adapter(&esp8684::card_sha::CARD_SHA);
        assert!(
            manekey::crypto_service::hash::verify_sha256_backend(&mut hash).is_ok(),
            "SHA self-test failed"
        );
    }
    #[cfg(feature = "ap-single-hw-ecc")]
    let mut ecc_backend = esp_hal::ecc::EccBackend::new(p.ECC, esp_hal::ecc::Config::default());
    #[cfg(feature = "ap-single-hw-ecc")]
    let _ecc_driver = ecc_backend.start();
    #[cfg(feature = "ap-single-hw-ecc")]
    let ecc_test_stage = esp8684::ecc_point::self_test_stage();




























    #[cfg(feature = "ap-single-hw-ecc")]
    assert!(ecc_test_stage == 0, "ECC self-test failed");


    let _source = TrngSource::new(p.RNG, p.ADC1);
    let flash = FLASH.init(new_shared_esp_flash(p.FLASH));


    #[cfg(all(feature = "ap-single-piv", not(feature = "ap-single-task")))]
    let result = ap_single::piv_direct(
        flash,
        &MEDIA_RESERVED,
        esp8684::entropy::build_trng_entropy(),
        Clock,
    );
    #[cfg(all(feature = "ap-single-openpgp", not(feature = "ap-single-task")))]
    let result = ap_single::openpgp_direct(
        flash,
        &MEDIA_RESERVED,
        esp8684::entropy::build_trng_entropy(),
    );
    #[cfg(all(feature = "ap-single-piv", feature = "ap-single-task"))]
    let result = ap_single::piv_worker(
        flash,
        &MEDIA_RESERVED,
        esp8684::entropy::build_trng_entropy(),
        Clock,
    );
    #[cfg(all(feature = "ap-single-openpgp", feature = "ap-single-task"))]
    let result = ap_single::openpgp_worker(
        flash,
        &MEDIA_RESERVED,
        esp8684::entropy::build_trng_entropy(),
    );





    #[cfg(not(feature = "ap-single-task"))]
    let owner = result.expect("card media unavailable");
    #[cfg(feature = "ap-single-task")]
    let owner = {
        _spawner.spawn(ap_worker(result.expect("card media unavailable")).expect("AP worker"));
        manekey::boundary::apdu_mailbox::FrontendInto::new(&AP_SHARED, ap_clock, 60_000)
            .expect("AP mailbox")
    };





    let arbiter = ARBITER.init(Mutex::new(RefCell::new(IngressArbiter::new(Gate::new(
        NoFido, &RESERVED,
    )))));
    let link = LINK.init_with(|| {
        ChunkUsbLink::new(
            HID_REQUEST.init([0; 1024]),
            HID_RESPONSE.init([0; 1024]),
            1,
            CCID_REQUEST.init([0; 1040]),
            CCID_RESPONSE.init([0; 1040]),
            ExternalApdu::new(owner),
        )
    });
    let uart = uart.into_async();
    esp8684::chunk_uart::run(uart, arbiter, link).await;
}
