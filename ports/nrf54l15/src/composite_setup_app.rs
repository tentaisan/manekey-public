

#[cfg(all(
    any(
        any()                                    ,
        feature = "nrf54-3ap-setup-candidate"
    ),
    feature = "up-always-present"
))]
compile_error!("physical setup test must not include Always UP");
#[cfg(not(any(
    any()                           ,
    any()                                    ,
    feature = "nrf54-3ap-setup-candidate"
)))]
compile_error!("select exactly one setup test mode");

use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_nrf::{bind_interrupts, crypto::rng, peripherals, uarte};
use embassy_time::{Duration, Instant, Ticker};
use embedded_io_async::Write;
use manekey_platform_support::{
    composite_maintenance::Shared, composite_setup_serial::SetupSerial,
    composite_setup_worker::SetupWorker,
};
use static_cell::StaticCell;
use {defmt_rtt as _, nrf_mpsl as _, panic_probe as _};

bind_interrupts!(struct Irqs {
    SERIAL21 => embassy_nrf::buffered_uarte::InterruptHandler<peripherals::SERIAL21>;
});

#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[repr(align(8))]
struct Heap([u8; 32768]);
static mut HEAP: Heap = Heap([0; 32768]);
static QUEUE: Shared = Shared::new();








#[cfg(feature = "nrf54-3ap-setup-candidate")]
#[unsafe(no_mangle)]
#[used]
static MANEKEY_NRF54_3AP_SETUP_CANDIDATE: u32 = 0x4d4b_5343;

#[embassy_executor::main]
async fn main(_spawner: Spawner) {




    #[cfg(feature = "nrf54-3ap-setup-candidate")]
    core::hint::black_box(&MANEKEY_NRF54_3AP_SETUP_CANDIDATE);
    nrf54l15::board::prepare_cmsis_dap_reset();
    let p = embassy_nrf::init(Default::default());
    // This test entry owns the allocator and initializes it once.
    unsafe { ALLOCATOR.init(core::ptr::addr_of_mut!(HEAP.0).cast::<u8>() as usize, 32768) };
    let rng = nrf54l15::entropy::init_shared_rng(rng::Rng::new_blocking(p.CRYPTO_RNG));
    let rram = nrf54l15::storage::init_shared_rram(embassy_nrf::rramc::Nvmc::new(p.RRAMC));
    let mut config = uarte::Config::default();
    config.baudrate = uarte::Baudrate::Baud115200;
    config.parity = uarte::Parity::Excluded;
    static UART_TX: StaticCell<[u8; 256]> = StaticCell::new();
    static UART_RX: StaticCell<[u8; 1024]> = StaticCell::new();
    let mut uart = embassy_nrf::buffered_uarte::BufferedUarte::new(
        p.SERIAL21,
        p.P2_08,
        p.P2_07,
        Irqs,
        UART_TX.init([0; 256]),
        UART_RX.init([0; 1024]),
        config,
    );
    embassy_nrf::pac::UARTE21_S
        .frametimeout()
        .write(|w| w.set_countertop(512));
    let mut serial = SetupSerial::new();




    #[cfg(feature = "nrf54-3ap-setup-candidate")]
    let mut worker = SetupWorker::new(nrf54l15::presence::UserKeyPresence::new(p.P0_00), false);
    #[cfg(any(
        any()                                    ,
        feature = "nrf54-3ap-setup-candidate"
    ))]
    let mut led = embassy_nrf::gpio::Output::new(
        p.P2_00,
        if nrf54l15::ui::USER_LED_ACTIVE_HIGH {
            embassy_nrf::gpio::Level::Low
        } else {
            embassy_nrf::gpio::Level::High
        },
        embassy_nrf::gpio::OutputDrive::Standard,
    );
    let mut last_input = Instant::now();
    let mut ticker = Ticker::every(Duration::from_millis(25));
    let mut input = [0u8; 64];
    'service: loop {
        match select(uart.read(&mut input), ticker.next()).await {
            Either::First(Ok(count)) => {
                for &byte in &input[..count] {
                    last_input = Instant::now();
                    if let Some(response) = serial.push(&QUEUE, byte) {
                        if uart.write_all(&response).await.is_err() || uart.flush().await.is_err() {
                            serial.disconnect(&QUEUE);
                            break 'service;
                        }
                    }
                }
            }
            Either::First(Err(_)) => {
                serial.disconnect(&QUEUE);
                break;
            }
            Either::Second(()) => {
                if last_input.elapsed() >= Duration::from_secs(5) {
                    serial.timeout(&QUEUE);
                    last_input = Instant::now();
                }
                nrf54l15::composite_setup::poll(
                    &mut worker,
                    &QUEUE,
                    rram,
                    rng,
                    Instant::now().as_millis(),
                );
                #[cfg(any(
                    any()                                    ,
                    feature = "nrf54-3ap-setup-candidate"
                ))]
                led.set_level(
                    match (
                        worker.is_waiting_for_presence(),
                        nrf54l15::ui::USER_LED_ACTIVE_HIGH,
                    ) {
                        (true, true) | (false, false) => embassy_nrf::gpio::Level::High,
                        (true, false) | (false, true) => embassy_nrf::gpio::Level::Low,
                    },
                );
            }
        }
    }
    #[cfg(any(
        any()                                    ,
        feature = "nrf54-3ap-setup-candidate"
    ))]
    led.set_level(if nrf54l15::ui::USER_LED_ACTIVE_HIGH {
        embassy_nrf::gpio::Level::Low
    } else {
        embassy_nrf::gpio::Level::High
    });
    loop {
        ticker.next().await;
    }
}
