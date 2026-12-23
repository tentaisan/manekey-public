
use super::BleIrqs as Irqs;
use core::sync::atomic::{AtomicBool, Ordering};
use cyw43_pio::PioSpi;
use embassy_rp::{
    gpio::{Level, Output},
    peripherals::{DMA_CH0, DMA_CH1, PIO0},
};
use manekey::presence::PresenceUiHint;
use static_cell::StaticCell;

static STATUS: manekey::user_interface::AtomicUiStatus =
    manekey::user_interface::AtomicUiStatus::new();
static READY: AtomicBool = AtomicBool::new(false);
static EXECUTOR: StaticCell<embassy_executor::raw::Executor> = StaticCell::new();
static mut EXECUTOR_PTR: *const embassy_executor::raw::Executor = core::ptr::null();
static WIFI: &cyw43::Aligned<cyw43::A4, [u8]> = &cyw43::Aligned(*cyw43_firmware::CYW43_43439A0);
static CLM: &cyw43::Aligned<cyw43::A4, [u8]> = &cyw43::Aligned(*cyw43_firmware::CYW43_43439A0_CLM);
static NVRAM: &cyw43::Aligned<cyw43::A4, [u8]> =
    cyw43::aligned_bytes!(env!("MANEKEY_CYW43_NVRAM_VERIFIED", "Set MANEKEY_CYW43_NVRAM_FILE to the fixed upstream NVRAM file"));

pub type Observer = manekey::user_interface::UiPresenceObserver<
    manekey::presence::NoPresenceObserver,
    &'static manekey::user_interface::AtomicUiStatus,
>;
pub fn observer() -> Observer {
    Observer::new(manekey::presence::NoPresenceObserver, &STATUS)
}
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

pub struct Hardware {
    pub pwr: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_23>,
    pub cs: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_25>,
    pub pio: embassy_rp::Peri<'static, PIO0>,
    pub dio: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_24>,
    pub clk: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_29>,
    pub dma_tx: embassy_rp::Peri<'static, DMA_CH0>,
    pub dma_rx: embassy_rp::Peri<'static, DMA_CH1>,
}

#[embassy_executor::task]
async fn runner_task(
    runner: cyw43::Runner<
        'static,
        cyw43::SpiBus<Output<'static>, PioSpi<'static, PIO0, 0>>,
        cyw43::Cyw43439,
    >,
) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn service(h: Hardware, spawner: embassy_executor::Spawner) -> ! {
    let pwr = Output::new(h.pwr, Level::Low);
    let cs = Output::new(h.cs, Level::High);
    let mut pio = embassy_rp::pio::Pio::new(h.pio, Irqs);
    let spi = PioSpi::new(
        &mut pio.common,
        pio.sm0,
        cyw43_pio::RM2_CLOCK_DIVIDER.saturating_mul_int(10),
        pio.irq0,
        cs,
        h.dio,
        h.clk,
        embassy_rp::dma::Channel::new(h.dma_tx, Irqs),
        embassy_rp::dma::Channel::new(h.dma_rx, Irqs),
    );
    static TAKEN: StaticCell<()> = StaticCell::new();
    static mut STATE: cyw43::State = cyw43::State::new();
    TAKEN.init(());
    // The non-reentrant local executor owns the state for the lifetime of the firmware.
    let state = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
    let (_, mut control, runner) = cyw43::new(state, pwr, spi, WIFI, NVRAM).await;
    spawner.spawn(runner_task(runner).unwrap());
    control.init(CLM).await;
    control.gpio_set(0, false).await;
    READY.store(true, Ordering::Release);
    let mut last = false;
    loop {
        let level = matches!(STATUS.get(), PresenceUiHint::TouchRequired);
        if level != last {
            control.gpio_set(0, level).await;
            last = level;
        }
        embassy_time::Timer::after_millis(10).await;
    }
}

pub fn start(hardware: Hardware) {
    let executor = EXECUTOR.init(embassy_executor::raw::Executor::new(usize::MAX as *mut ()));
    unsafe {
        EXECUTOR_PTR = executor;
    }
    executor
        .spawner()
        .spawn(service(hardware, executor.spawner()).unwrap());
}


pub unsafe fn pump() {
    unsafe {
        if let Some(executor) = EXECUTOR_PTR.as_ref() {
            executor.poll();
        }
    }
}
