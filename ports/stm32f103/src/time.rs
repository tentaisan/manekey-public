use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m::peripheral::{SCB, SYST, syst::SystClkSource};

const TOP: u32 = 0x00ff_ffff;
static WRAPS: AtomicU32 = AtomicU32::new(0);

pub fn start(mut systick: SYST) {
    systick.set_clock_source(SystClkSource::Core);
    systick.set_reload(TOP);
    systick.clear_current();
    systick.enable_interrupt();
    systick.enable_counter();
}

#[cortex_m_rt::exception]
fn SysTick() {
    WRAPS.fetch_add(1, Ordering::Relaxed);
}

pub fn now_ms() -> u64 {
    cortex_m::interrupt::free(|_| {
        let mut wraps = u64::from(WRAPS.load(Ordering::Relaxed));
        let pending = SCB::is_pendst_pending();
        let mut current = SYST::get_current();
        if pending || SCB::is_pendst_pending() {
            wraps += 1;
            current = SYST::get_current();
        }
        ((wraps << 24) + u64::from(TOP - current)) / 48_000
    })
}
