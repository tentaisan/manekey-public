#[cfg(any(feature = "fido-core", any()                           ))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(any(feature = "fido-core", any()                           ))]
use cortex_m::peripheral::SCB;
use cortex_m::peripheral::{syst::SystClkSource, SYST};

#[cfg(any(feature = "fido-core", any()                           ))]
static WRAPS: AtomicU32 = AtomicU32::new(0);

pub fn start(mut systick: SYST, interrupt: bool) {
    systick.set_clock_source(SystClkSource::Core);
    systick.set_reload(0xffffff);
    systick.clear_current();
    systick.disable_interrupt();
    systick.enable_counter();
    if interrupt {
        systick.enable_interrupt();
    }
}

#[cfg(any(feature = "fido-core", any()                           ))]
pub fn tick() {
    WRAPS.store(
        WRAPS.load(Ordering::Relaxed).wrapping_add(1),
        Ordering::Relaxed,
    );
}

#[cfg(any(feature = "fido-core", any()                           ))]
pub fn now_ms() -> u64 {
    critical_section::with(|_| {
        let mut wraps = u64::from(WRAPS.load(Ordering::Relaxed));
        let pending = SCB::is_pendst_pending();
        let mut current = SYST::get_current();
        if pending || SCB::is_pendst_pending() {
            wraps += 1;
            current = SYST::get_current();
        }
        ((wraps << 24) + u64::from(0xffffff - current)) / 48_000
    })
}
