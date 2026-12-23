
use manekey_platform_support::time_units::{read_split_counter, units_from_ticks};

pub const TICKS_PER_MICROSECOND: u64 = 6;
pub const TICKS_PER_MILLISECOND: u64 = 6000;


pub fn init() -> bool {
    if ch32_hal::rcc::clocks().hclk.0 != 48_000_000 {
        return false;
    }
    let timer = ch32_hal::pac::SYSTICK;
    timer.ctlr().write(|w| w.0 = 0);
    timer.cnt().write_value(0);
    timer.cmp().write_value(u64::MAX);

    timer.ctlr().write(|w| w.set_ste(true));
    true
}

pub fn ticks() -> u64 {
    let timer = ch32_hal::pac::SYSTICK;
    read_split_counter(|| timer.cnth().read(), || timer.cntl().read())
}

pub fn elapsed(start: u64) -> u64 {
    ticks().wrapping_sub(start)
}

pub fn milliseconds() -> u64 {
    units_from_ticks::<6000>(ticks())
}
