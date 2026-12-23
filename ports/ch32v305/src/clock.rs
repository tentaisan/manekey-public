
use manekey_platform_support::time_units::{read_split_counter, units_from_ticks};


pub fn init() -> bool {
    if ch32_hal::rcc::clocks().hclk.0 != 96_000_000 {
        return false;
    }
    let timer = ch32_hal::pac::SYSTICK;
    timer.ctlr().write(|w| w.0 = 0);
    timer.cnt().write_value(0);
    timer.cmp().write_value(u64::MAX);

    timer.ctlr().write(|w| w.set_ste(true));
    true
}

pub fn milliseconds() -> u64 {
    let timer = ch32_hal::pac::SYSTICK;
    units_from_ticks::<12000>(read_split_counter(
        || timer.cnth().read(),
        || timer.cntl().read(),
    ))
}
