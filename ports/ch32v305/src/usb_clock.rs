
use ch32_hal as hal;

#[inline(never)]
pub fn initialize() -> hal::Peripherals {
    let mut config = hal::Config::default();
    #[cfg(feature = "usb-fast-clock")]
    {
        config.rcc = hal::rcc::Config::SYSCLK_FREQ_96MHZ_HSI;
    }
    config.rcc.hspll_src = hal::rcc::HsPllSource::HSI;
    config.rcc.hspll = Some(hal::rcc::HsPll {
        pre: hal::rcc::HsPllPrescaler::DIV1,
    });
    hal::init(config)
}
