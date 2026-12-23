
use super::{
    device_bus,
    device_timing::{TIMING, Timing},
};

#[cfg(feature = "atecc-experimental")]
pub type AteccI2c<'a> = manekey_atecc608_i2c::I2cLink<
    manekey_atecc608_i2c::GpioBus<device_bus::OpenDrain<'a>, Timing>,
    Timing,
>;
#[cfg(feature = "atecc-experimental")]
pub fn atecc_i2c<'a>(
    sda: embassy_rp::Peri<'a, impl embassy_rp::gpio::Pin>,
    scl: embassy_rp::Peri<'a, impl embassy_rp::gpio::Pin>,
) -> AteccI2c<'a> {
    let bus = manekey_atecc608_i2c::GpioBus::new(
        device_bus::OpenDrain::new(sda),
        device_bus::OpenDrain::new(scl),
        TIMING,
        manekey_atecc608_i2c::Config {
            bit_ticks: 1500,
            clock_stretch_polls: 1000,
        },
    );
    manekey_atecc608_i2c::I2cLink::new(bus, TIMING, 0x60).expect("fixed ATECC address")
}
