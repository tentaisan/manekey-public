
#[cfg(feature = "device-gpio-i2c")]
use embassy_rp::{
    Peri,
    gpio::{Flex, Pin, Pull},
};
#[cfg(feature = "device-spi")]
use embassy_rp::{
    gpio::Output,
    spi::{Blocking, Config, Spi as HalSpi},
};
#[cfg(feature = "device-spi")]
use embedded_hal::spi::{ErrorType, SpiBus};
#[cfg(feature = "device-spi")]
use manekey_platform_support::spi::{ChipSelect, ConfigureSpi};

#[cfg(feature = "device-gpio-i2c")]
pub struct OpenDrain<'a>(Flex<'a>);
#[cfg(feature = "device-gpio-i2c")]
impl<'a> OpenDrain<'a> {
    pub fn new(pin: Peri<'a, impl Pin>) -> Self {
        let mut pin = Flex::new(pin);
        pin.set_pull(Pull::Up);
        Self(pin)
    }
}
#[cfg(feature = "device-gpio-i2c")]
impl manekey_platform_support::gpio_i2c::OpenDrainPin for OpenDrain<'_> {
    fn release(&mut self) {
        self.0.set_as_input();
    }
    fn drive_low(&mut self) {
        self.0.set_low();
        self.0.set_as_output();
    }
    fn is_high(&mut self) -> bool {
        self.0.is_high()
    }
}

#[cfg(feature = "device-spi")]
pub struct Spi(pub HalSpi<'static, Blocking>);
#[cfg(feature = "device-spi")]
impl ErrorType for Spi {
    type Error = embassy_rp::spi::Error;
}
#[cfg(feature = "device-spi")]
impl SpiBus<u8> for Spi {
    fn read(&mut self, words: &mut [u8]) -> Result<(), Self::Error> {
        self.0.blocking_read(words)
    }
    fn write(&mut self, words: &[u8]) -> Result<(), Self::Error> {
        self.0.blocking_write(words)
    }
    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error> {
        self.0.blocking_transfer(read, write)
    }
    fn transfer_in_place(&mut self, words: &mut [u8]) -> Result<(), Self::Error> {
        self.0.blocking_transfer_in_place(words)
    }
    fn flush(&mut self) -> Result<(), Self::Error> {
        SpiBus::flush(&mut self.0)
    }
}
#[cfg(feature = "device-spi")]
impl ConfigureSpi for Spi {
    fn set_frequency(&mut self, frequency: u32) {
        let mut config = Config::default();
        config.frequency = frequency;
        self.0.set_config(&config);
    }
}
#[cfg(feature = "device-spi")]
pub struct Select(pub Output<'static>);
#[cfg(feature = "device-spi")]
impl ChipSelect for Select {
    fn set_low(&mut self) {
        self.0.set_low();
    }
    fn set_high(&mut self) {
        self.0.set_high();
    }
}
