
#![no_std]
#![allow(async_fn_in_trait)]
use manekey_platform_support::Timing;






#[cfg(feature = "gpio")]
use manekey_platform_support::gpio_i2c;
#[cfg(feature = "gpio")]
pub use manekey_platform_support::gpio_i2c::{Config, OpenDrainPin};

#[cfg(feature = "gpio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ClockTimeout,
    DataHeldLow,
    Nack,
    Count,
}
#[cfg(feature = "gpio")]
impl From<gpio_i2c::Error> for Error {
    fn from(error: gpio_i2c::Error) -> Self {
        match error {
            gpio_i2c::Error::ClockTimeout => Self::ClockTimeout,
            gpio_i2c::Error::DataHeldLow => Self::DataHeldLow,
            gpio_i2c::Error::Nack => Self::Nack,
        }
    }
}
#[cfg(feature = "gpio")]
pub struct GpioBus<P, T>(gpio_i2c::Bus<P, T>);
#[cfg(feature = "gpio")]
impl<P: OpenDrainPin, T: Timing> GpioBus<P, T> {
    pub fn new(sda: P, scl: P, timing: T, config: Config) -> Self {
        Self(gpio_i2c::Bus::new(sda, scl, timing, config))
    }
}



pub trait PacketBus {
    type Error;
    fn is_nack(error: &Self::Error) -> bool;
    fn write_packet(&mut self, address: u8, data: &[u8]) -> Result<(), Self::Error>;
    fn read_packet(&mut self, address: u8, output: &mut [u8]) -> Result<usize, Self::Error>;
    async fn wake_pulse(&mut self) -> Result<(), Self::Error>;
}
#[cfg(feature = "gpio")]
impl<P: OpenDrainPin, T: Timing> PacketBus for GpioBus<P, T> {
    type Error = Error;
    fn is_nack(error: &Error) -> bool {
        *error == Error::Nack
    }
    fn write_packet(&mut self, address: u8, data: &[u8]) -> Result<(), Error> {
        self.0.transaction(address, false, |bus| {
            for byte in data {
                bus.send(*byte)?;
            }
            Ok(())
        })
    }
    fn read_packet(&mut self, address: u8, output: &mut [u8]) -> Result<usize, Error> {
        self.0.transaction(address, true, |bus| {
            let count = bus.receive(false)?;
            if count < 4 || usize::from(count) > output.len() {
                return Err(Error::Count);
            }
            output[0] = count;
            for i in 1..usize::from(count) {
                output[i] = bus.receive(i + 1 == usize::from(count))?;
            }
            Ok(usize::from(count))
        })
    }
    async fn wake_pulse(&mut self) -> Result<(), Error> {
        self.0.pulse_data_low(100).await.map_err(Error::from)
    }
}

pub struct I2cLink<B, T> {
    bus: B,
    timing: T,
    address: u8,
}
impl<B, T> I2cLink<B, T> {

    pub fn new(bus: B, timing: T, address: u8) -> Option<Self> {
        (address <= 0x7f).then_some(Self {
            bus,
            timing,
            address,
        })
    }
}
impl<B: PacketBus, T: Timing> manekey_atecc608::Link for I2cLink<B, T> {
    type Error = B::Error;
    async fn wake(&mut self) -> Result<[u8; 4], Self::Error> {
        // Sleep first, without retrying an interrupted device command.
        match self.bus.write_packet(self.address, &[1]) {
            Ok(()) => {}
            Err(error) if B::is_nack(&error) => {}
            Err(error) => return Err(error),
        }
        self.timing.delay_us(1_000).await;
        self.bus.wake_pulse().await?;
        self.timing.delay_us(3_000).await;
        let mut packet = [0; 4];
        self.bus.read_packet(self.address, &mut packet)?;
        Ok(packet)
    }
    async fn write(&mut self, command: &[u8]) -> Result<(), Self::Error> {
        self.bus.write_packet(self.address, command)
    }
    async fn read_packet(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        self.bus.read_packet(self.address, output)
    }
    async fn delay_ms(&mut self, millis: u32) -> Result<(), Self::Error> {
        self.timing.delay_us(u64::from(millis) * 1_000).await;
        Ok(())
    }
}
