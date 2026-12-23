
use crate::Timing;

pub trait OpenDrainPin {
    fn release(&mut self);
    fn drive_low(&mut self);
    fn is_high(&mut self) -> bool;
    fn is_low(&mut self) -> bool {
        !self.is_high()
    }
}

pub struct Config {
    pub bit_ticks: u32,
    pub clock_stretch_polls: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ClockTimeout,
    DataHeldLow,
    Nack,
}

pub struct Bus<P, T> {
    sda: P,
    scl: P,
    timing: T,
    config: Config,
}
impl<P: OpenDrainPin, T: Timing> Bus<P, T> {
    pub fn new(mut sda: P, mut scl: P, timing: T, config: Config) -> Self {
        sda.release();
        scl.release();
        Self {
            sda,
            scl,
            timing,
            config,
        }
    }
    fn delay(&mut self) {
        self.timing.delay_ticks(self.config.bit_ticks);
    }
    fn low(pin: &mut P) {
        pin.drive_low();
    }
    fn clock_high(&mut self) -> Result<(), Error> {
        self.scl.release();
        for _ in 0..self.config.clock_stretch_polls {
            if self.scl.is_high() {
                self.delay();
                return Ok(());
            }
            self.delay();
        }
        Err(Error::ClockTimeout)
    }
    fn start(&mut self) -> Result<(), Error> {
        self.sda.release();
        self.clock_high()?;
        if self.sda.is_low() {
            return Err(Error::DataHeldLow);
        }
        Self::low(&mut self.sda);
        self.delay();
        Self::low(&mut self.scl);
        Ok(())
    }
    fn stop(&mut self) -> Result<(), Error> {
        Self::low(&mut self.sda);
        self.delay();
        let result = self.clock_high();
        self.sda.release();
        self.delay();
        result
    }
    pub fn send(&mut self, byte: u8) -> Result<(), Error> {
        for bit in (0..8).rev() {
            if byte & (1 << bit) == 0 {
                Self::low(&mut self.sda);
            } else {
                self.sda.release();
            }
            self.delay();
            self.clock_high()?;
            Self::low(&mut self.scl);
        }
        self.sda.release();
        self.delay();
        self.clock_high()?;
        let ack = self.sda.is_low();
        Self::low(&mut self.scl);
        if ack { Ok(()) } else { Err(Error::Nack) }
    }
    pub fn receive(&mut self, last: bool) -> Result<u8, Error> {
        self.sda.release();
        let mut byte = 0;
        for _ in 0..8 {
            self.delay();
            self.clock_high()?;
            byte = (byte << 1) | u8::from(self.sda.is_high());
            Self::low(&mut self.scl);
        }
        if last {
            self.sda.release();
        } else {
            Self::low(&mut self.sda);
        }
        self.delay();
        self.clock_high()?;
        Self::low(&mut self.scl);
        self.sda.release();
        Ok(byte)
    }

    pub fn transaction<R, E: From<Error>>(
        &mut self,
        address: u8,
        read: bool,
        f: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, E> {
        let result = (|| {
            self.start()?;
            self.send((address << 1) | u8::from(read))?;
            f(self)
        })();
        let stop = self.stop().map_err(E::from);
        match result {
            Ok(value) => stop.map(|_| value),
            Err(error) => Err(error),
        }
    }

    pub async fn pulse_data_low(&mut self, micros: u64) -> Result<(), Error> {
        self.sda.release();
        self.clock_high()?;
        if self.sda.is_low() {
            return Err(Error::DataHeldLow);
        }
        Self::low(&mut self.sda);
        self.timing.delay_us(micros).await;
        self.sda.release();
        Ok(())
    }
}
