
use crate::rng_core::{BoundedRng, Error, WordSource};
use ch32_hal::{self as hal, Peri, peripherals};

struct Registers {
    _token: Peri<'static, peripherals::RNG>,
}
impl WordSource for Registers {
    fn try_word(&mut self) -> Result<Option<u32>, Error> {
        let status = hal::pac::RNG.sr().read();
        if status.cecs() || status.secs() || status.ceis() || status.seis() {
            return Err(Error::HealthCheckFailed);
        }
        Ok(if status.drdy() {
            Some(hal::pac::RNG.dr().read())
        } else {
            None
        })
    }
}

pub struct RawRng {
    inner: BoundedRng<Registers, 100_000>,
}
impl RawRng {
    pub fn new(token: Peri<'static, peripherals::RNG>) -> Self {
        critical_section::with(|_| {
            hal::pac::RCC.ahbpcenr().modify(|w| w.set_trng_en(true));
            hal::pac::RNG.cr().write(|w| w.set_rngen(false));
            hal::pac::RNG.sr().write(|_| {});
            hal::pac::RNG.cr().write(|w| w.set_rngen(true));
        });
        Self {
            inner: BoundedRng::new(Registers { _token: token }),
        }
    }
    pub fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        let result = self.inner.fill(output);
        if result.is_err() {
            hal::pac::RNG.cr().write(|w| w.set_rngen(false));
        }
        result
    }
}
