
use crate::boot::{SYS, read8, read16, ticks, write8};
use manekey::crypto_service::entropy::{EntropyError, EntropySource, condition_adc_samples};
use zeroize::{Zeroize, Zeroizing};

pub struct Adc;

impl Adc {
    pub fn initialize() -> Self {
        write8(SYS + 0x57, read8(SYS + 0x57) & !1);
        write8(SYS + 0x5b, 0x80);
        let start = ticks();
        while ticks().wrapping_sub(start) < 60_000 {
            core::hint::spin_loop();
        }
        Self
    }

    fn convert() -> Result<u16, EntropyError> {
        write8(SYS + 0x5a, 1);
        for _ in 0..10_000 {
            if read8(SYS + 0x5a) & 1 == 0 && read8(SYS + 0x5e) & 0x80 != 0 {
                return Ok(read16(SYS + 0x5c) & 0x0fff);
            }
        }
        Err(EntropyError::Unavailable)
    }

    pub(crate) fn sample(channel: u8, config: u8) -> Result<u16, EntropyError> {
        write8(SYS + 0x58, channel);
        write8(SYS + 0x59, config);

        Self::convert()?;
        Self::convert()
    }

    fn seed_block() -> Result<Zeroizing<[u8; 32]>, EntropyError> {
        let (health, block) = condition_adc_samples(1024, || {
            Ok((Self::sample(15, 0x35)?, [Self::sample(14, 0x03)?]))
        })?;
        let block = Zeroizing::new(block);
        health.check(1024, 64, 128..=896)?;
        Ok(block)
    }
}

impl EntropySource for Adc {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        output.zeroize();
        for chunk in output.chunks_mut(32) {
            match Self::seed_block() {
                Ok(block) => chunk.copy_from_slice(&block[..chunk.len()]),
                Err(error) => {
                    output.zeroize();
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}
