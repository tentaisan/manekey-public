
use manekey::crypto_service::entropy::{EntropyError, EntropySource};

pub struct Rng(pub nrf52832_pac::RNG);






impl EntropySource for Rng {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {


        self.0.config.write(|w| unsafe { w.bits(1) });
        self.0.tasks_start.write(|w| unsafe { w.bits(1) });
        for byte in output {
            let mut ready = false;
            for _ in 0..1_000_000 {
                if self.0.events_valrdy.read().bits() != 0 {
                    ready = true;
                    break;
                }
                cortex_m::asm::nop();
            }
            if !ready {


                self.0.tasks_stop.write(|w| unsafe { w.bits(1) });
                return Err(EntropyError::Unavailable);
            }
            *byte = self.0.value.read().bits() as u8;
            self.0.events_valrdy.reset();
        }
        self.0.tasks_stop.write(|w| unsafe { w.bits(1) });


        Ok(())
    }
}
