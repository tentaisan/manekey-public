

use core::cell::RefCell;
use manekey::crypto_service::entropy::{
    EntropyError, EntropySource, condition_adc_samples, fill_from_seed_blocks,
};
use xiao_m0::{
    hal::{calibration, clock::GenericClockController},
    pac::{Adc, Pm, Sysctrl},
};
use zeroize::{Zeroize, Zeroizing};

pub struct Source<'a, F> {
    adc: Adc,
    pump: &'a RefCell<F>,
    previous: Option<Zeroizing<[u8; 32]>>,
    failed: bool,
}

impl<'a, F: FnMut()> Source<'a, F> {
    pub fn new(
        adc: Adc,
        pm: &mut Pm,
        sysctrl: &mut Sysctrl,
        clocks: &mut GenericClockController,
        pump: &'a RefCell<F>,
    ) -> Result<Self, EntropyError> {
        let gclk = clocks.gclk0();
        clocks.adc(&gclk).ok_or(EntropyError::Unavailable)?;
        pm.apbcmask().modify(|_, w| w.adc_().set_bit());

        let source = Self {
            adc,
            pump,
            previous: None,
            failed: false,
        };
        source.sync()?;
        source.adc.ctrla().write(|w| w.swrst().set_bit());
        source.wait(|| {
            !source.adc.status().read().syncbusy().bit() && !source.adc.ctrla().read().swrst().bit()
        })?;

        sysctrl.vref().modify(|_, w| w.tsen().set_bit());
        source.adc.calib().write(|w| unsafe {
            w.bias_cal().bits(calibration::adc_bias_cal());
            w.linearity_cal().bits(calibration::adc_linearity_cal())
        });
        source.sync()?;

        source
            .adc
            .ctrlb()
            .write(|w| w.prescaler().div64().ressel()._12bit());
        source.sync()?;
        source
            .adc
            .sampctrl()
            .write(|w| unsafe { w.samplen().bits(31) });
        source.sync()?;
        source.adc.refctrl().write(|w| w.refsel().int1v());
        source.sync()?;
        source
            .adc
            .inputctrl()
            .write(|w| w.muxpos().temp().muxneg().gnd().gain()._1x());
        source.sync()?;
        source.adc.ctrla().write(|w| w.enable().set_bit());
        source.sync()?;

        source.sample()?;
        Ok(source)
    }

    fn wait(&self, mut ready: impl FnMut() -> bool) -> Result<(), EntropyError> {
        let deadline = crate::time::now_ms() + 5;
        while !ready() {
            if crate::time::now_ms() >= deadline {
                return Err(EntropyError::Unavailable);
            }
            (self.pump.borrow_mut())();
        }
        Ok(())
    }

    fn sync(&self) -> Result<(), EntropyError> {
        self.wait(|| !self.adc.status().read().syncbusy().bit())
    }

    fn sample(&self) -> Result<u16, EntropyError> {
        self.adc.swtrig().write(|w| w.start().set_bit());
        self.sync()?;
        self.wait(|| self.adc.intflag().read().resrdy().bit())?;
        if self.adc.intflag().read().overrun().bit() {
            return Err(EntropyError::Unavailable);
        }
        Ok(self.adc.result().read().result().bits())
    }

    fn seed_block(&self) -> Result<Zeroizing<[u8; 32]>, EntropyError> {
        let (health, block) = condition_adc_samples(1024, || Ok((self.sample()?, [])))?;
        let block = Zeroizing::new(block);
        health.check(1024, 64, 128..=896)?;
        if health.min == 0 || health.max >= 4095 {
            return Err(EntropyError::HealthCheckFailed);
        }
        Ok(block)
    }
}

impl<F: FnMut()> EntropySource for Source<'_, F> {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        if self.failed {
            output.zeroize();
            return Err(EntropyError::Unavailable);
        }
        self.failed = true;
        let mut previous = self.previous.take();
        let result = fill_from_seed_blocks(output, &mut previous, || self.seed_block());
        self.previous = previous;
        self.failed = result.is_err();
        result
    }
}
