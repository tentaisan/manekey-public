
use manekey::crypto_service::entropy::{
    EntropyError, EntropySource, condition_adc_samples, fill_from_seed_blocks,
};
use stm32f1xx_hal::{adc::Adc, pac::ADC1};
use zeroize::Zeroizing;

pub struct AdcSource {
    adc: Adc<ADC1>,
    previous: Option<Zeroizing<[u8; 32]>>,
}

impl AdcSource {
    pub fn new(mut adc: Adc<ADC1>) -> Self {
        adc.set_sample_time(stm32f1xx_hal::adc::SampleTime::T_239);
        adc.enable_temp_vref();
        let _ = adc.read_vref();
        Self {
            adc,
            previous: None,
        }
    }
}

impl EntropySource for AdcSource {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        fill_from_seed_blocks(output, &mut self.previous, || {
            let (health, block) = condition_adc_samples(1024, || Ok((self.adc.read_vref(), [])))?;
            let block = Zeroizing::new(block);
            health.check(1024, 64, 128..=896)?;
            if health.min == 0 || health.max >= 4095 {
                return Err(EntropyError::HealthCheckFailed);
            }
            Ok(block)
        })
    }
}

#[cfg(feature = "compact-card")]
pub mod compact {
    use super::AdcSource;
    use core::cell::RefCell;
    use critical_section::Mutex;
    use manekey::crypto_service::entropy::{EntropyError, EntropySource, SharedDrbg};

    static SOURCE: Mutex<RefCell<Option<SharedDrbg<AdcSource>>>> = Mutex::new(RefCell::new(None));

    #[derive(Clone, Copy)]
    pub struct Entropy;

    pub fn install(adc: AdcSource) -> Result<Entropy, EntropyError> {
        let source = SharedDrbg::new_reseeding(adc)?;
        critical_section::with(|cs| SOURCE.borrow(cs).replace(Some(source)));
        Ok(Entropy)
    }

    impl EntropySource for Entropy {
        fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
            use zeroize::Zeroize;


            let Some(mut source) = critical_section::with(|cs| SOURCE.borrow(cs).take()) else {
                output.zeroize();
                return Err(EntropyError::Unavailable);
            };
            let result = source.fill_entropy(output);
            if result.is_ok() {
                critical_section::with(|cs| SOURCE.borrow(cs).replace(Some(source)));
            }
            result
        }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn p256_generate_random(output: *mut u8, size: u32) -> i32 {
        if output.is_null() || size != 32 {
            return -1;
        }

        let output = unsafe { core::slice::from_raw_parts_mut(output, 32) };
        if Entropy.fill_entropy(output).is_ok() {
            0
        } else {
            output.fill(0);
            -1
        }
    }
}
