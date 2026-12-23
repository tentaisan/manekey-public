

use esp_hal::rng::Rng;
use manekey::ctaphid::entropy::{EntropyError, EntropySource, HmacDrbgEntropy};

/// RNG adapter; platform must keep an active RF entropy source, not merely the RNG peripheral.
pub struct EspRadioEntropy(Rng);

impl EntropySource for EspRadioEntropy {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.0.read(output);
        Ok(())
    }
}

#[cfg(not(feature = "c5-pmp-ap"))]
pub type EspEntropy = HmacDrbgEntropy<EspRadioEntropy>;

#[cfg(not(feature = "c5-pmp-ap"))]
/// Seed only after BLE controller startup; panics on seeding failure.
pub fn build_radio_entropy() -> EspEntropy {
    HmacDrbgEntropy::new(EspRadioEntropy(Rng::new()))
        .expect("seed ESP32-C5 HMAC-DRBG after BLE controller startup")
}

#[cfg(all(feature = "c5-radio-ap-entropy", not(feature = "c5-pmp-ap")))]
pub fn build_trng_entropy() -> EspEntropy {
    build_radio_entropy()
}

#[cfg(feature = "adc-entropy")]
#[cfg(not(feature = "c5-pmp-ap"))]
pub type C5AdcDrbgEntropy = HmacDrbgEntropy<crate::adc_entropy::C5AdcEntropy<'static>>;

#[cfg(feature = "c5-pmp-ap")]
pub struct C5SharedAdcEntropy {
    source: &'static crate::adc_entropy::C5AdcEntropy<'static>,
    rng: Rng,
}

#[cfg(feature = "c5-pmp-ap")]
impl EntropySource for C5SharedAdcEntropy {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        if !self.source.configuration_matches()? {
            return Err(EntropyError::Unavailable);
        }
        self.rng.read(output);
        Ok(())
    }
}

#[cfg(feature = "c5-pmp-ap")]
pub type EspEntropy = HmacDrbgEntropy<C5SharedAdcEntropy>;
#[cfg(feature = "c5-pmp-ap")]
pub type C5AdcDrbgEntropy = EspEntropy;

#[cfg(feature = "c5-pmp-ap")]
static ADC_SOURCE: core::sync::atomic::AtomicPtr<crate::adc_entropy::C5AdcEntropy<'static>> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());


#[cfg(feature = "c5-pmp-ap")]
pub fn install_adc_source(source: &'static mut crate::adc_entropy::C5AdcEntropy<'static>) {
    use core::sync::atomic::Ordering;
    assert!(ADC_SOURCE.compare_exchange(core::ptr::null_mut(), source, Ordering::Release, Ordering::Relaxed).is_ok());
}

#[cfg(feature = "c5-pmp-ap")]
pub fn build_trng_entropy() -> EspEntropy {
    use core::sync::atomic::Ordering;
    let source = ADC_SOURCE.load(Ordering::Acquire);

    let source = unsafe { source.as_ref() }.expect("C5 ADC entropy source not installed");
    HmacDrbgEntropy::new(C5SharedAdcEntropy { source, rng: Rng::new() })
        .expect("C5 ADC entropy configuration and DRBG health")
}
