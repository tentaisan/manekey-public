
use ch32_hal::{
    Peri,
    gpio::{Flex, Pull, Speed},
    peripherals,
};
use manekey::crypto_service::entropy::{EntropyError, EntropySource, fill_from_seed_blocks};
use manekey_atecc608::Driver;


use manekey_atecc608_i2c::{Config, GpioBus, I2cLink, OpenDrainPin};
use manekey_platform_support::Timing;
use zeroize::{Zeroize, Zeroizing};

pub struct Pin(Flex<'static>);
impl OpenDrainPin for Pin {
    fn release(&mut self) {
        self.0.set_as_input(Pull::None);
    }
    fn drive_low(&mut self) {
        self.0.set_low();
        self.0.set_as_output(Speed::Low);
    }
    fn is_high(&mut self) -> bool {
        self.0.is_high()
    }
}
pub struct Clock;
impl Timing for Clock {
    fn delay_ticks(&mut self, ticks: u32) {

        for _ in 0..ticks {
            core::hint::spin_loop();
        }
    }
    async fn delay_us(&mut self, micros: u64) {
        let start = crate::clock::ticks();
        let duration = micros.saturating_mul(crate::clock::TICKS_PER_MICROSECOND);

        core::future::poll_fn(|_| {
            if crate::clock::elapsed(start) >= duration {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
    }
}
type Device = Driver<DeviceLink>;
pub type DeviceLink = I2cLink<GpioBus<Pin, Clock>, Clock>;

fn run<F: core::future::Future>(future: F) -> Result<F::Output, EntropyError> {
    let mut future = core::pin::pin!(future);
    let start = crate::clock::ticks();
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return Ok(value);
        }
        if crate::clock::elapsed(start) >= 1500 * crate::clock::TICKS_PER_MILLISECOND {
            return Err(EntropyError::Unavailable);
        }
    }
}

pub struct Source {
    driver: Device,



    config: manekey_atecc608::Config,
    previous: Option<Zeroizing<[u8; 32]>>,
    failed: bool,
}
impl Source {







    pub fn new(
        sda: Peri<'static, peripherals::PA4>,
        scl: Peri<'static, peripherals::PA5>,
    ) -> Result<Self, EntropyError> {
        let mut sda = Flex::new(sda);
        let mut scl = Flex::new(scl);
        sda.set_high();
        scl.set_high();

        sda.set_as_input(Pull::None);
        scl.set_as_input(Pull::None);
        let bus = GpioBus::new(
            Pin(sda),
            Pin(scl),
            Clock,
            Config {
                bit_ticks: 48,
                clock_stretch_polls: 100,
            },
        );
        let mut driver = Driver::new(I2cLink::new(bus, Clock, 0x60).unwrap());
        let config = run(driver.inspect())?.map_err(|_| EntropyError::Unavailable)?;




        Ok(Self {
            driver,



            config,
            previous: None,
            failed: false,
        })
    }
}







































impl EntropySource for Source {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        if self.failed {
            output.zeroize();
            return Err(EntropyError::Unavailable);
        }
        self.failed = true;
        let result = fill_from_seed_blocks(output, &mut self.previous, || {
            let mut block = Zeroizing::new([0; 32]);



            let random = run(self.driver.random_with_config(&self.config, &mut block));
            if !matches!(random, Ok(Ok(()))) {
                return Err(EntropyError::Unavailable);
            }
            if *block == [0; 32] || *block == [255; 32] {
                return Err(EntropyError::HealthCheckFailed);
            }
            Ok(block)
        });
        self.failed = result.is_err();
        result
    }
}
