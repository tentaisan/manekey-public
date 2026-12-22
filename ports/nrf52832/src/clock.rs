
use manekey::ctaphid::pin_uv_auth::PinUvAuthTokenClock;









#[cfg(any(feature = "experimental-ble-fido", test))]
#[derive(Clone, Copy)]
struct TickExtender {
    previous: Option<u32>,
    ticks: u64,
}

#[cfg(any(feature = "experimental-ble-fido", test))]
impl TickExtender {
    const fn new() -> Self {
        Self {
            previous: None,
            ticks: 0,
        }
    }

    fn sample(&mut self, tick: u32) -> u64 {







        self.ticks += u64::from(match self.previous {
            Some(previous) => tick.wrapping_sub(previous),
            None => tick,
        });
        self.previous = Some(tick);
        self.ticks / 1000
    }
}



#[cfg(feature = "experimental-ble-fido")]
pub fn ble_now_ms() -> u64 {
    use core::cell::RefCell;
    use critical_section::Mutex;
    static CLOCK: Mutex<RefCell<TickExtender>> = Mutex::new(RefCell::new(TickExtender::new()));
    critical_section::with(|cs| {
        let timer = unsafe { &*nrf52832_pac::TIMER2::ptr() };

        timer.tasks_capture[1].write(|w| unsafe { w.bits(1) });
        let tick = timer.cc[1].read().bits();


        CLOCK.borrow_ref_mut(cs).sample(tick)
    })
}

pub struct Clock;

impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        #[cfg(feature = "experimental-ble-fido")]
        return ble_now_ms();
        #[cfg(not(feature = "experimental-ble-fido"))]
        {

            let timer = unsafe { &*nrf52832_pac::TIMER2::ptr() };
            timer.tasks_capture[0].write(|w| unsafe { w.bits(1) });
            u64::from(timer.cc[0].read().bits()) / 1000
        }
    }
}
