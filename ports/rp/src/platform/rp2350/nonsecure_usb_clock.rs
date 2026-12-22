
use core::{cell::RefCell, future::poll_fn, task::Poll};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    waitqueue::MultiWakerRegistration,
};

static WAITERS: Mutex<CriticalSectionRawMutex, RefCell<MultiWakerRegistration<4>>> =
    Mutex::new(RefCell::new(MultiWakerRegistration::new()));

#[cfg(feature = "rp-composite-tz-nonsecure-timer1")]
mod embassy_clock {
    use super::*;
    use core::task::Waker;
    use embassy_time_driver::Driver;
    use embassy_time_queue_utils::Queue;

    struct Timer1Driver {
        queue: Mutex<CriticalSectionRawMutex, RefCell<Queue>>,
    }
    embassy_time_driver::time_driver_impl!(static DRIVER: Timer1Driver = Timer1Driver {
        queue: Mutex::new(RefCell::new(Queue::new())),
    });

    impl Driver for Timer1Driver {
        fn now(&self) -> u64 {
            now_us()
        }
        fn schedule_wake(&self, at: u64, waker: &Waker) {
            self.queue.lock(|queue| {
                queue.borrow_mut().schedule_wake(at, waker);
            });
        }
    }

    pub(super) fn on_tick() {
        // The shared 1 ms alarm services both the USB waiters and Embassy queue.
        DRIVER.queue.lock(|queue| {
            queue.borrow_mut().next_expiration(now_us());
        });
    }
}

fn now_us() -> u64 {
    loop {
        let high = rp_pac::TIMER1.timerawh().read();
        let low = rp_pac::TIMER1.timerawl().read();
        if high == rp_pac::TIMER1.timerawh().read() {
            return (u64::from(high) << 32) | u64::from(low);
        }
    }
}

pub fn now_ms() -> u32 {
    (now_us() / 1000) as u32
}

fn arm() {
    rp_pac::TIMER1
        .alarm(0)
        .write_value(rp_pac::TIMER1.timerawl().read().wrapping_add(1000));
}




pub unsafe fn init() {
    rp_pac::TIMER1.intr().write(|w| w.set_alarm(0, true));
    rp_pac::TIMER1.inte().modify(|w| w.set_alarm(0, true));
    arm();
    unsafe { cortex_m::peripheral::NVIC::unmask(rp_pac::Interrupt::TIMER1_IRQ_0) };
}


pub fn on_interrupt() {
    rp_pac::TIMER1.intr().write(|w| w.set_alarm(0, true));
    arm();
    WAITERS.lock(|waiters| waiters.borrow_mut().wake());
    #[cfg(feature = "rp-composite-tz-nonsecure-timer1")]
    embassy_clock::on_tick();
}

pub async fn delay(millis: u64) {
    let deadline = now_us().saturating_add(millis.saturating_mul(1000));
    poll_fn(|context| {
        WAITERS.lock(|waiters| waiters.borrow_mut().register(context.waker()));
        if now_us() >= deadline {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}
