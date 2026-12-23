
use crate::clock::Clock;
use manekey::{
    ctaphid::pin_uv_auth::PinUvAuthTokenClock,
    presence::{PresenceStatus, TimedPresenceState, UserPresence},
};

pub struct Physical {
    state: TimedPresenceState,
    released: bool,
    last: u64,
}

fn led(on: bool) {









    let _ = on;
}

impl Physical {
    fn sample(&mut self, now: u64, low: bool) -> PresenceStatus {
        if now < self.last {
            return PresenceStatus::TimedOut;
        }
        self.last = now;
        self.released |= !low;
        self.state.poll(now, low && self.released)
    }

    pub fn new() -> Self {
        let p = unsafe { &*nrf52832_pac::P0::ptr() };
        p.dirclr.write(|w| unsafe { w.bits(1 << 4) });
        p.pin_cnf[4].write(|w| unsafe { w.bits(12) });






        Self {
            state: TimedPresenceState::new(125, 20_000),
            released: false,
            last: 0,
        }
    }
}

impl Default for Physical {
    fn default() -> Self {
        Self::new()
    }
}

impl UserPresence for Physical {
    fn is_present(&mut self) -> bool {
        self.poll() == PresenceStatus::Confirmed
    }

    fn begin_wait(&mut self) {
        self.last = Clock.now_ms();
        self.state.begin_wait(self.last);
        self.released = false;
        led(true);
    }

    fn poll(&mut self) -> PresenceStatus {
        let now = Clock.now_ms();
        let low = unsafe { &*nrf52832_pac::P0::ptr() }.in_.read().bits() & (1 << 4) == 0;
        let status = self.sample(now, low);
        if status != PresenceStatus::Pending {
            led(false);
        }
        status
    }

    fn cancel(&mut self) {
        self.state.cancel();
        self.released = false;
        led(false);
    }
}
