

use manekey::{
    presence::{PresenceCondition, PresenceStatus, TimedPresenceConfig, TimedPresenceState, UserPresence},
    user_interface::ButtonInput,
};

pub(crate) fn ppu_fault_flags(secure: u32, nonsecure: u32) -> bool {
    secure & 0x0001_0005 != 0 || nonsecure & 0x5 != 0
}



pub trait CheckedMillis {
    fn checked_millis(&mut self) -> Option<u64>;
}


pub fn sample_shared<C: CheckedMillis>(clock: &core::cell::RefCell<C>) -> Option<u64> {
    clock.try_borrow_mut().ok()?.checked_millis().filter(|&n| n != u64::MAX)
}







#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
pub unsafe fn protected_shared_binding<C: ProtectedCheckedMillis>(
    clock: &core::cell::RefCell<C>,
) -> crate::composite_tz_owner::SecureClockBinding {
    crate::composite_tz_owner::SecureClockBinding {
        context: core::ptr::from_ref(clock).cast_mut().cast(),
        millis: protected_shared_callback::<C>,
    }
}

#[cfg(any(test, all(target_arch = "arm", feature = "composite-tz-owner-offline")))]
unsafe extern "C" fn protected_shared_callback<C: ProtectedCheckedMillis>(context: *mut core::ffi::c_void) -> u64 {
    let Some(clock) = (unsafe { context.cast::<core::cell::RefCell<C>>().as_ref() }) else { return u64::MAX; };
    sample_shared(clock).unwrap_or(u64::MAX)
}

pub trait CheckedButton {
    fn checked_pressed(&mut self) -> Option<bool>;
}







pub unsafe trait ProtectedCheckedMillis: CheckedMillis {}






pub unsafe trait ProtectedButton: ButtonInput + CheckedButton {}


pub struct SharedCheckedClock<'a, C> {
    clock: &'a core::cell::RefCell<C>,
}

impl<'a, C> Clone for SharedCheckedClock<'a, C> {
    fn clone(&self) -> Self { Self { clock: self.clock } }
}

impl<'a, C: ProtectedCheckedMillis> SharedCheckedClock<'a, C> {
    pub fn new(clock: &'a core::cell::RefCell<C>) -> Self { Self { clock } }
    fn sample(&self) -> Option<u64> {
        sample_shared(self.clock)
    }
}

impl<C: ProtectedCheckedMillis> CheckedMillis for SharedCheckedClock<'_, C> {
    fn checked_millis(&mut self) -> Option<u64> { self.sample() }
}

impl<C: ProtectedCheckedMillis> manekey::authorization::AuthorizationClock for SharedCheckedClock<'_, C> {
    fn now_ms(&self) -> u64 { self.sample().unwrap_or(u64::MAX) }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
unsafe impl<C: ProtectedCheckedMillis> crate::composite_tz_run::SecureAuthorizationClock
    for SharedCheckedClock<'_, C> {}






pub struct CheckedPresence<B, C> {
    button: B,
    clock: C,
    state: TimedPresenceState,
    stable_ms: u64,
    condition: PresenceCondition,
    last_ms: Option<u64>,
    fault: bool,
    active: bool,
}

impl<B, C: CheckedMillis> CheckedPresence<B, C> {
    pub const fn new(button: B, clock: C, config: TimedPresenceConfig) -> Self {
        Self { button, clock, state: config.state(), stable_ms: config.stable_ticks_required,
               condition: PresenceCondition::Touch, last_ms: None, fault: false, active: false }
    }

    fn now(&mut self) -> Option<u64> {
        if self.fault { return None; }
        let value = self.clock.checked_millis();
        match value {
            Some(value) if value != u64::MAX && self.last_ms.is_none_or(|last| value >= last) => {
                self.last_ms = Some(value);
                Some(value)
            }
            _ => {
                self.fault = true;
                self.active = false;
                self.state.cancel();
                None
            }
        }
    }
}

impl<B: CheckedButton, C: CheckedMillis> CheckedPresence<B, C> {
    fn pressed(&mut self) -> Option<bool> {
        match self.button.checked_pressed() {
            Some(value) => Some(value),
            None => {
                self.fault = true;
                self.active = false;
                self.state.cancel();
                None
            }
        }
    }
}

impl<B: CheckedButton, C: CheckedMillis> UserPresence for CheckedPresence<B, C> {
    fn begin_confirmation(&mut self, condition: PresenceCondition) -> bool {
        let Some(now) = self.now() else { return false; };
        let stable = match condition {
            PresenceCondition::Touch => self.stable_ms,
            PresenceCondition::HoldMillis(ms) => u64::from(ms),
        };
        self.condition = condition;
        self.state.set_stable_ticks(stable);
        self.state.begin_wait(now);
        self.active = true;
        true
    }

    fn supports_hold(&self) -> bool { !self.fault }

    fn is_present(&mut self) -> bool {
        self.now().is_some() && self.pressed() == Some(true)
    }

    fn begin_wait(&mut self) { let _ = self.begin_confirmation(PresenceCondition::Touch); }

    fn poll(&mut self) -> PresenceStatus {
        let Some(now) = self.now() else { return PresenceStatus::TimedOut; };
        if !self.active { return PresenceStatus::Pending; }
        let Some(pressed) = self.pressed() else { return PresenceStatus::TimedOut; };
        let status = self.state.poll(now, pressed);
        if status == PresenceStatus::TimedOut { self.active = false; }
        status
    }

    fn wait_for_presence(&mut self) -> bool {
        if self.now().is_none() { return false; }
        let Some(pressed) = self.pressed() else { return false; };
        self.state.is_confirmed() || (self.condition == PresenceCondition::Touch && pressed)
    }

    fn wait_for_confirmation(&mut self, condition: PresenceCondition) -> bool {
        if condition == PresenceCondition::Touch { return self.wait_for_presence(); }
        self.now().is_some() && self.pressed().is_some()
            && self.condition == condition && self.state.is_confirmed()
    }

    fn cancel(&mut self) { self.state.cancel(); self.active = false; }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
unsafe impl<B: ProtectedButton, C: ProtectedCheckedMillis> crate::composite_tz_run::SecurePresence
    for CheckedPresence<B, SharedCheckedClock<'_, C>> {}
