
use crate::{clock_watch::ClockWatch, composite_tz_owner::SecureClockBinding};
use core::{ffi::c_void, pin::Pin};

















unsafe extern "C" {
    fn sl_sleeptimer_get_tick_count64() -> u64;
    fn sl_sleeptimer_get_timer_frequency() -> u32;
}

pub struct SecureClock {
    watch: ClockWatch,
    fault: bool,
}

impl SecureClock {






    pub unsafe fn shared_binding(clock: &core::cell::RefCell<Self>) -> SecureClockBinding {
        unsafe { crate::composite_tz_presence::protected_shared_binding(clock) }
    }












    pub unsafe fn new() -> Option<Self> {
        let (ticks, cycles, frequency) = crate::clock_watch::await_initial_progress(
            || unsafe { sample() }, 4096,
        )?;
        Some(Self { watch: ClockWatch::new(ticks, cycles, frequency)?, fault: false })
    }




    pub unsafe fn binding(self: Pin<&mut Self>) -> SecureClockBinding {
        SecureClockBinding {
            context: unsafe { self.get_unchecked_mut() } as *mut Self as *mut c_void,
            millis: Self::callback,
        }
    }

    unsafe extern "C" fn callback(context: *mut c_void) -> u64 {
        let Some(clock) = (unsafe { context.cast::<Self>().as_mut() }) else { return u64::MAX; };
        clock.checked_millis().unwrap_or(u64::MAX)
    }

    fn checked_millis(&mut self) -> Option<u64> {
        if self.fault { return None; }
        let result = unsafe { sample() }.and_then(|(ticks, cycles, frequency)| {
            let value = self.watch.observe(ticks, cycles, frequency);


            value
        });
        match result {
            Some(value) if value != u64::MAX => Some(value),
            _ => {


                self.fault = true;
                None
            }
        }
    }
}

impl crate::composite_tz_presence::CheckedMillis for SecureClock {
    fn checked_millis(&mut self) -> Option<u64> { SecureClock::checked_millis(self) }
}



unsafe impl crate::composite_tz_presence::ProtectedCheckedMillis for SecureClock {}

unsafe fn sample() -> Option<(u64, u32, u32)> {
    let previous = crate::tz_interrupt::mask();
    let result = unsafe { sample_masked() };
    unsafe { crate::tz_interrupt::restore(previous); }
    result
}






#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_tz_ble_clock_sample(
    ticks: *mut u64, cycles: *mut u32, frequency: *mut u32,
) -> i32 {
    if ticks.is_null() || cycles.is_null() || frequency.is_null() { return 0; }
    let Some((tick_value, cycle_value, frequency_value)) = (unsafe { sample() }) else { return 0; };
    unsafe {
        ticks.write(tick_value);
        cycles.write(cycle_value);
        frequency.write(frequency_value);
    }
    1
}

unsafe fn sample_masked() -> Option<(u64, u32, u32)> {
    let ppu_fault = || {
        let failed = unsafe { crate::tz_interrupt::up_observation_fault() };


        failed
    };
    crate::clock_watch::guarded_sample(ppu_fault, || {
        let demcr = unsafe { core::ptr::read_volatile(0xe000_edfc as *const u32) };
        let dwt = unsafe { &*cortex_m::peripheral::DWT::PTR };
        let control = dwt.ctrl.read();
        if !crate::clock_watch::dwt_usable(demcr, control) {


            return None;
        }
        let first = unsafe { sl_sleeptimer_get_timer_frequency() };
        let ticks = unsafe { sl_sleeptimer_get_tick_count64() };
        let cycles = dwt.cyccnt.read();
        let second = unsafe { sl_sleeptimer_get_timer_frequency() };
        let demcr_after = unsafe { core::ptr::read_volatile(0xe000_edfc as *const u32) };
        let control_after = dwt.ctrl.read();
        cortex_m::asm::dsb();
        let valid = first != 0 && first == second && crate::clock_watch::dwt_usable(demcr_after, control_after);


        valid.then_some((ticks, cycles, first))
    })
}
