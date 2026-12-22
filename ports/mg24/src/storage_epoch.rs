

use crate::radio_pause::{Control, Error, Pause, Window};
use core::cell::Cell;

pub struct Gate<T> {
    ticks: T,
    budget: Cell<Option<(u32, u32)>>,
    cold_available: Cell<bool>,
    cold_active: Cell<bool>,
}
struct Cold<'a>(&'a Cell<bool>);
impl Drop for Cold<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
pub struct Scope<'g, 'p, C: Control, T: Fn() -> u32> {
    gate: &'g Gate<T>,
    window: Option<Window<'p, C>>,
}
impl<T: Fn() -> u32> Gate<T> {
    pub const fn new(ticks: T) -> Self {
        Self {
            ticks,
            budget: Cell::new(None),
            cold_available: Cell::new(true),
            cold_active: Cell::new(false),
        }
    }

    pub fn active(&self) -> bool {
        self.cold_active.get()
            || self
                .budget
                .get()
                .is_some_and(|(started, budget)| (self.ticks)().wrapping_sub(started) < budget)
    }
    pub(crate) fn write_active(&self) -> bool {
        !self.cold_active.get() && self.active()
    }









    pub unsafe fn cold<R>(&self, operation: impl FnOnce() -> R) -> Result<R, Error> {
        if self.budget.get().is_some() || !self.cold_available.replace(false) {
            return Err(Error::State);
        }
        self.cold_active.set(true);
        let _close = Cold(&self.cold_active);
        Ok(operation())
    }






    pub unsafe fn enter<'g, 'p, C: Control>(
        &'g self,
        window: Window<'p, C>,
    ) -> Result<Scope<'g, 'p, C, T>, Error> {
        if self.cold_active.get() || self.budget.get().is_some() {
            return Err(Error::State);
        }
        self.cold_available.set(false);


        let started = (self.ticks)();
        let remaining = window.remaining_budget().ok_or(Error::Budget)?;
        self.budget.set(Some((started, remaining)));
        Ok(Scope {
            gate: self,
            window: Some(window),
        })
    }












    pub unsafe fn run<C: Control, R>(
        &self,
        pause: &mut Pause<C>,
        budget: u32,
        operation: impl FnOnce() -> R,
        completion: impl FnOnce() -> bool,
    ) -> Result<R, Error> {

        if self.cold_active.get() || self.budget.get().is_some() {
            return Err(Error::State);
        }
        let scope = unsafe { self.enter(pause.begin(budget)?) }?;
        let result = operation();
        match unsafe { scope.finish(completion()) } {
            Ok(()) => Ok(result),
            Err(error) => {
                core::mem::forget(result);
                Err(error)
            }
        }
    }
}
impl<C: Control, T: Fn() -> u32> Scope<'_, '_, C, T> {



    pub unsafe fn finish(mut self, known_idle: bool) -> Result<(), Error> {
        self.gate.budget.set(None);
        unsafe { self.window.take().unwrap().finish(known_idle) }
    }
}
impl<C: Control, T: Fn() -> u32> Drop for Scope<'_, '_, C, T> {
    fn drop(&mut self) {
        self.gate.budget.set(None);

    }
}


#[cfg(target_arch = "arm")]
pub struct PausedPlatform<'a, T> {
    gate: &'a Gate<T>,
}
#[cfg(target_arch = "arm")]
impl<'a, T: Fn() -> u32> PausedPlatform<'a, T> {













    pub unsafe fn new(gate: &'a Gate<T>) -> Self {
        Self { gate }
    }
}
#[cfg(target_arch = "arm")]
unsafe impl<T: Fn() -> u32> crate::storage_access::Platform for PausedPlatform<'_, T> {
    fn exception(&self) -> u32 {
        let exception;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        exception
    }
    fn mask(&mut self) -> u32 {
        let mask;
        unsafe {
            core::arch::asm!("mrs {}, PRIMASK", "cpsid i", out(reg) mask, options(nomem, nostack))
        };
        mask
    }
    fn ready(&mut self) -> bool {
        if !self.gate.write_active() {
            return false;
        }
        let read = |address: u32| unsafe { core::ptr::read_volatile(address as *const u32) };


        if read(0x44008060) & 4 != 0 || read(0x44008064) & (1 << 21) != 0 {
            return false;
        }
        if read(0x50008068) & 0x4000 == 0 {
            return false;
        }
        unsafe { crate::storage_observation::Observation::current() }.is_ok()
            && read(0xb802000c) & 0xcf000000 == 0
            && read(0x4003001c) & 0x37 == 0
            && read(0x4003000c) & 1 == 0
            && self.gate.active()
    }
    fn ready_read(&mut self) -> bool {
        if !self.gate.cold_active.get() {
            return self.ready();
        }
        let read = |address: u32| unsafe { core::ptr::read_volatile(address as *const u32) };
        let secure = [read(0x44008060), read(0x44008064)];
        crate::storage_observation::Observation::collect_read(|address| Some(read(address)), secure)
            .is_ok()
            && self.gate.cold_active.get()
    }
    fn restore(&mut self, previous: u32) {
        if previous & 1 == 0 {
            unsafe { cortex_m::interrupt::enable() };
        }
    }
}
