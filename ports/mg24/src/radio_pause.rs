




































pub unsafe trait Control {
    fn outer_thread(&self) -> bool;
    fn ticks(&self) -> u32;
    fn halt(&mut self, halted: bool) -> Result<(), u32>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Entering,
    Held,
    Leaving,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Context,
    State,
    Budget,
    Stack(u32),
    CompletionUnknown,
}

pub struct Pause<C> {
    control: C,
    state: State,
}
pub struct Window<'a, C: Control> {
    pause: &'a mut Pause<C>,
    started: u32,
    budget: u32,
    finished: bool,
}
impl<C: Control> Pause<C> {
    pub fn new(control: C) -> Self {
        Self {
            control,
            state: State::Idle,
        }
    }
    pub fn state(&self) -> State {
        self.state
    }


    pub fn begin(&mut self, budget: u32) -> Result<Window<'_, C>, Error> {
        if self.state != State::Idle {
            return Err(Error::State);
        }
        if !self.control.outer_thread() {
            return Err(Error::Context);
        }
        if budget == 0 || budget > i32::MAX as u32 {
            return Err(Error::Budget);
        }
        let started = self.control.ticks();
        self.state = State::Entering;
        if let Err(status) = self.control.halt(true) {
            self.state = State::Failed;
            return Err(Error::Stack(status));
        }
        self.state = State::Held;
        Ok(Window {
            pause: self,
            started,
            budget,
            finished: false,
        })
    }
}
impl<C: Control> Window<'_, C> {


    pub fn within_budget(&self) -> bool {
        self.remaining_budget().is_some()
    }
    pub fn remaining_budget(&self) -> Option<u32> {
        let elapsed = self.pause.control.ticks().wrapping_sub(self.started);
        (self.pause.state == State::Held && elapsed < self.budget).then(|| self.budget - elapsed)
    }







    pub unsafe fn finish(mut self, known_idle: bool) -> Result<(), Error> {
        if !known_idle {
            return Err(Error::CompletionUnknown);
        }
        if !self.pause.control.outer_thread() {
            return Err(Error::Context);
        }
        let expired = !self.within_budget();


        self.pause.state = State::Leaving;
        if let Err(status) = self.pause.control.halt(false) {
            return Err(Error::Stack(status));
        }
        self.pause.state = State::Idle;
        self.finished = true;
        if expired { Err(Error::Budget) } else { Ok(()) }
    }
}
impl<C: Control> Drop for Window<'_, C> {
    fn drop(&mut self) {
        if !self.finished {
            self.pause.state = State::Failed;
        }
    }
}


#[cfg(target_arch = "arm")]
pub struct SdkControl {
    outside_sdk: fn() -> bool,
    ticks: fn() -> u32,
    irq_unmasked: fn() -> bool,
}
#[cfg(target_arch = "arm")]
fn privileged_irq_unmasked() -> bool {
    !cortex_m::register::primask::read().is_inactive()
}
#[cfg(target_arch = "arm")]
impl SdkControl {




    pub unsafe fn new(outside_sdk: fn() -> bool, ticks: fn() -> u32) -> Self {
        Self { outside_sdk, ticks, irq_unmasked: privileged_irq_unmasked }
    }









    #[cfg(feature = "composite-tz-frontend-offline")]
    pub unsafe fn new_with_irq_observer(outside_sdk: fn() -> bool, ticks: fn() -> u32, irq_unmasked: fn() -> bool) -> Self {
        Self { outside_sdk, ticks, irq_unmasked }
    }
}
#[cfg(target_arch = "arm")]
unsafe impl Control for SdkControl {
    fn outer_thread(&self) -> bool {
        let exception: u32;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        exception == 0 && (self.irq_unmasked)() && (self.outside_sdk)()
    }
    fn ticks(&self) -> u32 {
        (self.ticks)()
    }
    fn halt(&mut self, halted: bool) -> Result<(), u32> {
        unsafe extern "C" {
            fn sl_bt_system_halt(halt: u8) -> u32;
        }
        let status = unsafe { sl_bt_system_halt(u8::from(halted)) };
        if status == 0 { Ok(()) } else { Err(status) }
    }
}
