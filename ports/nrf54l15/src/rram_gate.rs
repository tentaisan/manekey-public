
use core::sync::atomic::{AtomicBool, Ordering};

pub struct RramGate(AtomicBool);

impl RramGate {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn try_enter(&self) -> Option<RramGuard<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(RramGuard(self))
    }
}

pub struct RramGuard<'a>(&'a RramGate);
impl Drop for RramGuard<'_> {
    fn drop(&mut self) {
        self.0.0.store(false, Ordering::Release);
    }
}
