

use core::sync::atomic::{AtomicBool, Ordering};

pub struct FcuLeaseLock(AtomicBool);

impl FcuLeaseLock {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn try_acquire(&self) -> Option<FcuLease<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| FcuLease(self))
    }
}

pub struct FcuLease<'a>(&'a FcuLeaseLock);

impl Drop for FcuLease<'_> {
    fn drop(&mut self) {
        self.0.0.store(false, Ordering::Release);
    }
}
