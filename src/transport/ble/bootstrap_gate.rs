
use core::sync::atomic::{AtomicBool, Ordering};


pub struct BleBootstrapGate {
    ui_ready: AtomicBool,
    released: AtomicBool,
}

impl BleBootstrapGate {
    pub const fn new() -> Self {
        Self {
            ui_ready: AtomicBool::new(false),
            released: AtomicBool::new(false),
        }
    }

    pub fn publish_ui_ready(&self) {
        self.ui_ready.store(true, Ordering::Release);
    }

    pub fn ui_ready(&self) -> bool {
        self.ui_ready.load(Ordering::Acquire)
    }


    pub fn release(&self) -> bool {
        if !self.ui_ready() {
            return false;
        }
        self.released.store(true, Ordering::Release);
        true
    }

    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
}

impl Default for BleBootstrapGate {
    fn default() -> Self {
        Self::new()
    }
}
