
#[derive(Default)]
pub struct CallbackGate {
    subscribed: bool,
    disconnect_pending: bool,
    closing: bool,
    generation: u32,
}

impl CallbackGate {
    pub const fn new() -> Self {
        Self {
            subscribed: false,
            disconnect_pending: false,
            closing: false,
            generation: 0,
        }
    }
    fn invalidate(&mut self) {
        if let Some(next) = self.generation.checked_add(1) {
            self.generation = next;
        } else {
            self.closing = true;
            self.subscribed = false;
        }
    }

    pub fn subscription(&mut self, enabled: bool) -> bool {
        self.subscribed = enabled && !self.closing;
        if !self.subscribed {
            self.disconnect_pending = true;
            self.invalidate();
        }
        !self.subscribed
    }

    pub fn accepts(&self, encrypted: bool) -> bool {
        self.subscribed && !self.closing && encrypted
    }

    pub fn subscribed(&self) -> bool {
        self.subscribed
    }

    pub fn overflow(&mut self) {
        self.invalidate();
        self.subscribed = false;
        self.disconnect_pending = true;
        self.closing = true;
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn accepts_generation(&self, generation: u32) -> bool {
        self.subscribed && !self.closing && self.generation == generation
    }


    pub fn take_actions(&mut self) -> (bool, bool) {
        (core::mem::take(&mut self.disconnect_pending), self.closing)
    }

    pub fn reset(&mut self) {
        self.subscribed = false;
        self.disconnect_pending = false;
        self.closing = false;
        self.invalidate();
    }
}
