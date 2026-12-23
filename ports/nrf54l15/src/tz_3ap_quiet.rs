

pub struct QuietPeriod {
    last_activity_ms: u32,
}

impl QuietPeriod {
    pub const fn new(now_ms: u32) -> Self {
        Self {
            last_activity_ms: now_ms,
        }
    }

    pub fn activity(&mut self, now_ms: u32) {
        self.last_activity_ms = now_ms;
    }

    pub const fn elapsed(&self, now_ms: u32, minimum_ms: u32) -> bool {
        now_ms.wrapping_sub(self.last_activity_ms) >= minimum_ms
    }
}
