
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub generation: u32,
    pub slot: u8,
    pub sequence: u8,
    pub token: u32,
}


pub fn accept_reset_epoch(last: &mut u32, epoch: Option<u32>) -> bool {
    match epoch {
        Some(value) if value > *last => {
            *last = value;
            true
        }
        _ => false,
    }
}

pub struct Correlator {
    current: Option<(u32, u8, u8, usize)>,
    pending: Option<(u32, u8, u8, u32, bool)>,
    last: Option<Observation>,
    poisoned: bool,
}
impl Correlator {
    pub const fn new() -> Self {
        Self {
            current: None,
            pending: None,
            last: None,
            poisoned: false,
        }
    }
    pub fn invalidate(&mut self) {
        self.current = None;
        self.pending = None;
        self.last = None;
        self.poisoned = true;
    }
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn can_cancel_quiescent(&self) -> bool {
        !self.poisoned && self.pending.is_none()
    }
    pub fn begin(&mut self, generation: u32, packet: &[u8], previous_token: u32) -> bool {
        if self.poisoned || self.pending.is_some() || packet.len() > 64 {
            self.invalidate();
            return false;
        }
        let (slot, sequence, remaining) = if let Some((old_generation, slot, sequence, remaining)) =
            self.current
        {
            if old_generation != generation {
                self.invalidate();
                return false;
            }
            (slot, sequence, remaining)
        } else {
            if packet.len() < 10 {
                self.invalidate();
                return false;
            }
            let length = u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]) as usize;
            let Some(total) = length.checked_add(10) else {
                self.invalidate();
                return false;
            };
            if total > 4108 {
                self.invalidate();
                return false;
            }
            (packet[5], packet[6], total)
        };
        if packet.len() != remaining.min(64) {
            self.invalidate();
            return false;
        }
        let remaining = remaining - packet.len();
        self.current = if remaining == 0 && packet.len() < 64 {
            None
        } else {
            Some((generation, slot, sequence, remaining))
        };
        let final_packet = self.current.is_none();
        self.pending = Some((generation, slot, sequence, previous_token, final_packet));
        self.last = None;
        true
    }
    pub fn written(&mut self, success: bool, token: u32) -> bool {
        let Some((generation, slot, sequence, previous, final_packet)) = self.pending.take() else {
            self.invalidate();
            return false;
        };
        if !success || token == 0 || token == previous {
            self.invalidate();
            return false;
        }
        self.last = final_packet.then_some(Observation {
            generation,
            slot,
            sequence,
            token,
        });
        true
    }

    pub fn observation(&self, generation: u32, slot: u8, sequence: u8) -> Option<Observation> {
        self.last.filter(|o| {
            !self.poisoned && o.generation == generation && o.slot == slot && o.sequence == sequence
        })
    }
}
