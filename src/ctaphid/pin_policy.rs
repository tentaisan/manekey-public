

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinPolicyViolation;


pub trait PinComplexityPolicy {
    fn is_supported(&self) -> bool;
    fn validate(&self, pin: &str) -> Result<(), PinPolicyViolation>;
}

pub struct NoPinComplexity;

impl PinComplexityPolicy for NoPinComplexity {
    fn is_supported(&self) -> bool {
        false
    }
    fn validate(&self, _pin: &str) -> Result<(), PinPolicyViolation> {
        Err(PinPolicyViolation)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinPolicyState {
    pub minimum_length: u8,
    pub pin_length: Option<u8>,
    pub force_change: bool,
    pub complexity: bool,
    pub long_touch_reset: bool,
}

impl PinPolicyState {
    pub const fn new() -> Self {
        Self {
            minimum_length: 4,
            pin_length: None,
            force_change: false,
            complexity: false,
            long_touch_reset: false,
        }
    }

    pub(crate) fn encode(self) -> [u8; 8] {
        [
            b'P',
            b'L',
            b'C',
            1,
            self.minimum_length,
            self.pin_length.unwrap_or(0),
            u8::from(self.force_change)
                | (u8::from(self.complexity) << 1)
                | (u8::from(self.long_touch_reset) << 2),
            0,
        ]
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes == [0xff; 8] {
            return Some(Self::new());
        }
        if bytes.len() != 8
            || bytes[..4] != [b'P', b'L', b'C', 1]
            || !(4..=63).contains(&bytes[4])
            || bytes[5] > 63
            || (bytes[5] != 0 && bytes[5] < 4)
            || bytes[6] & !7 != 0
            || bytes[7] != 0
        {
            return None;
        }
        Some(Self {
            minimum_length: bytes[4],
            pin_length: (bytes[5] != 0).then_some(bytes[5]),
            force_change: bytes[6] & 1 != 0,
            complexity: bytes[6] & 2 != 0,
            long_touch_reset: bytes[6] & 4 != 0,
        })
    }
}

impl Default for PinPolicyState {
    fn default() -> Self {
        Self::new()
    }
}
