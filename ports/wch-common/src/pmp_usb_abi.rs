

pub const GENERATION: u32 = 0x3050;
pub const NOW_MS: u32 = 0x3051;
pub const HID_RX: u32 = 0x3052;
pub const HID_TX: u32 = 0x3053;
pub const CCID_RX: u32 = 0x3054;
pub const CCID_TX: u32 = 0x3055;
pub const CCID_ABORT: u32 = 0x3056;
pub const NONE: u32 = u32::MAX;
pub const APDU_WIRE: usize = 386;
pub const CCID_MESSAGE: usize = APDU_WIRE + 10;
