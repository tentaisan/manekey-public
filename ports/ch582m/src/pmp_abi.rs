

pub const BLE_FRAGMENT: usize = 64;

#[cfg(any(feature = "pmp", feature = "pmp-user"))]
pub use bridge::*;

#[cfg(any(feature = "pmp", feature = "pmp-user"))]
mod bridge {
    pub const GENERATION: u32 = 0x5820;
    pub const NOW_MS: u32 = 0x5821;
    pub const HID_RX: u32 = 0x5822;
    pub const HID_TX: u32 = 0x5823;
    pub const CCID_RX: u32 = 0x5824;
    pub const CCID_TX: u32 = 0x5825;
    pub const CCID_ABORT: u32 = 0x5826;
    pub const BLE_SESSION: u32 = 0x5827;
    pub const BLE_RX: u32 = 0x5828;
    pub const BLE_TX: u32 = 0x5829;
    pub const BLE_CANCEL: u32 = 0x582a;
    pub const BLE_CLOSE: u32 = 0x582b;
    pub const BLE_FRAGMENT_LIMIT: u32 = 0x582c;
    pub const NONE: u32 = u32::MAX;
    pub const APDU_LIMIT: usize = 384;
    pub const APDU_WIRE: usize = APDU_LIMIT + 2;
    pub const CCID_MESSAGE: usize = APDU_LIMIT + 10;
    pub const USB_PACKET: usize = 64;

    #[cfg(feature = "pmp-user")]
    pub const fn transmit_parameter(generation: u32, length: usize) -> u32 {
        (generation << 8) | length as u32
    }

    #[cfg(feature = "pmp")]
    pub const fn transmit_generation_matches(parameter: u32, generation: u32) -> bool {
        parameter >> 8 == generation & 0x00ff_ffff
    }
}
