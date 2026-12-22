

#[cfg(feature = "usb-3ap-pmp")]
pub const USER_CODE: usize = 0x0003_0000;
#[cfg(feature = "usb-3ap-pmp")]
pub const USER_CODE_BYTES: usize = 8 * 1024;
#[cfg(feature = "usb-3ap-pmp")]
pub const USER_RAM: usize = 0x2000_6800;
#[cfg(feature = "usb-3ap-pmp")]
pub const USER_RAM_BYTES: usize = 6 * 1024;

pub const PROBE_ENTRY: usize = 0x0003_1F00;
#[cfg(feature = "usb-3ap-pmp")]
pub const PROBE_PATTERN: u32 = 0x2468_135a;

#[path = "../../../../wch-common/src/pmp_usb_abi.rs"]
mod transfer;
pub use transfer::*;

pub const USB_PACKET: usize = 512;
