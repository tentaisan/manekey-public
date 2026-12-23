
use manekey::storage_region::FixedPageRegion;

/// Caller supplies actual Flash size at least seven 4096-byte pages and reserves the returned tail outside code.
pub const fn managed_keys_region(flash_size: usize) -> FixedPageRegion {

    FixedPageRegion::new(flash_size - 7 * 4096, 4096, 2)
}

#[cfg(any(feature = "chip-rp2040", feature = "rp2350-zero-2m-composite"))]
pub const FLASH_SIZE: usize = 2 * 1024 * 1024;
#[cfg(not(any(feature = "chip-rp2040", feature = "rp2350-zero-2m-composite")))]
pub const FLASH_SIZE: usize = 4 * 1024 * 1024;
pub const MANAGED_KEYS: FixedPageRegion = managed_keys_region(FLASH_SIZE);
pub const PIV_ROOT: FixedPageRegion = FixedPageRegion::new(FLASH_SIZE - 0x24000, 4096, 2);
pub const PIV_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(FLASH_SIZE - 0x20000, 32768, 2);


#[cfg(feature = "chip-rp2040")]
pub const OPENPGP_ROOT: FixedPageRegion = FixedPageRegion::new(0x1bc000, 4096, 2);
#[cfg(feature = "chip-rp2040")]
pub const OPENPGP_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(0x1c0000, 32768, 2);

#[cfg(feature = "rp2350-zero-2m-composite")]
pub const OPENPGP_ROOT: FixedPageRegion = FixedPageRegion::new(FLASH_SIZE - 0x58000, 4096, 2);
#[cfg(feature = "rp2350-zero-2m-composite")]
pub const OPENPGP_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(FLASH_SIZE - 0x54000, 32768, 2);
