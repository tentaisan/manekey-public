
use manekey::storage_region::FixedPageRegion;

pub const FLASH_SIZE: usize = 4 * 1024 * 1024;
pub const ATECC_ROOT: FixedPageRegion = FixedPageRegion::new(0x394000, 4096, 2);
pub const ATECC_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(0x398000, 32768, 2);
pub const OPENPGP_ROOT: FixedPageRegion = FixedPageRegion::new(0x3a8000, 4096, 2);
pub const OPENPGP_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(0x3ac000, 32768, 2);
pub const JPKI_ROOT: FixedPageRegion = FixedPageRegion::new(0x3bc000, 4096, 2);
pub const JPKI_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(0x3c0000, 32768, 2);
pub const MANAGED_KEYS: FixedPageRegion = FixedPageRegion::new(0x3f9000, 4096, 2);
pub const PIV_ROOT: FixedPageRegion = FixedPageRegion::new(0x3dc000, 4096, 2);
pub const PIV_SNAPSHOTS: FixedPageRegion = FixedPageRegion::new(0x3e0000, 32768, 2);
const _: () = assert!(ATECC_ROOT.base() + ATECC_ROOT.len() <= ATECC_SNAPSHOTS.base());
const _: () = assert!(ATECC_SNAPSHOTS.base() + ATECC_SNAPSHOTS.len() == OPENPGP_ROOT.base());

#[cfg(feature = "trustzone-composite-layout")]
const _: () = assert!(
    manekey::security::layout::NONSECURE_FLASH_END as usize + 1
        == 0x1000_0000 + OPENPGP_ROOT.base()
);
