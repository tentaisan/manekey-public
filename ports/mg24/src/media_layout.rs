
#[cfg(feature = "media-backend")]
use manekey::storage_region::FixedPageRegion;
pub const CODE_END: u32 = 0x0813_e000;
pub const MEDIA_START: u32 = CODE_END;
pub const ERASE_BYTES: u32 = 0x2000;
pub const LOGICAL_PAGE_BYTES: u32 = 0x1000;
pub const MEDIA_END: u32 = MEDIA_START + 8 * ERASE_BYTES;

pub const ITS_START: u32 = MEDIA_END;
pub const ITS_END: u32 = ITS_START + 2 * ERASE_BYTES;

pub const fn its_page_address(page: usize) -> Option<u32> {
    if page < 2 {
        Some(ITS_START + page as u32 * ERASE_BYTES)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
pub enum Domain {
    Credentials,
    Root,
    Pin,
    Bond,
}



#[cfg(feature = "media-backend")]
pub const fn logical_region(domain: Domain) -> FixedPageRegion {
    FixedPageRegion::new(
        domain as usize * 2 * LOGICAL_PAGE_BYTES as usize,
        LOGICAL_PAGE_BYTES as usize,
        2,
    )
}



#[cfg(feature = "media-backend")]
pub const fn its_logical_region() -> FixedPageRegion {
    FixedPageRegion::new(
        ((ITS_START - MEDIA_START) / ERASE_BYTES * LOGICAL_PAGE_BYTES) as usize,
        LOGICAL_PAGE_BYTES as usize,
        2,
    )
}

pub const fn page_address(domain: Domain, page: usize) -> Option<u32> {
    if page >= 2 {
        return None;
    }
    Some(MEDIA_START + (domain as u32 * 2 + page as u32) * ERASE_BYTES)
}


pub const fn owns_erase(address: u32, len: u32) -> bool {
    address >= MEDIA_START
        && address < MEDIA_END
        && (address - MEDIA_START) % ERASE_BYTES == 0
        && len == ERASE_BYTES
}
