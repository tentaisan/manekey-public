

use crate::media_layout::{ERASE_BYTES, ITS_END};

pub const START: u32 = ITS_END;
pub const PIV_ROOT: u32 = START;
pub const PIV_BANKS: u32 = PIV_ROOT + 2 * ERASE_BYTES;
pub const OPENPGP_ROOT: u32 = PIV_BANKS + 2 * ERASE_BYTES;
pub const OPENPGP_BANKS: u32 = OPENPGP_ROOT + 2 * ERASE_BYTES;
pub const END: u32 = OPENPGP_BANKS + 4 * ERASE_BYTES;
pub const FACTORY_TAIL_START: u32 = 0x0817_4000;




#[cfg(feature = "composite-existing-offline")]
pub fn fresh_media_blank(
    mut read_word: impl FnMut(u32) -> Result<u32, ()>,
) -> Result<(), FreshMediaError> {
    const RELOCATED: u32 = 0x0807_0000;
    const BYTES: u32 = END - crate::media_layout::MEDIA_START;
    legacy_media_blank(&mut read_word)?;
    for offset in (0..BYTES).step_by(4) {
        match read_word(RELOCATED + offset) {
            Ok(u32::MAX) => {}
            Ok(_) => return Err(FreshMediaError::NotBlank),
            Err(()) => return Err(FreshMediaError::ReadFailed),
        }
    }
    Ok(())
}




#[cfg(feature = "composite-existing-offline")]
pub fn legacy_media_blank(
    mut read_word: impl FnMut(u32) -> Result<u32, ()>,
) -> Result<(), FreshMediaError> {
    for address in (crate::media_layout::MEDIA_START..END).step_by(4) {
        match read_word(address) {
            Ok(u32::MAX) => {}
            Ok(_) => return Err(FreshMediaError::NotBlank),
            Err(()) => return Err(FreshMediaError::ReadFailed),
        }
    }
    Ok(())
}

#[cfg(feature = "composite-existing-offline")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreshMediaError {
    NotBlank,
    ReadFailed,
}





pub const fn relocated_media_ns_flash_capacity(
    secure_image_end: u32,
    relocated_start: u32,
    nsc_start: u32,
) -> Option<u32> {
    const IMAGE_START: u32 = 0x0800_6000;
    let media_bytes = END - crate::media_layout::MEDIA_START;
    if secure_image_end < IMAGE_START
        || secure_image_end > relocated_start
        || relocated_start % ERASE_BYTES != 0
        || nsc_start % ERASE_BYTES != 0
    {
        return None;
    }
    let relocated_end = match relocated_start.checked_add(media_bytes) {
        Some(end) => end,
        None => return None,
    };

    if relocated_end > crate::media_layout::MEDIA_START || nsc_start < relocated_end {
        return None;
    }

    match nsc_start.checked_add(ERASE_BYTES) {
        Some(ns_start) if ns_start < FACTORY_TAIL_START => Some(FACTORY_TAIL_START - ns_start),
        _ => None,
    }
}






pub const fn preserved_media_ns_flash_capacity(nsc_start: u32) -> Option<u32> {
    const BLS_GRANULARITY: u32 = 0x1000;
    if nsc_start < END || nsc_start % BLS_GRANULARITY != 0 {
        return None;
    }
    match nsc_start.checked_add(BLS_GRANULARITY) {
        Some(ns_start) if ns_start < FACTORY_TAIL_START => Some(FACTORY_TAIL_START - ns_start),
        _ => None,
    }
}



#[cfg(feature = "media-backend")]
pub const fn logical_layouts() -> (
    manekey_platform_support::object_media::Layout,
    manekey_platform_support::object_media::Layout,
) {
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::profiles;
    const PAGE: usize = crate::media_layout::LOGICAL_PAGE_BYTES as usize;
    (
        profiles::PIV.layout(
            FixedPageRegion::new(0, PAGE, 2),
            FixedPageRegion::new(2 * PAGE, PAGE, 2),
        ),
        profiles::OPENPGP.layout(
            FixedPageRegion::new(4 * PAGE, PAGE, 2),
            FixedPageRegion::new(6 * PAGE, 2 * PAGE, 2),
        ),
    )
}



pub const fn candidate_fits(image_end: u32, exclusive_limit: u32) -> bool {
    START % ERASE_BYTES == 0
        && END <= FACTORY_TAIL_START
        && image_end >= 0x0800_6000
        && image_end <= START
        && END <= exclusive_limit
        && exclusive_limit <= FACTORY_TAIL_START
}
