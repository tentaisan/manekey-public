
use manekey::storage_region::FixedPageRegion;
use manekey_platform_support::object_media::{Flash, JournalPages, page_stride::PageSlots};

const PAGE: usize = 4096;
const LOGICAL: usize = manekey::application::pages::FLASH_SECTOR_SIZE;
pub type PagesFor<F> = JournalPages<PageSlots<F, PAGE, LOGICAL>>;

fn pages_with<F: Flash>(flash: F, base: usize) -> PagesFor<F> {
    JournalPages::new(
        PageSlots::new(flash).unwrap(),
        FixedPageRegion::new(base / (PAGE / LOGICAL), LOGICAL, 2),
    )
    .unwrap()
}

pub fn roots_with<F: Flash>(flash: F) -> PagesFor<F> {
    pages_with(flash, 0x64000)
}

pub fn pin_with<F: Flash>(flash: F) -> PagesFor<F> {
    pages_with(flash, 0x66000)
}

pub fn credentials_with<F: Flash>(flash: F) -> PagesFor<F> {
    pages_with(flash, 0x68000)
}



#[cfg(any(all(feature = "ble-single-journal-probe", feature = "ble-fido-1k"), test))]
pub fn check_single_padding(
    mut read: impl FnMut(u32, &mut [u8]) -> Result<(), manekey::application::ObjectError>,
) -> Result<(), manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    let mut bytes = [0u8; 256];
    for base in (0x64000..0x6a000).step_by(PAGE) {
        for offset in (1024..PAGE).step_by(bytes.len()) {
            read((base + offset) as u32, &mut bytes)?;
            if bytes.iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Denied);
            }
        }
    }
    Ok(())
}
