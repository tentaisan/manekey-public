
pub use crate::fido_media::{PagesFor, credentials_with, pin_with, roots_with};
use manekey::{application::ObjectError, storage_region::FixedPageRegion};
use manekey_platform_support::object_media::Flash;

pub const MEDIA_START: usize = 0x64000;
pub const MEDIA_END: usize = 0x74000;
const PAGE: usize = 4096;











#[derive(Clone, Copy)]
pub struct Nvmc;

fn bounds(offset: u32, len: usize) -> Result<usize, ObjectError> {
    let start = offset as usize;
    if start < MEDIA_START || start.checked_add(len).is_none_or(|end| end > MEDIA_END) {


        return Err(ObjectError::Io);
    }
    Ok(start)
}

fn ready() -> Result<(), ObjectError> {
    let nvmc = unsafe { &*nrf52832_pac::NVMC::ptr() };
    for _ in 0..10_000_000 {
        if nvmc.ready.read().bits() == 1 {
            return Ok(());
        }
        cortex_m::asm::nop();
    }


    Err(ObjectError::Io)
}

fn read_only() {

    unsafe { &*nrf52832_pac::NVMC::ptr() }
        .config
        .write(|w| unsafe { w.bits(0) });
}

fn erase_page(address: usize) -> Result<(), ObjectError> {
    let nvmc = unsafe { &*nrf52832_pac::NVMC::ptr() };
    ready()?;
    nvmc.config.write(|w| unsafe { w.bits(2) });
    ready()?;
    nvmc.erasepage()
        .write(|w| unsafe { w.bits(address as u32) });
    ready()
}

fn program_words(address: usize, data: &[u8]) -> Result<(), ObjectError> {
    let nvmc = unsafe { &*nrf52832_pac::NVMC::ptr() };
    ready()?;
    nvmc.config.write(|w| unsafe { w.bits(1) });
    ready()?;
    for (index, word) in data.chunks_exact(4).enumerate() {

        unsafe {
            ((address + index * 4) as *mut u32)
                .write_volatile(u32::from_le_bytes(word.try_into().unwrap()));
        }
        ready()?;
    }
    Ok(())
}

impl Flash for Nvmc {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = PAGE;

    fn capacity(&self) -> usize {
        0x80000
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {


        let address = bounds(offset, out.len())?;
        critical_section::with(|_| {
            ready()?;
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = unsafe { ((address + index) as *const u8).read_volatile() };
            }
            Ok(())
        })
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {


        if start >= end || start as usize % PAGE != 0 || end as usize % PAGE != 0 {
            return Err(ObjectError::Io);
        }
        let address = bounds(start, (end - start) as usize)?;
        critical_section::with(|_| {
            let result = (address..end as usize)
                .step_by(PAGE)
                .try_for_each(erase_page);
            read_only();
            result
        })
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {


        let address = bounds(offset, data.len())?;
        if address % 4 != 0 || data.len() % 4 != 0 {
            return Err(ObjectError::Io);
        }
        critical_section::with(|_| {
            let result = program_words(address, data);
            read_only();
            result
        })
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if data.len() != PAGE {
            return Err(ObjectError::Io);
        }
        self.replace_padded::<PAGE>(offset, data)
    }

    fn replace_padded<const P: usize>(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {


        let address = bounds(offset, PAGE)?;
        if P != PAGE
            || address % PAGE != 0
            || data.is_empty()
            || data.len() > PAGE
            || data.len() % 4 != 0
        {
            return Err(ObjectError::Io);
        }
        critical_section::with(|_| {
            let result = erase_page(address).and_then(|_| program_words(address, data));
            read_only();
            result
        })
    }
}

pub type Pages = PagesFor<Nvmc>;

pub fn roots() -> Pages {
    roots_with(Nvmc)
}
pub fn pin() -> Pages {
    pin_with(Nvmc)
}
pub fn credentials() -> Pages {
    credentials_with(Nvmc)
}



pub const fn composite_card_layouts() -> (
    manekey_platform_support::object_media::Layout,
    manekey_platform_support::object_media::Layout,
) {
    use manekey_platform_support::object_media::profiles;

    (
        profiles::PIV.layout(
            FixedPageRegion::new(0x6a000, PAGE, 2),
            FixedPageRegion::new(0x6c000, PAGE, 2),
        ),
        profiles::OPENPGP.layout(
            FixedPageRegion::new(0x6e000, PAGE, 2),
            FixedPageRegion::new(0x70000, 2 * PAGE, 2),
        ),
    )
}
