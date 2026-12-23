
use super::{Ch32FlashStorage, hal};
use core::{
    ptr,
    sync::atomic::{Ordering, fence},
};
use manekey::{
    application::ObjectError,
    storage_region::{FixedPageRegion, normalize_repeated_erased_pattern},
};
use manekey_platform_support::object_media::{Flash, binding::Binding, profiles::Profile};

pub const PIV_BASE: usize = 0x30800;
pub const OPENPGP_BASE: usize = 0x32800;
pub const BANK: usize = 3072;
pub const OBJECTS: usize = 2048;
const ROOT_PAGE: usize = 1024;
const ERASE: usize = 256;
const CAPACITY: usize = 2 * (ROOT_PAGE + BANK);
const FLASH_BASE: usize = 0x0800_0000;
const _: () = assert!(PIV_BASE + CAPACITY == OPENPGP_BASE && OPENPGP_BASE + CAPACITY <= 0x35e00);

pub const fn binding(profile: Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, ROOT_PAGE, 2),
        FixedPageRegion::new(ROOT_PAGE * 2, BANK, 2),
    ))
}

#[derive(Clone)]
pub struct CardFlash<const BASE: usize> {
    _private: (),
}

impl<const BASE: usize> CardFlash<BASE> {
    pub const fn new() -> Self {
        assert!(BASE == PIV_BASE || BASE == OPENPGP_BASE);
        Self { _private: () }
    }

    fn check(offset: u32, len: usize, alignment: usize) -> Result<usize, ObjectError> {
        let offset = offset as usize;
        if offset % alignment != 0
            || len % alignment != 0
            || offset.checked_add(len).is_none_or(|end| end > CAPACITY)
        {
            return Err(ObjectError::Io);
        }
        Ok(BASE + offset)
    }
}

impl<const BASE: usize> Flash for CardFlash<BASE> {
    const WRITE_SIZE: usize = 2;
    const ERASE_SIZE: usize = ERASE;

    fn capacity(&self) -> usize {
        CAPACITY
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let mut position = Self::check(offset, out.len(), 1)?;
        let mut page = [0; ERASE];
        let mut rest = out;
        while !rest.is_empty() {
            let within = position % ERASE;
            // Safety: the entire erase page is inside the app's exclusive window.
            let source = unsafe {
                core::slice::from_raw_parts((FLASH_BASE + position - within) as *const u8, ERASE)
            };
            page.copy_from_slice(source);
            normalize_repeated_erased_pattern(&mut page, &[0x39, 0xe3], 0xff);
            let count = rest.len().min(ERASE - within);
            rest[..count].copy_from_slice(&page[within..within + count]);
            rest = &mut rest[count..];
            position += count;
        }
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        let len = end
            .checked_sub(start)
            .filter(|len| *len != 0)
            .ok_or(ObjectError::Io)?;
        let base = Self::check(start, len as usize, ERASE)?;
        for address in (base..base + len as usize).step_by(ERASE) {
            Ch32FlashStorage::erase_256(address as u32).map_err(|_| ObjectError::Io)?;
            let mut erased = [0; ERASE];
            self.read((address - BASE) as u32, &mut erased)?;
            if erased != [0xff; ERASE] {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }

    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        let base = Self::check(offset, bytes.len(), Self::WRITE_SIZE)?;
        let mut actual = [0; ERASE];
        for (index, chunk) in bytes.chunks(ERASE).enumerate() {
            self.read(offset + (index * ERASE) as u32, &mut actual[..chunk.len()])?;
            if actual.iter().zip(chunk).any(|(old, new)| old & new != *new) {
                return Err(ObjectError::Denied);
            }
        }
        for (index, chunk) in bytes.chunks(ERASE).enumerate() {
            let address = FLASH_BASE + base + index * ERASE;
            critical_section::with(|_| program_ram(address, chunk.as_ptr(), chunk.len()))?;
            self.read(offset + (index * ERASE) as u32, &mut actual[..chunk.len()])?;
            if actual[..chunk.len()] != *chunk {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }

    fn replace(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        Self::check(offset, bytes.len(), ERASE)?;
        self.erase(offset, offset + bytes.len() as u32)?;
        self.program(offset, bytes)
    }
}

// Normal programming publishes the shared four-byte commit marker separately.
// Keep the whole BSY path in SRAM and use only checked, owned addresses.
#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn program_ram(
    mut address: usize,
    mut bytes: *const u8,
    mut len: usize,
) -> Result<(), ObjectError> {
    Ch32FlashStorage::clear_errors();
    Ch32FlashStorage::unlock();
    hal::pac::FLASH.statr().modify(|w| w.set_eop(true));
    hal::pac::FLASH.ctlr().modify(|w| w.set_pg(true));
    let result = loop {
        if len == 0 {
            break Ok(());
        }
        // Safety: the caller validates alignment, length and the Flash window.
        let value = unsafe { u16::from_le_bytes([*bytes, *bytes.add(1)]) };
        unsafe { ptr::write_volatile(address as *mut u16, value) };
        fence(Ordering::SeqCst);
        if Ch32FlashStorage::wait_ready().is_err() || !hal::pac::FLASH.statr().read().eop() {
            break Err(ObjectError::Io);
        }
        hal::pac::FLASH.statr().modify(|w| w.set_eop(true));
        address += 2;
        bytes = unsafe { bytes.add(2) };
        len -= 2;
    };
    hal::pac::FLASH.ctlr().modify(|w| w.set_pg(false));
    Ch32FlashStorage::clear_errors();
    Ch32FlashStorage::lock();
    result
}
