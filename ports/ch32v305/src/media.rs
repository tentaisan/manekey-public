
use crate::media_layout::{
    CARD_MEDIA_SIZE, MEDIA_SIZE, OPENPGP_BASE, PHYSICAL_BASE, PIV_BASE, contains, nor_transition,
    normalize_page,
};
use ch32_hal::{Peri, peripherals};
use core::cell::Cell;
use core::sync::atomic::{Ordering, fence};
use critical_section::Mutex;
use manekey::{application::ObjectError, storage_region::FixedPageRegion};
use manekey_platform_support::object_media::{Flash as FlashIo, JournalPages};

const PAGE: usize = 256;
const SR: *const u32 = 0x4002_200c as *const u32;
const CR: *mut u32 = 0x4002_2010 as *mut u32;
static FAILED: Mutex<Cell<bool>> = Mutex::new(Cell::new(false));

#[cfg(any(feature = "card-piv", feature = "card-openpgp"))]
pub type PivMedia = MediaFlash<PIV_BASE, CARD_MEDIA_SIZE>;
#[cfg(any(feature = "card-piv", feature = "card-openpgp"))]
pub type OpenPgpMedia = MediaFlash<OPENPGP_BASE, CARD_MEDIA_SIZE>;







#[cfg(feature = "card-pair-setup")]
pub fn split_card_media(_token: Peri<'static, peripherals::FLASH>) -> (PivMedia, OpenPgpMedia) {
    // The two providers have disjoint fixed windows and share the Flash fault latch.
    (MediaFlash { _private: () }, MediaFlash { _private: () })
}

#[cfg(feature = "usb-3ap-es256")]
pub fn split_media(
    _token: Peri<'static, peripherals::FLASH>,
) -> (MediaFlash, PivMedia, OpenPgpMedia) {

    (
        MediaFlash { _private: () },
        MediaFlash { _private: () },
        MediaFlash { _private: () },
    )
}

#[derive(Clone)]
pub struct MediaFlash<const BASE: usize = PHYSICAL_BASE, const SIZE: usize = MEDIA_SIZE> {
    _private: (),
}

impl<const BASE: usize, const SIZE: usize> MediaFlash<BASE, SIZE> {

    pub fn new(_token: Peri<'static, peripherals::FLASH>) -> Self {
        const {
            assert!(BASE % PAGE == 0 && SIZE % PAGE == 0);
            assert!(
                (BASE == PHYSICAL_BASE && SIZE == MEDIA_SIZE)
                    || (cfg!(feature = "card-media-layout")
                        && SIZE == CARD_MEDIA_SIZE
                        && (BASE == PIV_BASE || BASE == OPENPGP_BASE))
            );
        }
        Self { _private: () }
    }

    fn bounds(offset: u32, len: usize, alignment: usize) -> Result<(), ObjectError> {
        if !contains(SIZE, offset, len, alignment) {
            return Err(ObjectError::Io);
        }
        Ok(())
    }

    fn mutate(action: impl FnOnce() -> Result<(), ObjectError>) -> Result<(), ObjectError> {
        critical_section::with(|section| {
            let failed = FAILED.borrow(section);
            if failed.get() {
                return Err(ObjectError::Io);
            }
            let result = action();
            #[cfg(not(feature = "usb-3ap-es256"))]
            crate::uart::finish_flash_rx(section);
            if result.is_err() {
                failed.set(true);
            }
            result
        })
    }

    fn verify(&self, offset: u32, expected: &[u8]) -> Result<(), ObjectError> {
        let mut actual = [0; PAGE];
        for (i, chunk) in expected.chunks(PAGE).enumerate() {
            self.read(offset + (i * PAGE) as u32, &mut actual[..chunk.len()])?;
            if actual[..chunk.len()] != *chunk {
                critical_section::with(|cs| FAILED.borrow(cs).set(true));
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }

    fn erase_inner(start: u32, end: u32) -> Result<(), ObjectError> {
        for offset in (start..end).step_by(PAGE) {
            if !erase_ram((BASE + offset as usize) as u32) {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }

    fn program_inner(offset: u32, data: &[u8]) -> Result<(), ObjectError> {

        if !program_ram((BASE + offset as usize) as u32, data.as_ptr(), data.len()) {
            return Err(ObjectError::Io);
        }
        Ok(())
    }
}

impl<const BASE: usize, const SIZE: usize> FlashIo for MediaFlash<BASE, SIZE> {
    const WRITE_SIZE: usize = 2;
    const ERASE_SIZE: usize = PAGE;
    fn capacity(&self) -> usize {
        SIZE
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, out.len(), 1)?;
        let mut position = offset as usize;
        let mut copied = 0;
        while copied < out.len() {
            let base = position / PAGE * PAGE;
            let mut page = [0; PAGE];
            for (i, byte) in page.iter_mut().enumerate() {

                *byte = unsafe { core::ptr::read_volatile((BASE + base + i) as *const u8) };
            }
            normalize_page(&mut page);
            let within = position - base;
            let count = (PAGE - within).min(out.len() - copied);
            out[copied..copied + count].copy_from_slice(&page[within..within + count]);
            position += count;
            copied += count;
        }
        Ok(())
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        let len = end.checked_sub(start).ok_or(ObjectError::Io)? as usize;
        Self::bounds(start, len, PAGE)?;
        if len == 0 {
            return Err(ObjectError::Io);
        }
        Self::mutate(|| Self::erase_inner(start, end))?;
        for offset in (start..end).step_by(PAGE) {
            self.verify(offset, &[0xff; PAGE])?;
        }
        Ok(())
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, data.len(), Self::WRITE_SIZE)?;

        let mut existing = [0; PAGE];
        for (i, chunk) in data.chunks(PAGE).enumerate() {
            self.read(offset + (i * PAGE) as u32, &mut existing[..chunk.len()])?;
            if !nor_transition(&existing[..chunk.len()], chunk) {
                return Err(ObjectError::Denied);
            }
        }
        Self::mutate(|| Self::program_inner(offset, data))?;
        self.verify(offset, data)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, data.len(), PAGE)?;
        if data.is_empty() {
            return Err(ObjectError::Io);
        }
        Self::mutate(|| {
            Self::erase_inner(offset, offset + data.len() as u32)?;
            Self::program_inner(offset, data)
        })?;
        self.verify(offset, data)
    }
}

pub fn journal(
    flash: MediaFlash,
    relative: usize,
) -> Result<JournalPages<MediaFlash>, ObjectError> {
    JournalPages::new(flash, FixedPageRegion::new(relative, 1024, 2))
}


#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn wait_ram() -> bool {
    for _ in 0..1_000_000 {
        #[cfg(not(feature = "usb-3ap-es256"))]
        crate::uart::poll_flash_rx();
        let status = unsafe { core::ptr::read_volatile(SR) };
        if status & 1 == 0 {
            return status & 16 == 0;
        }
    }

    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn unlock_ram() -> bool {
    if !wait_ram() {
        return false;
    }
    let original = unsafe { core::ptr::read_volatile(CR) };
    if original & !0x8080 != 0 {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(0x4002_2004 as *mut u32, 0x4567_0123);
        core::ptr::write_volatile(0x4002_2004 as *mut u32, 0xcdef_89ab);
        core::ptr::write_volatile(0x4002_2024 as *mut u32, 0x4567_0123);
        core::ptr::write_volatile(0x4002_2024 as *mut u32, 0xcdef_89ab);
    }
    fence(Ordering::SeqCst);
    unsafe { core::ptr::read_volatile(CR) == 0 }
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn finish_ram() {
    unsafe {
        core::ptr::write_volatile(CR, 0);
        core::ptr::write_volatile(SR as *mut u32, 0x30);
        core::ptr::write_volatile(CR, 0x8080);
    }
    fence(Ordering::SeqCst);
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn erase_ram(address: u32) -> bool {
    if !unlock_ram() {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(CR, 1 << 17);
        core::ptr::write_volatile(0x4002_2014 as *mut u32, address);
        core::ptr::write_volatile(CR, (1 << 17) | (1 << 6));
    }
    fence(Ordering::SeqCst);
    let success = wait_ram();
    finish_ram();
    success
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn program_ram(mut address: u32, data: *const u8, len: usize) -> bool {
    if !unlock_ram() {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(CR, 1);
    }
    let mut i = 0;
    while i < len {

        let value = unsafe { (*data.add(i) as u16) | ((*data.add(i + 1) as u16) << 8) };
        unsafe {
            core::ptr::write_volatile(address as *mut u16, value);
        }
        fence(Ordering::SeqCst);
        if !wait_ram() {
            finish_ram();
            return false;
        }
        address += 2;
        i += 2;
    }
    finish_ram();
    true
}
