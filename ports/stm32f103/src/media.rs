use core::{cell::RefCell, ops::Range};
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;
use stm32f1xx_hal::flash::{FLASH_START, FlashSize, FlashWriter, Parts, SectorSize};

const PAGE: usize = 1024;
const FIDO_BASE: usize = 108 * PAGE;
const PIV_BASE: usize = 112 * PAGE;
const PGP_BASE: usize = 120 * PAGE;

#[derive(Clone, Copy)]
pub struct Media<'a, const BASE: usize, const SIZE: usize>(&'a RefCell<Parts>);

pub type Fido<'a> = Media<'a, FIDO_BASE, { 4 * PAGE }>;
pub type Piv<'a> = Media<'a, PIV_BASE, { 8 * PAGE }>;
pub type OpenPgp<'a> = Media<'a, PGP_BASE, { 8 * PAGE }>;

pub fn open(flash: &RefCell<Parts>) -> (Fido<'_>, Piv<'_>, OpenPgp<'_>) {


    let size_kib = unsafe { core::ptr::read_volatile(0x1fff_f7e0 as *const u16) };
    assert_eq!(size_kib, 128);
    (Media(flash), Media(flash), Media(flash))
}

impl<const BASE: usize, const SIZE: usize> Media<'_, BASE, SIZE> {
    fn range(offset: u32, len: usize, alignment: usize) -> Result<Range<u32>, ObjectError> {
        let start = offset as usize;
        let end = start.checked_add(len).ok_or(ObjectError::Denied)?;
        if len == 0 || end > SIZE || start % alignment != 0 || len % alignment != 0 {
            return Err(ObjectError::Denied);
        }
        Ok((BASE + start) as u32..(BASE + end) as u32)
    }

    fn program_halfwords(
        writer: &mut FlashWriter<'_>,
        offset: u32,
        data: &[u8],
    ) -> Result<(), ObjectError> {


        let words = data.chunks_exact(2).enumerate();
        let old_word = |index| {
            let address = FLASH_START + offset + 2 * index as u32;

            unsafe { core::ptr::read_volatile(address as *const u16) }
        };
        for (index, pair) in words.clone() {
            let old = old_word(index);
            if old != u16::MAX && old != u16::from_le_bytes([pair[0], pair[1]]) {
                return Err(ObjectError::Denied);
            }
        }
        for (index, pair) in words {
            if old_word(index) != u16::from_le_bytes([pair[0], pair[1]]) {
                writer
                    .write(offset + 2 * index as u32, pair)
                    .map_err(|_| ObjectError::Io)?;
            }
        }
        Ok(())
    }
}

impl<const BASE: usize, const SIZE: usize> Flash for Media<'_, BASE, SIZE> {
    const WRITE_SIZE: usize = 2;
    const ERASE_SIZE: usize = PAGE;

    fn capacity(&self) -> usize {
        SIZE
    }

    fn read(&self, offset: u32, output: &mut [u8]) -> Result<(), ObjectError> {
        let range = Self::range(offset, output.len(), 1)?;
        let _flash = self.0.try_borrow().map_err(|_| ObjectError::Io)?;
        for (byte, address) in output.iter_mut().zip(range) {

            *byte = unsafe { core::ptr::read_volatile((FLASH_START + address) as *const u8) };
        }
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        let len = end.checked_sub(start).ok_or(ObjectError::Denied)? as usize;
        let range = Self::range(start, len, PAGE)?;
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .writer(SectorSize::Sz1K, FlashSize::Sz128K)
            .erase(range.start, len)
            .map_err(|_| ObjectError::Io)
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let range = Self::range(offset, data.len(), Self::WRITE_SIZE)?;
        let mut flash = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        let mut writer = flash.writer(SectorSize::Sz1K, FlashSize::Sz128K);
        Self::program_halfwords(&mut writer, range.start, data)
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let range = Self::range(offset, data.len(), PAGE)?;
        let mut flash = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        let mut writer = flash.writer(SectorSize::Sz1K, FlashSize::Sz128K);
        writer
            .erase(range.start, data.len())
            .map_err(|_| ObjectError::Io)?;
        Self::program_halfwords(&mut writer, range.start, data)
    }
}
