
use core::cell::Cell;
use critical_section::Mutex;
use manekey::{application::ObjectError, storage_region::FixedPageRegion};
use manekey_platform_support::object_media::{Flash, JournalPages};
use zeroize::Zeroizing;

const ERASE: usize = 256;
const DATA_SIZE: usize = 32 * 1024;
const PAGE: usize = 1024;
const FIDO_BASE: usize = 0;
const PIV_BASE: usize = 6 * PAGE;
const OPENPGP_BASE: usize = 10 * PAGE;
const CARD_SIZE: usize = 4 * PAGE;
const BLE_RESERVED: usize = DATA_SIZE - 2 * ERASE;
static FAILED: Mutex<Cell<bool>> = Mutex::new(Cell::new(false));

unsafe extern "C" {
    fn FLASH_EEPROM_CMD(cmd: u8, address: u32, buffer: *mut u8, len: u32) -> u32;
}

#[repr(align(4))]
struct AlignedPage([u8; ERASE]);
impl zeroize::Zeroize for AlignedPage {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Copy)]
pub struct Media<const BASE: usize, const SIZE: usize>(());

pub type Fido = Media<FIDO_BASE, { 6 * PAGE }>;
pub type Piv = Media<PIV_BASE, CARD_SIZE>;
pub type OpenPgp = Media<OPENPGP_BASE, CARD_SIZE>;

pub fn applications() -> (Fido, Piv, OpenPgp) {

    (Media(()), Media(()), Media(()))
}

#[cfg(feature = "ble")]
pub mod ble_nv {
    use super::*;

    type Bond = Media<BLE_RESERVED, { 2 * ERASE }>;
    const BOND: Bond = Media(());

    fn region(address: u32, words: u32) -> Result<(u32, usize), ObjectError> {
        let start = address
            .checked_sub(BLE_RESERVED as u32)
            .ok_or(ObjectError::Io)?;
        let bytes = words.checked_mul(4).ok_or(ObjectError::Io)? as usize;
        if address % 4 != 0 || bytes == 0 {
            return Err(ObjectError::Io);
        }
        Bond::checked(start, bytes)?;
        Ok((start, bytes))
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn manekey_ch582_ble_nv_read(
        address: u32,
        words: u32,
        destination: *mut u32,
    ) -> u32 {
        let result = region(address, words).and_then(|(start, bytes)| {
            if destination.is_null() || !destination.is_aligned() {
                return Err(ObjectError::Io);
            }

            let destination = unsafe { core::slice::from_raw_parts_mut(destination.cast(), bytes) };
            BOND.read(start, destination)
        });
        u32::from(result.is_err())
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn manekey_ch582_ble_nv_write(
        address: u32,
        words: u32,
        source: *const u32,
    ) -> u32 {
        let result = region(address, words).and_then(|(start, bytes)| {
            if source.is_null() || !source.is_aligned() {
                return Err(ObjectError::Io);
            }


            let source = unsafe { core::slice::from_raw_parts(source.cast::<u8>(), bytes) };
            let mut page = Zeroizing::new([0; ERASE]);
            let mut copied = 0;
            while copied < bytes {
                let offset = start as usize + copied;
                let base = (offset / ERASE * ERASE) as u32;
                let within = offset % ERASE;
                let count = (ERASE - within).min(bytes - copied);
                BOND.read(base, &mut page[..])?;
                let new = &source[copied..copied + count];
                if page[within..within + count] != *new {
                    page[within..within + count].copy_from_slice(new);
                    BOND.erase(base, base + ERASE as u32)?;
                    BOND.program(base, &page[..])?;
                }
                copied += count;
            }
            Ok(())
        });
        u32::from(result.is_err())
    }
}

const _: () = {
    assert!(OPENPGP_BASE + CARD_SIZE <= BLE_RESERVED);
    assert!(PIV_BASE + CARD_SIZE == OPENPGP_BASE);
};

impl<const BASE: usize, const SIZE: usize> Media<BASE, SIZE> {
    fn checked(offset: u32, count: usize) -> Result<usize, ObjectError> {
        let offset = offset as usize;
        match offset.checked_add(count) {
            Some(end) if end <= SIZE => Ok(BASE + offset),
            _ => Err(ObjectError::Io),
        }
    }

    fn call(command: u8, address: usize, buffer: *mut u8, count: usize) -> Result<(), ObjectError> {
        critical_section::with(|cs| {
            let failed = FAILED.borrow(cs);
            if failed.get() {
                return Err(ObjectError::Io);
            }

            let status = unsafe { FLASH_EEPROM_CMD(command, address as u32, buffer, count as u32) };
            if status != 0 {


                failed.set(true);
                return Err(ObjectError::Io);
            }
            Ok(())
        })
    }

    fn verify(&self, offset: u32, expected: &[u8]) -> Result<(), ObjectError> {
        let mut actual = Zeroizing::new([0; ERASE]);
        for (index, chunk) in expected.chunks(ERASE).enumerate() {
            self.read(offset + (index * ERASE) as u32, &mut actual[..chunk.len()])?;
            if actual[..chunk.len()] != *chunk {
                critical_section::with(|cs| {








                    FAILED.borrow(cs).set(true);
                });
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }
}

impl<const BASE: usize, const SIZE: usize> Flash for Media<BASE, SIZE> {
    const WRITE_SIZE: usize = 1;
    const ERASE_SIZE: usize = ERASE;

    fn capacity(&self) -> usize {
        SIZE
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let address = Self::checked(offset, out.len())?;
        let mut page = Zeroizing::new(AlignedPage([0; ERASE]));
        for (index, chunk) in out.chunks_mut(ERASE).enumerate() {
            Self::call(
                0x0b,
                address + index * ERASE,
                page.0.as_mut_ptr(),
                chunk.len(),
            )?;
            chunk.copy_from_slice(&page.0[..chunk.len()]);
        }
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Io);
        }
        let address = Self::checked(start, (end - start) as usize)?;
        Self::call(0x09, address, core::ptr::null_mut(), (end - start) as usize)?;
        for offset in (start..end).step_by(ERASE) {
            self.verify(offset, &[0xff; ERASE])?;
        }
        Ok(())
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let address = Self::checked(offset, data.len())?;
        let mut page = Zeroizing::new(AlignedPage([0; ERASE]));
        for (index, chunk) in data.chunks(ERASE).enumerate() {
            self.read(offset + (index * ERASE) as u32, &mut page.0[..chunk.len()])?;
            if !page
                .0
                .iter()
                .zip(chunk)
                .all(|(&old, &new)| old & new == new)
            {




                return Err(ObjectError::Io);
            }
        }
        let mut position = 0;
        while position < data.len() {
            let location = address + position;
            let count = (ERASE - location % ERASE).min(data.len() - position);
            page.0[..count].copy_from_slice(&data[position..position + count]);
            Self::call(0x0a, location, page.0.as_mut_ptr(), count)?;
            position += count;
        }
        self.verify(offset, data)
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let end = offset
            .checked_add(data.len() as u32)
            .ok_or(ObjectError::Io)?;

        self.erase(offset, end)?;
        self.program(offset, data)
    }
}

pub fn journal(flash: Fido, offset: usize) -> Result<JournalPages<Fido>, ObjectError> {
    JournalPages::new(flash, FixedPageRegion::new(offset, PAGE, 2))
}
