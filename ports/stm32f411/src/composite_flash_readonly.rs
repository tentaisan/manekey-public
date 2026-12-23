
use manekey::application::ObjectError;
use manekey::application::pages::{FLASH_SECTOR_SIZE, StorageBackend, StorageError};
use manekey_platform_support::object_media::Flash;

use crate::{flash_geometry, storage::SharedFlash};

const START: u32 = 0x10000;
const END: u32 = 0x40000;

pub struct ManagedMediaReadOnly(&'static SharedFlash);

impl ManagedMediaReadOnly {
    pub fn new(flash: &'static SharedFlash) -> Self {
        Self(flash)
    }
}


pub struct ManagedPagesReadOnly(ManagedMediaReadOnly);

impl ManagedPagesReadOnly {
    pub fn new(flash: &'static SharedFlash) -> Self {
        Self(ManagedMediaReadOnly::new(flash))
    }
}

impl StorageBackend for ManagedPagesReadOnly {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        out.fill(0);
        let offset = flash_geometry::managed_page_offset(page).ok_or(StorageError::ReadFailed)?;
        if self.0.read(offset, out).is_err() {
            out.fill(0);
            return Err(StorageError::ReadFailed);
        }
        Ok(())
    }
    fn write_page(&mut self, _: usize, _: &[u8; FLASH_SECTOR_SIZE]) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
}

impl Flash for ManagedMediaReadOnly {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 0x4000;

    fn capacity(&self) -> usize {
        0x80000
    }

    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        start >= START && end <= END && flash_geometry::erase_range_valid(start, end)
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if !flash_geometry::managed_read_valid(offset, out.len()) {
            return Err(ObjectError::Denied);
        }
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .borrow_mut()
                .blocking_read(offset, out)
                .map_err(|_| ObjectError::Io)
        })
    }

    fn erase(&self, _: u32, _: u32) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    fn program(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}
