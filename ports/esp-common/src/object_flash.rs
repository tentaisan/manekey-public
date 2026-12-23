
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;

use crate::{flash_region::EspFlashRegion, shared_flash_storage::SharedEspFlash};







fn report_flash_error(_: &str, _: &impl core::fmt::Debug) {}



pub fn validate_disjoint_regions(
    applications: &[EspFlashRegion],
    reserved: &[EspFlashRegion],
    capacity: usize,
) -> Result<(), ObjectError> {
    if applications.is_empty() || reserved.is_empty() {
        return Err(ObjectError::Denied);
    }
    let valid = |r: EspFlashRegion| {
        r.len != 0
            && r.base
                .checked_add(r.len)
                .is_some_and(|end| end as usize <= capacity)
    };
    let overlaps =
        |a: EspFlashRegion, b: EspFlashRegion| a.base < b.base + b.len && b.base < a.base + a.len;
    if !applications.iter().chain(reserved).copied().all(valid) {
        return Err(ObjectError::Denied);
    }
    for (i, &region) in applications.iter().enumerate() {
        if applications[i + 1..]
            .iter()
            .any(|&other| overlaps(region, other))
            || reserved.iter().any(|&other| overlaps(region, other))
        {
            return Err(ObjectError::Denied);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct EspObjectFlash<'d> {
    flash: &'d SharedEspFlash<'d>,
    region: EspFlashRegion,
    capacity: usize,
}

impl<'d> EspObjectFlash<'d> {


    pub fn new(flash: &'d SharedEspFlash<'d>, region: EspFlashRegion) -> Result<Self, ObjectError> {
        if esp_hal::efuse::flash_encryption() {
            return Err(ObjectError::Denied);
        }
        let capacity = flash.lock(|cell| {
            cell.try_borrow()
                .map(|flash| flash.capacity())
                .map_err(|_| ObjectError::Io)
        })?;
        let end = region
            .base
            .checked_add(region.len)
            .ok_or(ObjectError::Denied)?;
        if region.len == 0
            || region.base as usize % Self::ERASE_SIZE != 0
            || region.len as usize % Self::ERASE_SIZE != 0
            || end as usize > capacity
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self {
            flash,
            region,
            capacity,
        })
    }

    fn contains(&self, offset: u32, len: usize) -> bool {
        len != 0 && self.region.contains_range(offset as usize, len)
    }

    pub fn region(&self) -> EspFlashRegion {
        self.region
    }

    pub fn shares_flash_with(&self, other: &Self) -> bool {
        core::ptr::eq(self.flash, other.flash)
    }
}

impl Flash for EspObjectFlash<'_> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        start < end
            && start as usize % Self::ERASE_SIZE == 0
            && end as usize % Self::ERASE_SIZE == 0
            && self.contains(start, (end - start) as usize)
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if !self.contains(offset, out.len()) {
            return Err(ObjectError::Denied);
        }


        let result = self.flash.lock(|cell| {
            cell.try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .read(offset, out)
                .map_err(|error| {
                    report_flash_error("read", &error);
                    ObjectError::Io
                })
        });


        result
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }




        let result = self.flash.lock(|cell| {


            let mut flash = cell.try_borrow_mut().map_err(|_| ObjectError::Io)?;


            flash.erase(start, end).map_err(|error| {
                report_flash_error("erase", &error);
                ObjectError::Io
            })
        });




        result
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if !self.contains(offset, data.len())
            || offset as usize % Self::WRITE_SIZE != 0
            || data.len() % Self::WRITE_SIZE != 0
        {
            return Err(ObjectError::Denied);
        }
        // FlashStorage::write erases sectors; journal commits require raw NOR programming.




        let result = self.flash.lock(|cell| {


            let mut flash = cell.try_borrow_mut().map_err(|_| ObjectError::Io)?;


            flash.write_nor(offset, data).map_err(|error| {
                report_flash_error("program", &error);
                ObjectError::Io
            })
        });




        result
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let end = offset
            .checked_add(u32::try_from(data.len()).map_err(|_| ObjectError::Denied)?)
            .ok_or(ObjectError::Denied)?;
        if !self.erase_range_valid(offset, end) {
            return Err(ObjectError::Denied);
        }
        self.flash.lock(|cell| {
            let mut flash = cell.try_borrow_mut().map_err(|_| ObjectError::Io)?;
            flash.erase(offset, end).map_err(|error| {
                report_flash_error("replace erase", &error);
                ObjectError::Io
            })?;
            flash.write_nor(offset, data).map_err(|error| {
                report_flash_error("replace program", &error);
                ObjectError::Io
            })
        })
    }
}
