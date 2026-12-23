

use super::{Flash, offset};
use manekey::{
    application::{ObjectError, snapshot::wrapped::Banks},
    storage_region::FixedPageRegion,
};

pub struct WriteOnceBanks<F, const N: usize> {
    flash: F,
    region: FixedPageRegion,
}

impl<F: Flash, const N: usize> WriteOnceBanks<F, N> {


    pub fn new(flash: F, region: FixedPageRegion) -> Result<Self, ObjectError> {
        let end = region.end().ok_or(ObjectError::Denied)?;
        if F::WRITE_SIZE != 8
            || F::ERASE_SIZE == 0
            || F::ERASE_SIZE % 8 != 0
            || N == 0
            || N % F::ERASE_SIZE != 0
            || N % 8 != 0
            || region.page_size() != N
            || region.page_count() != 2
            || region.base() % F::ERASE_SIZE != 0
            || region.base() % 8 != 0
            || end > flash.capacity()
            || end > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        for bank in 0..2 {
            let start = region.page_offset(bank).ok_or(ObjectError::Denied)?;
            let end = start.checked_add(N).ok_or(ObjectError::Denied)?;
            if !flash.erase_range_valid(start as u32, end as u32) {
                return Err(ObjectError::Denied);
            }
        }
        Ok(Self { flash, region })
    }
}



































impl<F: Flash, const N: usize> Banks for WriteOnceBanks<F, N> {
    fn read(&mut self, bank: usize, relative: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, relative, out.len())?;
        self.flash.read(start as u32, out)
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, 0, N)?;
        self.flash.erase(start as u32, (start + N) as u32)
    }
    fn program(&mut self, bank: usize, relative: usize, data: &[u8]) -> Result<(), ObjectError> {
        let start = offset::<N>(self.region, bank, relative, data.len())?;
        if relative % 8 != 0 || data.len() % 8 != 0 || data.is_empty() {
            return Err(ObjectError::Io);
        }
        self.flash.program(start as u32, data)
    }
}
