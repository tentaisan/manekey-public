




use super::Flash;
use manekey::{
    application::{ObjectError, snapshot::wrapped::Banks},
    storage_region::FixedPageRegion,
};

pub struct UnequalBanks<F, const N: usize> {
    flash: F,
    regions: [FixedPageRegion; 2],
}




pub fn checked_blank_banks<F: Flash, const N: usize>(
    flash: F,
    regions: [FixedPageRegion; 2],
) -> Result<UnequalBanks<F, N>, ObjectError> {
    let banks = UnequalBanks::new(flash, regions)?;
    banks.verify_erased_tail(0, 0)?;
    banks.verify_erased_tail(1, 0)?;
    Ok(banks)
}




#[cfg(feature = "fido-media")]
pub fn checked_journal_migration<F: Flash, const N: usize>(
    flash: F,
    regions: [FixedPageRegion; 2],
    snapshot: &manekey::application::object_pages::FrozenManagedJournal,
) -> Result<manekey::application::object_pages::MigrationBanks<UnequalBanks<F, N>, N>, ObjectError>
{
    use manekey::application::{object_pages::MigrationBanks, pages::FLASH_SECTOR_SIZE};
    let banks = UnequalBanks::<_, N>::new(flash, regions)?;
    banks.verify_erased_tail(0, FLASH_SECTOR_SIZE)?;
    banks.verify_erased_tail(1, FLASH_SECTOR_SIZE)?;
    MigrationBanks::checked_new(banks, snapshot)
}

impl<F: Flash, const N: usize> UnequalBanks<F, N> {
    pub fn new(flash: F, regions: [FixedPageRegion; 2]) -> Result<Self, ObjectError> {
        if F::WRITE_SIZE == 0
            || F::ERASE_SIZE == 0
            || 4 % F::WRITE_SIZE != 0
            || N == 0
            || N % F::WRITE_SIZE != 0
        {
            return Err(ObjectError::Denied);
        }
        for region in regions {
            let end = region.end().ok_or(ObjectError::Denied)?;
            if region.page_count() != 1
                || region.page_size() < N
                || region.base() % F::ERASE_SIZE != 0
                || region.page_size() % F::ERASE_SIZE != 0
                || region.base() % F::WRITE_SIZE != 0
                || end > flash.capacity()
                || end > u32::MAX as usize
                || !flash.erase_range_valid(region.base() as u32, end as u32)
            {
                return Err(ObjectError::Denied);
            }
        }
        let [a, b] = regions;
        if a.base() < b.end().ok_or(ObjectError::Denied)?
            && b.base() < a.end().ok_or(ObjectError::Denied)?
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self { flash, regions })
    }




    pub fn verify_erased_tail(&self, bank: usize, prefix: usize) -> Result<(), ObjectError> {
        let region = self.regions.get(bank).ok_or(ObjectError::Denied)?;
        if prefix > region.page_size() {
            return Err(ObjectError::Denied);
        }
        let start = region
            .base()
            .checked_add(prefix)
            .ok_or(ObjectError::Denied)?;
        let end = region.end().ok_or(ObjectError::Denied)?;
        let mut first = zeroize::Zeroizing::new([0u8; 64]);
        let mut second = zeroize::Zeroizing::new([0u8; 64]);
        let mut at = start;
        while at < end {
            let count = (end - at).min(first.len());
            self.flash.read(at as u32, &mut first[..count])?;
            self.flash.read(at as u32, &mut second[..count])?;
            if first[..count].iter().any(|byte| *byte != 0xff) || first[..count] != second[..count]
            {
                return Err(ObjectError::Corrupt);
            }
            at += count;
        }
        Ok(())
    }

    fn address(&self, bank: usize, offset: usize, len: usize) -> Result<u32, ObjectError> {
        let region = self.regions.get(bank).ok_or(ObjectError::Io)?;
        if offset.checked_add(len).is_none_or(|end| end > N) {
            return Err(ObjectError::Io);
        }
        let address = region.base().checked_add(offset).ok_or(ObjectError::Io)?;
        u32::try_from(address).map_err(|_| ObjectError::Io)
    }
}

impl<F: Flash, const N: usize> Banks for UnequalBanks<F, N> {
    fn read(&mut self, bank: usize, offset: usize, output: &mut [u8]) -> Result<(), ObjectError> {
        self.flash
            .read(self.address(bank, offset, output.len())?, output)
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        let region = self.regions.get(bank).ok_or(ObjectError::Io)?;
        self.flash.erase(
            region.base() as u32,
            region.end().ok_or(ObjectError::Io)? as u32,
        )
    }
    fn program(&mut self, bank: usize, offset: usize, bytes: &[u8]) -> Result<(), ObjectError> {
        if offset % F::WRITE_SIZE != 0 || bytes.len() % F::WRITE_SIZE != 0 {
            return Err(ObjectError::Io);
        }
        self.flash
            .program(self.address(bank, offset, bytes.len())?, bytes)
    }
}
