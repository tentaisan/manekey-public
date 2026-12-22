
use crate::platform::rp::storage::{riscv_flash_erase, riscv_flash_program, riscv_flash_read};
use manekey::application::ObjectError;
use manekey_platform_support::object_media::{Flash, page_program::WordFlash};

const FIRST_MEDIA: usize = super::flash_layout::ATECC_ROOT.base();
const CAPACITY: usize = super::flash_layout::FLASH_SIZE;

#[derive(Clone)]
pub struct RomFlash {
    _private: (),
}

pub type ObjectFlash = WordFlash<RomFlash, 256>;





#[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
pub unsafe fn single_hart() -> Result<ObjectFlash, ObjectError> {
    WordFlash::new_reprogrammable(RomFlash { _private: () })
}




#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
pub unsafe fn guarded_core1() -> Result<
    manekey_platform_support::guarded_storage::GuardedFlash<
        ObjectFlash,
        super::riscv_dual_core::Core0MutationGuard,
    >,
    ObjectError,
> {
    let flash = WordFlash::new_reprogrammable(RomFlash { _private: () })?;
    Ok(unsafe { super::riscv_dual_core::core1_guarded_flash(flash) })
}

fn bounds(offset: u32, length: usize) -> Result<(), ObjectError> {
    if (offset as usize) < FIRST_MEDIA
        || (offset as usize)
            .checked_add(length)
            .is_none_or(|end| end > CAPACITY)
    {
        return Err(ObjectError::Io);
    }
    Ok(())
}

impl Flash for RomFlash {
    const WRITE_SIZE: usize = 256;
    const ERASE_SIZE: usize = 4096;

    fn capacity(&self) -> usize {
        CAPACITY
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        bounds(offset, out.len())?;
        riscv_flash_read(offset as usize, out).map_err(|_| ObjectError::Io)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        let length = end.checked_sub(start).ok_or(ObjectError::Io)? as usize;
        bounds(start, length)?;
        if length == 0 {
            return Err(ObjectError::Io);
        }
        riscv_flash_erase(start as usize, length).map_err(|_| ObjectError::Io)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        bounds(offset, data.len())?;
        let address = data.as_ptr() as usize;
        if data.len() != Self::WRITE_SIZE
            || address < 0x20000000
            || address
                .checked_add(data.len())
                .is_none_or(|end| end > 0x20082000)
        {
            return Err(ObjectError::Io);
        }
        riscv_flash_program(offset as usize, data).map_err(|_| ObjectError::Io)
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Unsupported)
    }
}
