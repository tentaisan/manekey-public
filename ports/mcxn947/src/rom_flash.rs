
use manekey::application::ObjectError;

use crate::media::{InternalFlash, Media};

unsafe extern "C" {
    fn manekey_mcxn947_flash_init() -> bool;
    fn manekey_mcxn947_flash_read(address: u32, output: *mut u8, length: u32) -> bool;
    fn manekey_mcxn947_flash_erase(address: u32) -> bool;
    fn manekey_mcxn947_flash_program(address: u32, data: *const u8, length: u32) -> bool;
}


#[derive(Clone, Copy)]
pub struct RomFlash(core::marker::PhantomData<*mut ()>);

impl RomFlash {




    pub unsafe fn initialize() -> Result<Media<Self>, ObjectError> {
        if !unsafe { manekey_mcxn947_flash_init() } {
            return Err(ObjectError::Io);
        }
        Ok(Media(Self(core::marker::PhantomData)))
    }
}

fn status(success: bool) -> Result<(), ObjectError> {
    if success {
        Ok(())
    } else {
        Err(ObjectError::Io)
    }
}

impl InternalFlash for RomFlash {
    fn read(&self, address: u32, output: &mut [u8]) -> Result<(), ObjectError> {
        let length = u32::try_from(output.len()).map_err(|_| ObjectError::Denied)?;
        status(unsafe { manekey_mcxn947_flash_read(address, output.as_mut_ptr(), length) })
    }

    fn erase_sector(&self, address: u32) -> Result<(), ObjectError> {
        status(unsafe { manekey_mcxn947_flash_erase(address) })
    }

    fn program(&self, address: u32, data: &[u8]) -> Result<(), ObjectError> {
        let length = u32::try_from(data.len()).map_err(|_| ObjectError::Denied)?;
        status(unsafe { manekey_mcxn947_flash_program(address, data.as_ptr(), length) })
    }
}
