use esp_hal::{aes::Aes, peripherals::AES};
use manekey::ctaphid::crypto::{Aes256BlockBackend, Aes256Error};

#[path = "sha.rs"]
mod sha_backend;
pub use sha_backend::*;
#[path = "aes_known_answer.rs"]
mod aes_known_answer;
pub use aes_known_answer::verify_aes256_accelerator;


pub struct EspAes256<'d> {
    aes: Aes<'d>,
}













































impl<'d> EspAes256<'d> {
    pub fn new(aes: AES<'d>) -> Self {
        Self { aes: Aes::new(aes) }
    }
}

impl<'d> From<AES<'d>> for EspAes256<'d> {
    fn from(aes: AES<'d>) -> Self {
        Self::new(aes)
    }
}

impl Aes256BlockBackend for EspAes256<'_> {
    fn encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        self.aes.encrypt(block, *key);
        Ok(())
    }

    fn decrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        self.aes.decrypt(block, *key);
        Ok(())
    }
}



#[cfg(feature = "ap-shared-hw-aes-base")]
mod shared_aes {
    use super::*;
    use core::cell::RefCell;
    use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};

    static AES: Mutex<CriticalSectionRawMutex, RefCell<Option<EspAes256<'static>>>> =
        Mutex::new(RefCell::new(None));

    #[derive(Clone, Copy)]
    pub struct SharedEspAes;

    pub static PIV_ADMIN_AES: SharedEspAes = SharedEspAes;

    pub fn initialize(aes: AES<'static>) -> SharedEspAes {
        let mut backend = EspAes256::new(aes);
        verify_aes256_accelerator(&mut backend);
        AES.lock(|cell| {
            let mut state = cell.borrow_mut();
            assert!(state.is_none(), "shared AES already initialized");
            *state = Some(backend);
        });
        SharedEspAes
    }

    impl Aes256BlockBackend for SharedEspAes {
        fn encrypt_block(
            &mut self,
            key: &[u8; 32],
            block: &mut [u8; 16],
        ) -> Result<(), Aes256Error> {
            AES.lock(|cell| {
                cell.try_borrow_mut()
                    .map_err(|_| Aes256Error::HardwareUnavailable)?
                    .as_mut()
                    .ok_or(Aes256Error::HardwareUnavailable)?
                    .encrypt_block(key, block)
            })
        }
        fn decrypt_block(
            &mut self,
            key: &[u8; 32],
            block: &mut [u8; 16],
        ) -> Result<(), Aes256Error> {
            AES.lock(|cell| {
                cell.try_borrow_mut()
                    .map_err(|_| Aes256Error::HardwareUnavailable)?
                    .as_mut()
                    .ok_or(Aes256Error::HardwareUnavailable)?
                    .decrypt_block(key, block)
            })
        }
    }

    impl manekey::piv::p256_backend::SharedAdminAes for SharedEspAes {
        fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
            let mut handle = *self;
            Aes256BlockBackend::encrypt_block(&mut handle, key, block)
        }
    }
}

#[cfg(feature = "ap-shared-hw-aes-base")]
pub use shared_aes::{PIV_ADMIN_AES, SharedEspAes, initialize as initialize_shared_aes};

#[cfg(any(feature = "ap-rsa-hw-base", feature = "pmp-ap-rsa-hw"))]
#[path = "crypto/experimental_rsa_modexp.rs"]
mod experimental_rsa_modexp;
#[cfg(any(feature = "ap-rsa-hw-base", feature = "pmp-ap-rsa-hw"))]
pub use experimental_rsa_modexp::initialize as initialize_rsa_modexp;
