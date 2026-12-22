
use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aes256Error {
    HardwareUnavailable,
}





/// Raw AES blocks; adapters own exclusion and callers discard modified output after errors.
pub trait Aes256BlockBackend {
    fn encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error>;

    fn decrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error>;
}


#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareAes256Block;

impl Aes256BlockBackend for SoftwareAes256Block {
    fn encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        cbc::Encryptor::<Aes256>::new_from_slices(key, &[0; 16])
            .map_err(|_| Aes256Error::HardwareUnavailable)?
            .encrypt_padded::<NoPadding>(block, 16)
            .map_err(|_| Aes256Error::HardwareUnavailable)?;
        Ok(())
    }

    fn decrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        cbc::Decryptor::<Aes256>::new_from_slices(key, &[0; 16])
            .map_err(|_| Aes256Error::HardwareUnavailable)?
            .decrypt_padded::<NoPadding>(block)
            .map_err(|_| Aes256Error::HardwareUnavailable)?;
        Ok(())
    }
}
