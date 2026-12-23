

use super::CryptoError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KemAlgorithm {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl KemAlgorithm {
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }
}


pub trait KeyEstablishmentBackend {
    fn x25519_public(&self, private: &[u8; 32]) -> Result<[u8; 32], CryptoError>;
    fn x25519_shared(&self, private: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32], CryptoError>;
    fn kem_public(
        &self,
        algorithm: KemAlgorithm,
        seed: &[u8; 64],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn kem_encapsulate(
        &self,
        algorithm: KemAlgorithm,
        public: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<[u8; 32], CryptoError>;
    fn kem_decapsulate(
        &self,
        algorithm: KemAlgorithm,
        seed: &[u8; 64],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], CryptoError>;
}


pub trait AeadBackend {

    fn supports_aes256_gcm(&self) -> bool {
        false
    }
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;

    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
}
