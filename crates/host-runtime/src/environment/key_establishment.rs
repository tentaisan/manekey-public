use crate::OsEntropy;
use manekey::crypto_service::{
    CryptoError,
    key_establishment::{AeadBackend, KemAlgorithm, KeyEstablishmentBackend},
};
use manekey_rustcrypto::PortableKeyEstablishment;

pub struct HostKeyEstablishment;
impl AeadBackend for HostKeyEstablishment {
    fn supports_aes256_gcm(&self) -> bool {
        true
    }
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).seal(key, nonce, aad, plain, out)
    }
    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        cipher: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).open(key, nonce, aad, cipher, out)
    }
}
impl KeyEstablishmentBackend for HostKeyEstablishment {
    fn x25519_public(&self, secret: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).x25519_public(secret)
    }
    fn x25519_shared(&self, secret: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).x25519_shared(secret, peer)
    }
    fn kem_public(
        &self,
        a: KemAlgorithm,
        seed: &[u8; 64],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).kem_public(a, seed, out)
    }
    fn kem_encapsulate(
        &self,
        a: KemAlgorithm,
        public: &[u8],
        out: &mut [u8],
    ) -> Result<[u8; 32], CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).kem_encapsulate(a, public, out)
    }
    fn kem_decapsulate(
        &self,
        a: KemAlgorithm,
        seed: &[u8; 64],
        cipher: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        PortableKeyEstablishment::new(OsEntropy).kem_decapsulate(a, seed, cipher)
    }
}
