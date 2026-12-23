use crate::HostSignatures;
use manekey::{crypto_service::CryptoError, crypto_service::entropy::EntropySource};
pub use manekey_rustcrypto::P384Encoding;
use manekey_rustcrypto::PortableP384;



impl HostSignatures {
    pub fn generate_p384(
        &mut self,
        e: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableP384.generate_p384(e, out)
    }
    pub fn public_p384(&mut self, secret: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        PortableP384.public_p384(secret, out)
    }
    pub fn sign_p384_message(
        &mut self,
        secret: &[u8],
        message: &[u8],
        encoding: P384Encoding,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableP384.sign_p384_message(secret, message, encoding, out)
    }
    pub fn sign_p384_prehash(
        &mut self,
        secret: &[u8],
        digest: &[u8],
        encoding: P384Encoding,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableP384.sign_p384_prehash(secret, digest, encoding, out)
    }
    pub fn verify_p384_message(
        &mut self,
        public: &[u8],
        message: &[u8],
        encoding: P384Encoding,
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        PortableP384.verify_p384_message(public, message, encoding, signature)
    }
    pub fn verify_p384_prehash(
        &mut self,
        public: &[u8],
        digest: &[u8],
        encoding: P384Encoding,
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        PortableP384.verify_p384_prehash(public, digest, encoding, signature)
    }
}
