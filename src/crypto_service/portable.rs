
use super::{CryptoError, SignatureAlgorithm, SignatureBackend};
use crate::crypto_service::entropy::EntropySource;
use manekey_rustcrypto_signatures::{Algorithm, Error, Signatures};
use zeroize::Zeroize;

#[derive(Default)]
pub struct PortableSignatures;
fn algorithm(a: SignatureAlgorithm) -> Result<Algorithm, CryptoError> {
    match a {
        SignatureAlgorithm::Ed25519 => Ok(Algorithm::Ed25519),
        SignatureAlgorithm::MlDsa65 => Ok(Algorithm::MlDsa65),
        SignatureAlgorithm::MlDsa87 => Ok(Algorithm::MlDsa87),
        _ => Err(CryptoError::Unsupported),
    }
}
fn error(e: Error) -> CryptoError {
    match e {
        Error::InvalidKey => CryptoError::InvalidKey,
        Error::InvalidSignature => CryptoError::InvalidSignature,
        Error::BufferTooSmall => CryptoError::BufferTooSmall,
        Error::Backend => CryptoError::Backend,
    }
}
impl SignatureBackend for PortableSignatures {
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<super::SignatureCapabilities> {
        self.supports(a)
            .then_some(super::SignatureCapabilities::software_message(a))
    }
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        algorithm(a).is_ok()
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        e: &mut dyn EntropySource,
        secret: &mut [u8],
    ) -> Result<usize, CryptoError> {
        secret.zeroize();
        algorithm(a)?;
        let output = secret.get_mut(..32).ok_or(CryptoError::BufferTooSmall)?;
        if e.fill_entropy(output).is_err() {
            output.zeroize();
            return Err(CryptoError::Entropy);
        }
        Ok(32)
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        Signatures
            .public_key(algorithm(a)?, secret, output)
            .map_err(error)
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        Signatures
            .sign(algorithm(a)?, secret, message, output)
            .map_err(error)
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        Signatures
            .verify(algorithm(a)?, public, message, signature)
            .map_err(error)
    }
}
