
use manekey::{
    crypto_service::entropy::EntropySource,
    crypto_service::{CryptoError, SignatureAlgorithm, SignatureBackend, SignatureCapabilities},
};
use manekey_openssl_crypto::OpenSslRsa;
use manekey_rustcrypto::PortableSignatures;

#[derive(Default)]
pub struct HostSignatures;

fn rsa(a: SignatureAlgorithm) -> bool {
    matches!(
        a,
        SignatureAlgorithm::Rs2562048 | SignatureAlgorithm::Rs2563072
    )
}
impl SignatureBackend for HostSignatures {
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        if rsa(a) {
            OpenSslRsa.capabilities(a)
        } else {
            PortableSignatures.capabilities(a)
        }
    }
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        OpenSslRsa.supports(a) || PortableSignatures.supports(a)
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        secret: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if rsa(a) {
            OpenSslRsa.generate_key(a, entropy, secret)
        } else {
            PortableSignatures.generate_key(a, entropy, secret)
        }
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if rsa(a) {
            OpenSslRsa.public_key(a, secret, output)
        } else {
            PortableSignatures.public_key(a, secret, output)
        }
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if rsa(a) {
            OpenSslRsa.sign(a, secret, message, output)
        } else {
            PortableSignatures.sign(a, secret, message, output)
        }
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if rsa(a) {
            OpenSslRsa.verify(a, public, message, signature)
        } else {
            PortableSignatures.verify(a, public, message, signature)
        }
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if rsa(a) {
            OpenSslRsa.public_key_cose(a, public, output)
        } else {
            PortableSignatures.public_key_cose(a, public, output)
        }
    }
}
impl HostSignatures {
    pub fn sign_pss256(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        OpenSslRsa.sign_pss256(a, secret, message, output)
    }
    pub fn verify_pss256(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        OpenSslRsa.verify_pss256(a, public, message, signature)
    }
}
