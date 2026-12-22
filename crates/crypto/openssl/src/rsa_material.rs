use manekey::crypto_service::CryptoError;
use openssl::{
    pkey::{PKey, Private},
    rsa::Rsa,
};

pub fn generate(bits: u32) -> Result<PKey<Private>, CryptoError> {
    if !matches!(bits, 2048 | 3072) {
        return Err(CryptoError::Unsupported);
    }
    // OpenSSL uses its OS-backed CSPRNG, never deterministic caller-seed RSA generation.
    PKey::from_rsa(Rsa::generate(bits).map_err(|_| CryptoError::Backend)?)
        .map_err(|_| CryptoError::Backend)
}

pub fn private(bits: u32, bytes: &[u8]) -> Result<PKey<Private>, CryptoError> {
    if !matches!(bits, 2048 | 3072) {
        return Err(CryptoError::Unsupported);
    }
    if bytes.len() > 8192 {
        return Err(CryptoError::InvalidKey);
    }
    let key = PKey::private_key_from_pkcs8(bytes).map_err(|_| CryptoError::InvalidKey)?;
    let rsa = key.rsa().map_err(|_| CryptoError::InvalidKey)?;
    if rsa.n().num_bits() != bits as i32
        || rsa.e().to_vec() != [1, 0, 1]
        || !rsa.check_key().map_err(|_| CryptoError::InvalidKey)?
    {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}
