

use hkdf::Hkdf;
use sha2::Sha256;

use super::CryptoError;


pub fn hkdf_sha256(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), CryptoError> {
    output.fill(0);
    Hkdf::<Sha256>::new(Some(salt), input_key_material)
        .expand(info, output)
        .map_err(|_| CryptoError::BufferTooSmall)
}
