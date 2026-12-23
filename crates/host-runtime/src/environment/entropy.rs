
use manekey::crypto_service::entropy::{EntropyError, EntropySource};

pub struct OsEntropy;
impl EntropySource for OsEntropy {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        openssl::rand::rand_bytes(output).map_err(|_| EntropyError::Unavailable)
    }
}
