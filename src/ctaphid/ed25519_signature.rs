
use crate::ctaphid::{
    credential::CredentialAlgorithm,
    credential_signature::{CredentialSignatureBackend, CredentialSignatureError as Error},
    entropy::EntropySource,
};
use manekey_rustcrypto_signatures::{Algorithm, Signatures};


#[derive(Default)]
pub struct Ed25519CredentialSignature(Signatures);

impl CredentialSignatureBackend for Ed25519CredentialSignature {
    fn algorithm(&self) -> CredentialAlgorithm {
        CredentialAlgorithm::Ed25519
    }
    fn create_key_material(&mut self, entropy: &mut dyn EntropySource) -> Result<[u8; 32], Error> {
        let mut seed = [0; 32];
        entropy
            .fill_entropy(&mut seed)
            .map_err(|_| Error::EntropyUnavailable)?;
        Ok(seed)
    }
    fn public_key<'a>(&mut self, key: &[u8], output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let n = self
            .0
            .public_key(Algorithm::Ed25519, key, output)
            .map_err(|_| Error::BackendFailure)?;
        Ok(&output[..n])
    }
    fn write_public_key_cose<'a>(
        &mut self,
        key: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        const PREFIX: [u8; 10] = [0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        if output.len() < 42 {
            return Err(Error::BufferTooSmall);
        }
        output[..10].copy_from_slice(&PREFIX);
        self.public_key(key, &mut output[10..42])?;
        Ok(&output[..42])
    }
    fn sign<'a>(
        &mut self,
        key: &[u8],
        message: &[&[u8]],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut buf = [0u8; 1568];
        let mut len = 0usize;
        for part in message {
            let end = len
                .checked_add(part.len())
                .filter(|n| *n <= buf.len())
                .ok_or(Error::BufferTooSmall)?;
            buf[len..end].copy_from_slice(part);
            len = end;
        }
        let n = self
            .0
            .sign(Algorithm::Ed25519, key, &buf[..len], output)
            .map_err(|_| Error::BackendFailure)?;
        Ok(&output[..n])
    }
    fn verify(&mut self, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
        let mut buf = [0u8; 1568];
        let mut len = 0usize;
        for part in message {
            let end = len
                .checked_add(part.len())
                .filter(|n| *n <= buf.len())
                .ok_or(Error::BufferTooSmall)?;
            buf[len..end].copy_from_slice(part);
            len = end;
        }
        self.0
            .verify(Algorithm::Ed25519, public, &buf[..len], signature)
            .map_err(|_| Error::VerificationFailed)
    }
}
