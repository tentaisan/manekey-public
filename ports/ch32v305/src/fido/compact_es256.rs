use manekey::ctaphid::crypto::{Es256Backend, Es256Error, SoftwareEs256, encode_es256_der};
use p256::{NistP256, SecretKey, ecdsa::Signature};
use sha2::{Digest, Sha256};

pub struct FidoEs256;

impl Es256Backend for FidoEs256 {
    fn public_key_xy(
        &mut self,
        private_key: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), Es256Error> {
        SoftwareEs256.public_key_xy(private_key)
    }

    fn sign_der<'a>(
        &mut self,
        private_key: &[u8; 32],
        message: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        encode_es256_der(&sign(private_key, message)?, output)
    }

    fn sign_webauthn_der<'a>(
        &mut self,
        private_key: &[u8; 32],
        auth_data: &[u8],
        client_data_hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        let signed_len = auth_data.len() + client_data_hash.len();
        if output.len() < signed_len {
            return Err(Es256Error::BufferTooSmall);
        }
        output[..auth_data.len()].copy_from_slice(auth_data);
        output[auth_data.len()..signed_len].copy_from_slice(client_data_hash);
        let signature = sign(private_key, &output[..signed_len])?;
        encode_es256_der(&signature, output)
    }
}

#[inline(never)]
fn sign(private_key: &[u8; 32], message: &[u8]) -> Result<Signature, Es256Error> {
    let key = SecretKey::from_slice(private_key).map_err(|_| Es256Error::InvalidPrivateKey)?;
    let digest = Sha256::digest(message);
    let scalar = key.to_nonzero_scalar();


    Ok(ecdsa::hazmat::sign_prehashed_rfc6979::<NistP256, Sha256>(&scalar, &digest, &[]).0)
}
