use manekey::crypto_service::{CryptoError, SignatureAlgorithm};
use openssl::{
    hash::MessageDigest,
    rsa::Padding,
    sign::{RsaPssSaltlen, Signer, Verifier},
};
use zeroize::Zeroize;

use crate::{
    OpenSslRsa,
    signature::{bits, private, public},
};

impl OpenSslRsa {


    pub fn sign_pss256(
        &mut self,
        algorithm: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        bits(algorithm)?;
        if output.len() < algorithm.signature_len() {
            return Err(CryptoError::BufferTooSmall);
        }
        let key = private(algorithm, secret)?;
        let mut signer =
            Signer::new(MessageDigest::sha256(), &key).map_err(|_| CryptoError::Backend)?;
        signer
            .set_rsa_padding(Padding::PKCS1_PSS)
            .map_err(|_| CryptoError::Backend)?;
        signer
            .set_rsa_mgf1_md(MessageDigest::sha256())
            .map_err(|_| CryptoError::Backend)?;
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))
            .map_err(|_| CryptoError::Backend)?;
        signer.update(message).map_err(|_| CryptoError::Backend)?;
        match signer.sign(output) {
            Ok(len) if len == algorithm.signature_len() => Ok(len),
            _ => {
                output.zeroize();
                Err(CryptoError::Backend)
            }
        }
    }


    pub fn verify_pss256(
        &mut self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        bits(algorithm)?;
        if signature.len() != algorithm.signature_len() {
            return Err(CryptoError::InvalidSignature);
        }
        let key = public(algorithm, public_key)?;
        let mut verifier =
            Verifier::new(MessageDigest::sha256(), &key).map_err(|_| CryptoError::Backend)?;
        verifier
            .set_rsa_padding(Padding::PKCS1_PSS)
            .map_err(|_| CryptoError::Backend)?;
        verifier
            .set_rsa_mgf1_md(MessageDigest::sha256())
            .map_err(|_| CryptoError::Backend)?;
        verifier
            .set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))
            .map_err(|_| CryptoError::Backend)?;
        verifier.update(message).map_err(|_| CryptoError::Backend)?;
        if verifier
            .verify(signature)
            .map_err(|_| CryptoError::InvalidSignature)?
        {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}
