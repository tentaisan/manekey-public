
#![no_std]
use ed25519_dalek::{Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, MlDsa87, Signature, SigningKey,
    VerifyingKey,
    signature::{MultipartSigner, MultipartVerifier},
};
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub enum Algorithm {
    Ed25519,
    MlDsa65,
    MlDsa87,
}
impl Algorithm {
    pub const fn public_key_max(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidKey,
    InvalidSignature,
    BufferTooSmall,
    Backend,
}
#[derive(Default)]
pub struct Signatures;
fn seed(secret: &[u8]) -> Result<&[u8; 32], Error> {
    secret.try_into().map_err(|_| Error::InvalidKey)
}

macro_rules! ml_public {
    ($p:ty, $secret:expr, $output:expr) => {{
        let encoded = SigningKey::<$p>::from_seed(seed($secret)?.into())
            .verifying_key()
            .encode();
        $output[..encoded.len()].copy_from_slice(&encoded);
        Ok(encoded.len())
    }};
}
macro_rules! ml_sign {
    ($p:ty, $secret:expr, $message:expr, $output:expr) => {{
        let signature = SigningKey::<$p>::from_seed(seed($secret)?.into())
            .try_multipart_sign(&[$message])
            .map_err(|_| Error::Backend)?
            .encode();
        $output[..signature.len()].copy_from_slice(&signature);
        Ok(signature.len())
    }};
}
macro_rules! ml_verify {
    ($p:ty, $public:expr, $message:expr, $sig:expr) => {{
        let public: &EncodedVerifyingKey<$p> = $public.try_into().map_err(|_| Error::InvalidKey)?;
        let encoded: &EncodedSignature<$p> =
            $sig.try_into().map_err(|_| Error::InvalidSignature)?;
        let signature = Signature::<$p>::decode(encoded).ok_or(Error::InvalidSignature)?;
        VerifyingKey::<$p>::decode(public)
            .multipart_verify(&[$message], &signature)
            .map_err(|_| Error::InvalidSignature)
    }};
}

impl Signatures {
    pub fn public_key(
        &mut self,
        a: Algorithm,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        output.zeroize();
        seed(secret)?;
        if output.len() < a.public_key_max() {
            return Err(Error::BufferTooSmall);
        }
        match a {
            Algorithm::Ed25519 => {
                output[..32].copy_from_slice(
                    &EdSigningKey::from_bytes(seed(secret)?)
                        .verifying_key()
                        .to_bytes(),
                );
                Ok(32)
            }
            Algorithm::MlDsa65 => ml_public!(MlDsa65, secret, output),
            Algorithm::MlDsa87 => ml_public!(MlDsa87, secret, output),
        }
    }
    pub fn sign(
        &mut self,
        a: Algorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        output.zeroize();
        seed(secret)?;
        if output.len() < a.signature_len() {
            return Err(Error::BufferTooSmall);
        }
        match a {
            Algorithm::Ed25519 => {
                output[..64].copy_from_slice(
                    &EdSigningKey::from_bytes(seed(secret)?)
                        .sign(message)
                        .to_bytes(),
                );
                Ok(64)
            }
            Algorithm::MlDsa65 => ml_sign!(MlDsa65, secret, message, output),
            Algorithm::MlDsa87 => ml_sign!(MlDsa87, secret, message, output),
        }
    }
    pub fn verify(
        &mut self,
        a: Algorithm,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match a {
            Algorithm::Ed25519 => {
                let public =
                    EdVerifyingKey::from_bytes(public.try_into().map_err(|_| Error::InvalidKey)?)
                        .map_err(|_| Error::InvalidKey)?;
                if public.is_weak() {
                    return Err(Error::InvalidKey);
                }
                let sig = ed25519_dalek::Signature::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                public
                    .verify_strict(message, &sig)
                    .map_err(|_| Error::InvalidSignature)
            }
            Algorithm::MlDsa65 => ml_verify!(MlDsa65, public, message, signature),
            Algorithm::MlDsa87 => ml_verify!(MlDsa87, public, message, signature),
        }
    }
}
