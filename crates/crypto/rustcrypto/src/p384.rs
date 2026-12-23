pub struct PortableP384;
use manekey::{crypto_service::CryptoError, crypto_service::entropy::EntropySource};
use p384::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{
        Signer, Verifier,
        hazmat::{PrehashSigner, PrehashVerifier},
    },
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum P384Encoding {
    Der,
    Fixed,
}

fn key(secret: &[u8]) -> Result<SigningKey, CryptoError> {
    if secret.len() != 48 {
        return Err(CryptoError::InvalidKey);
    }
    SigningKey::from_slice(secret).map_err(|_| CryptoError::InvalidKey)
}

fn encode(
    signature: Signature,
    encoding: P384Encoding,
    output: &mut [u8],
) -> Result<usize, CryptoError> {
    let fixed = signature.to_bytes();
    let der = signature.to_der();
    let bytes: &[u8] = match encoding {
        P384Encoding::Fixed => fixed.as_ref(),
        P384Encoding::Der => der.as_bytes(),
    };
    output
        .get_mut(..bytes.len())
        .ok_or(CryptoError::BufferTooSmall)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}

fn signature(bytes: &[u8], encoding: P384Encoding) -> Result<Signature, CryptoError> {
    match encoding {
        P384Encoding::Fixed => Signature::from_slice(bytes),
        P384Encoding::Der => Signature::from_der(bytes),
    }
    .map_err(|_| CryptoError::InvalidSignature)
}

fn public(bytes: &[u8]) -> Result<VerifyingKey, CryptoError> {
    if bytes.len() != 97 || bytes[0] != 4 {
        return Err(CryptoError::InvalidKey);
    }
    VerifyingKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidKey)
}

impl PortableP384 {

    pub fn generate_p384(
        &mut self,
        entropy: &mut dyn EntropySource,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if output.len() < 48 {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut candidate = Zeroizing::new([0; 48]);
        for _ in 0..128 {
            entropy
                .fill_entropy(&mut candidate[..])
                .map_err(|_| CryptoError::Entropy)?;
            if key(&candidate[..]).is_ok() {
                output[..48].copy_from_slice(&candidate[..]);
                return Ok(48);
            }
        }
        Err(CryptoError::Entropy)
    }

    pub fn public_p384(&mut self, secret: &[u8], output: &mut [u8]) -> Result<usize, CryptoError> {
        output.zeroize();
        let key = key(secret)?;
        let point = key.verifying_key().to_sec1_point(false);
        output
            .get_mut(..97)
            .ok_or(CryptoError::BufferTooSmall)?
            .copy_from_slice(point.as_bytes());
        Ok(97)
    }


    pub fn sign_p384_message(
        &mut self,
        secret: &[u8],
        message: &[u8],
        encoding: P384Encoding,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        let signature: Signature = key(secret)?
            .try_sign(message)
            .map_err(|_| CryptoError::Backend)?;
        encode(signature, encoding, output)
    }


    pub fn sign_p384_prehash(
        &mut self,
        secret: &[u8],
        digest: &[u8],
        encoding: P384Encoding,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if digest.len() != 48 {
            return Err(CryptoError::InvalidSignature);
        }
        let signature: Signature = key(secret)?
            .sign_prehash(digest)
            .map_err(|_| CryptoError::Backend)?;
        encode(signature, encoding, output)
    }

    pub fn verify_p384_message(
        &mut self,
        public_key: &[u8],
        message: &[u8],
        encoding: P384Encoding,
        bytes: &[u8],
    ) -> Result<(), CryptoError> {
        public(public_key)?
            .verify(message, &signature(bytes, encoding)?)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    pub fn verify_p384_prehash(
        &mut self,
        public_key: &[u8],
        digest: &[u8],
        encoding: P384Encoding,
        bytes: &[u8],
    ) -> Result<(), CryptoError> {
        if digest.len() != 48 {
            return Err(CryptoError::InvalidSignature);
        }
        public(public_key)?
            .verify_prehash(digest, &signature(bytes, encoding)?)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

#[cfg(feature = "piv-p384")]
impl manekey::piv::P384Operations for PortableP384 {
    fn generate(
        &self,
        entropy: &mut dyn EntropySource,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableP384.generate_p384(entropy, output)
    }
    fn public_key(&self, secret: &[u8], output: &mut [u8]) -> Result<usize, CryptoError> {
        PortableP384.public_p384(secret, output)
    }
    fn sign_prehash(
        &self,
        secret: &[u8],
        digest: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        PortableP384.sign_p384_prehash(secret, digest, P384Encoding::Der, output)
    }
    fn ecdh(&self, secret: &[u8], peer: &[u8], output: &mut [u8]) -> Result<usize, CryptoError> {
        output.zeroize();
        if output.len() < 48 {
            return Err(CryptoError::BufferTooSmall);
        }
        let secret = p384::SecretKey::from_slice(secret).map_err(|_| CryptoError::InvalidKey)?;
        let peer = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| CryptoError::InvalidKey)?;
        let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        output[..48].copy_from_slice(shared.raw_secret_bytes().as_ref());
        Ok(48)
    }
}
