

use chacha20::{
    ChaCha20Rng,
    rand_core::{SeedableRng, TryRng},
};
use core::cell::RefCell;
use manekey::{
    crypto_service::entropy::EntropySource,
    crypto_service::{CryptoError, SignatureAlgorithm, SignatureBackend, SignatureCapabilities},
    encoding::cbor,
};
use rsa::{
    BigUint, Pkcs1v15Encrypt, Pkcs1v15Sign, Pss, RsaPrivateKey, RsaPublicKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub struct ExperimentalRsa<E> {
    entropy: RefCell<E>,
}

struct Rng(ChaCha20Rng);
impl rsa::rand_core::CryptoRng for Rng {}
impl rsa::rand_core::RngCore for Rng {
    fn next_u32(&mut self) -> u32 {
        self.0.try_next_u32().unwrap()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.try_next_u64().unwrap()
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.0.try_fill_bytes(out).unwrap()
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}
fn random(e: &mut dyn EntropySource) -> Result<Rng, CryptoError> {
    fn erased<T: zeroize::ZeroizeOnDrop>() {}
    erased::<ChaCha20Rng>();
    let mut seed = Zeroizing::new([0; 32]);
    e.fill_entropy(&mut seed[..])
        .map_err(|_| CryptoError::Entropy)?;
    Ok(Rng(ChaCha20Rng::from_seed(*seed)))
}
fn bits(a: SignatureAlgorithm) -> Result<usize, CryptoError> {
    match a {
        SignatureAlgorithm::Rs2562048 => Ok(2048),
        SignatureAlgorithm::Rs2563072 => Ok(3072),
        _ => Err(CryptoError::Unsupported),
    }
}
fn private(a: SignatureAlgorithm, der: &[u8]) -> Result<RsaPrivateKey, CryptoError> {
    if der.len() > 8192 {
        return Err(CryptoError::InvalidKey);
    }
    let key = RsaPrivateKey::from_pkcs8_der(der).map_err(|_| CryptoError::InvalidKey)?;
    if key.n().bits() != bits(a)? || key.e() != &BigUint::from(65537u32) {
        return Err(CryptoError::InvalidKey);
    }
    key.validate().map_err(|_| CryptoError::InvalidKey)?;
    Ok(key)
}
fn public(a: SignatureAlgorithm, der: &[u8]) -> Result<RsaPublicKey, CryptoError> {
    if der.len() > 512 {
        return Err(CryptoError::InvalidKey);
    }
    let key = RsaPublicKey::from_public_key_der(der).map_err(|_| CryptoError::InvalidKey)?;
    if key.n().bits() != bits(a)? || key.e() != &BigUint::from(65537u32) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}
fn copy(bytes: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
    out.get_mut(..bytes.len())
        .ok_or(CryptoError::BufferTooSmall)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}
impl<E> ExperimentalRsa<E> {
    pub const fn new(entropy: E) -> Self {
        Self {
            entropy: RefCell::new(entropy),
        }
    }
}
impl<E: EntropySource> ExperimentalRsa<E> {
    fn rng(&self) -> Result<Rng, CryptoError> {
        random(
            &mut *self
                .entropy
                .try_borrow_mut()
                .map_err(|_| CryptoError::Busy)?,
        )
    }
    pub fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let key = private(a, secret)?;
        if out.len() < key.size() {
            return Err(CryptoError::BufferTooSmall);
        }
        let signature = Zeroizing::new(
            key.sign_with_rng(
                &mut self.rng()?,
                Pss::new_blinded_with_salt::<Sha256>(32),
                &Sha256::digest(message),
            )
            .map_err(|_| CryptoError::Backend)?,
        );
        copy(&signature, out)
    }

    pub fn private_block(
        &self,
        a: SignatureAlgorithm,
        secret: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let key = private(a, secret)?;
        if input.len() != key.size() {
            return Err(CryptoError::InvalidSignature);
        }
        if out.len() < key.size() {
            return Err(CryptoError::BufferTooSmall);
        }
        let value = Zeroizing::new(
            rsa::hazmat::rsa_decrypt_and_check(
                &key,
                Some(&mut self.rng()?),
                &BigUint::from_bytes_be(input),
            )
            .map_err(|_| CryptoError::InvalidSignature)?,
        );
        let bytes = Zeroizing::new(value.to_bytes_be());
        out[key.size() - bytes.len()..key.size()].copy_from_slice(&bytes);
        Ok(key.size())
    }
    pub fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        secret: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        if input.is_empty() || input.len() > 102 {
            return Err(CryptoError::InvalidSignature);
        }
        let key = private(a, secret)?;
        if out.len() < key.size() {
            return Err(CryptoError::BufferTooSmall);
        }
        let signature = Zeroizing::new(
            key.sign_with_rng(&mut self.rng()?, Pkcs1v15Sign::new_unprefixed(), input)
                .map_err(|_| CryptoError::Backend)?,
        );
        copy(&signature, out)
    }
    pub fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        secret: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let key = private(a, secret)?;
        if input.len() != key.size() {
            return Err(CryptoError::InvalidSignature);
        }
        let plaintext = Zeroizing::new(
            key.decrypt_blinded(&mut self.rng()?, Pkcs1v15Encrypt, input)
                .map_err(|_| CryptoError::InvalidSignature)?,
        );
        copy(&plaintext, out)
    }
}
impl<E: EntropySource> SignatureBackend for ExperimentalRsa<E> {
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        bits(a).is_ok()
    }
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        self.supports(a)
            .then_some(SignatureCapabilities::software_message(a))
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let size = bits(a)?;
        if out.len() < (if size == 2048 { 1240 } else { 1810 }) {
            return Err(CryptoError::BufferTooSmall);
        }
        let key =
            RsaPrivateKey::new(&mut random(entropy)?, size).map_err(|_| CryptoError::Backend)?;
        let der = key.to_pkcs8_der().map_err(|_| CryptoError::Backend)?;
        copy(der.as_bytes(), out)
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let der = RsaPublicKey::from(private(a, secret)?)
            .to_public_key_der()
            .map_err(|_| CryptoError::Backend)?;
        copy(der.as_bytes(), out)
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let key = private(a, secret)?;
        if out.len() < key.size() {
            return Err(CryptoError::BufferTooSmall);
        }
        let signature = Zeroizing::new(
            key.sign_with_rng(
                &mut self.rng()?,
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
            )
            .map_err(|_| CryptoError::Backend)?,
        );
        copy(&signature, out)
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        public(a, key)?
            .verify(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            )
            .map_err(|_| CryptoError::InvalidSignature)
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let key = public(a, key)?;
        let n = key.n().to_bytes_be();
        let e = key.e().to_bytes_be();
        let mut w = cbor::Writer::new(out);
        let result = (|| {
            w.write_map_len(4)?;
            w.write_uint(1)?;
            w.write_uint(3)?;
            w.write_uint(3)?;
            w.write_negint(-257)?;
            w.write_negint(-1)?;
            w.write_bytes(&n)?;
            w.write_negint(-2)?;
            w.write_bytes(&e)
        })();
        if result.is_none() {
            drop(w);
            out.zeroize();
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(w.finish().len())
    }
}

impl<E: EntropySource> manekey::crypto_service::rsa::RsaPrivateOperations for ExperimentalRsa<E> {
    fn private_block(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.private_block(a, key, input, out)
    }
    fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.sign_digest_info(a, key, input, out)
    }
    fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.decrypt_pkcs1v15(a, key, input, out)
    }
    fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.sign_pss256(a, key, input, out)
    }
    fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let value = Zeroizing::new(private(a, key)?.n().to_bytes_be());
        copy(&value, out)
    }
}
