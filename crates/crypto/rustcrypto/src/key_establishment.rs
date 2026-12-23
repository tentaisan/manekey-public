use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use manekey::crypto_service::{
    CryptoError,
    key_establishment::{AeadBackend, KemAlgorithm, KeyEstablishmentBackend},
};
use zeroize::Zeroize;

pub struct PortableKeyEstablishment<E> {
    entropy: core::cell::RefCell<E>,
}
impl<E> PortableKeyEstablishment<E> {
    pub const fn new(entropy: E) -> Self {
        Self {
            entropy: core::cell::RefCell::new(entropy),
        }
    }
}






































impl<E> AeadBackend for PortableKeyEstablishment<E> {
    fn supports_aes256_gcm(&self) -> bool {
        true
    }
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        let len = plaintext
            .len()
            .checked_add(16)
            .ok_or(CryptoError::BufferTooSmall)?;
        if output.len() < len {
            return Err(CryptoError::BufferTooSmall);
        }
        output[..plaintext.len()].copy_from_slice(plaintext);
        match Aes256Gcm::new(key.into()).encrypt_in_place_detached(
            nonce.into(),
            aad,
            &mut output[..plaintext.len()],
        ) {
            Ok(tag) => {
                output[plaintext.len()..len].copy_from_slice(&tag);
                Ok(len)
            }
            Err(_) => {
                output.zeroize();
                Err(CryptoError::Backend)
            }
        }
    }

    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        let len = ciphertext
            .len()
            .checked_sub(16)
            .ok_or(CryptoError::InvalidKey)?;
        if output.len() < len {
            return Err(CryptoError::BufferTooSmall);
        }
        output[..len].copy_from_slice(&ciphertext[..len]);
        if Aes256Gcm::new(key.into())
            .decrypt_in_place_detached(
                nonce.into(),
                aad,
                &mut output[..len],
                ciphertext[len..].into(),
            )
            .is_err()
        {
            output.zeroize();
            return Err(CryptoError::InvalidKey);
        }
        Ok(len)
    }
}

impl<E: manekey::crypto_service::entropy::EntropySource> KeyEstablishmentBackend
    for PortableKeyEstablishment<E>
{
    fn x25519_public(&self, private: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        Ok(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes())
    }
    fn x25519_shared(&self, private: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        let shared = x25519_dalek::StaticSecret::from(*private)
            .diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(shared.to_bytes())
    }
    fn kem_public(
        &self,
        algorithm: KemAlgorithm,
        seed: &[u8; 64],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if output.len() < algorithm.public_key_len() {
            return Err(CryptoError::BufferTooSmall);
        }
        macro_rules! public {
            ($p:ty) => {{
                use ml_kem::KeyExport;
                let key = ml_kem::DecapsulationKey::<$p>::from_seed((*seed).into());
                let bytes = key.encapsulation_key().to_bytes();
                output[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }};
        }
        match algorithm {
            KemAlgorithm::MlKem512 => public!(ml_kem::MlKem512),
            KemAlgorithm::MlKem768 => public!(ml_kem::MlKem768),
            KemAlgorithm::MlKem1024 => public!(ml_kem::MlKem1024),
        }
    }
    fn kem_encapsulate(
        &self,
        algorithm: KemAlgorithm,
        public: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<[u8; 32], CryptoError> {
        ciphertext.zeroize();
        if public.len() != algorithm.public_key_len() {
            return Err(CryptoError::InvalidKey);
        }
        if ciphertext.len() < algorithm.ciphertext_len() {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut randomness = zeroize::Zeroizing::new([0u8; 32]);
        self.entropy
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?
            .fill_entropy(randomness.as_mut())
            .map_err(|_| CryptoError::Entropy)?;
        macro_rules! encapsulate {
            ($p:ty) => {{
                let key = ml_kem::EncapsulationKey::<$p>::new(
                    public.try_into().map_err(|_| CryptoError::InvalidKey)?,
                )
                .map_err(|_| CryptoError::InvalidKey)?;
                let randomness_array: &ml_kem::B32 = randomness
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::Backend)?;
                let (ct, mut shared) = key.encapsulate_deterministic(randomness_array);
                ciphertext[..ct.len()].copy_from_slice(&ct);
                let result = shared
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::Backend);
                shared.zeroize();
                result
            }};
        }
        match algorithm {
            KemAlgorithm::MlKem512 => encapsulate!(ml_kem::MlKem512),
            KemAlgorithm::MlKem768 => encapsulate!(ml_kem::MlKem768),
            KemAlgorithm::MlKem1024 => encapsulate!(ml_kem::MlKem1024),
        }
    }
    fn kem_decapsulate(
        &self,
        algorithm: KemAlgorithm,
        seed: &[u8; 64],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        if ciphertext.len() != algorithm.ciphertext_len() {
            return Err(CryptoError::InvalidKey);
        }
        macro_rules! decapsulate {
            ($p:ty) => {{
                use ml_kem::Decapsulate;
                let key = ml_kem::DecapsulationKey::<$p>::from_seed((*seed).into());
                let mut shared =
                    key.decapsulate(ciphertext.try_into().map_err(|_| CryptoError::InvalidKey)?);
                let result = shared
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::Backend);
                shared.zeroize();
                result
            }};
        }
        match algorithm {
            KemAlgorithm::MlKem512 => decapsulate!(ml_kem::MlKem512),
            KemAlgorithm::MlKem768 => decapsulate!(ml_kem::MlKem768),
            KemAlgorithm::MlKem1024 => decapsulate!(ml_kem::MlKem1024),
        }
    }
}
