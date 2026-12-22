

use super::{
    CryptoError,
    key_establishment::{AeadBackend, KemAlgorithm, KeyEstablishmentBackend},
    nonce::NonceStore,
};
use crate::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind},
    authorization::{AuthorizationGrant, AuthorizationSession, Operation},
    crypto_service::entropy::EntropySource,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const LENGTH: usize = 104;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeAlgorithm {
    X25519,
    Aes256Gcm,
    MlKem(KemAlgorithm),
}

impl ExchangeAlgorithm {
    const fn tag(self) -> u8 {
        match self {
            Self::X25519 => 1,
            Self::Aes256Gcm => 2,
            Self::MlKem(KemAlgorithm::MlKem512) => 3,
            Self::MlKem(KemAlgorithm::MlKem768) => 4,
            Self::MlKem(KemAlgorithm::MlKem1024) => 5,
        }
    }
    fn decode(tag: u8) -> Result<Self, CryptoError> {
        match tag {
            1 => Ok(Self::X25519),
            2 => Ok(Self::Aes256Gcm),
            3 => Ok(Self::MlKem(KemAlgorithm::MlKem512)),
            4 => Ok(Self::MlKem(KemAlgorithm::MlKem768)),
            5 => Ok(Self::MlKem(KemAlgorithm::MlKem1024)),
            _ => Err(CryptoError::Corrupt),
        }
    }
}

fn error(error: ObjectError) -> CryptoError {
    match error {
        ObjectError::Missing => CryptoError::Missing,
        ObjectError::Denied => CryptoError::Denied,
        ObjectError::Expired => CryptoError::Expired,
        ObjectError::Full => CryptoError::Full,
        ObjectError::BufferTooSmall => CryptoError::BufferTooSmall,
        ObjectError::Corrupt => CryptoError::Corrupt,
        ObjectError::Io => CryptoError::Io,
        ObjectError::Unsupported => CryptoError::Unsupported,
    }
}


pub struct ExchangeAssets<'a, S, C> {
    store: &'a mut S,
    crypto: &'a C,
    owner: ApplicationId,
}

impl<'a, S: ObjectBackend, C: KeyEstablishmentBackend + AeadBackend> ExchangeAssets<'a, S, C> {
    pub fn new(store: &'a mut S, crypto: &'a C, owner: ApplicationId) -> Self {
        Self {
            store,
            crypto,
            owner,
        }
    }
    fn authorize(
        &self,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        operation: Operation,
        object: ObjectId,
        now: u64,
    ) -> Result<(), CryptoError> {
        let scope = session.current().ok_or(CryptoError::Denied)?;
        crate::authorization::consume_grant(grant, scope, self.owner, operation, Some(object), now)
            .map_err(|_| CryptoError::Denied)
    }
    fn blank(&mut self, object: ObjectId) -> Result<(), CryptoError> {
        match self.store.kind(self.owner, object) {
            Err(ObjectError::Missing) => Ok(()),
            Err(e) => Err(error(e)),
            Ok(_) => Err(CryptoError::Denied),
        }
    }
    fn record(
        &mut self,
        object: ObjectId,
        reference: &[u8; 32],
    ) -> Result<Zeroizing<[u8; LENGTH]>, CryptoError> {
        if self.store.kind(self.owner, object).map_err(error)? != ObjectKind::PrivateState {
            return Err(CryptoError::Denied);
        }
        let mut record = Zeroizing::new([0; LENGTH]);
        let len = self
            .store
            .read(self.owner, object, record.as_mut())
            .map_err(error)?;
        if len != LENGTH
            || &record[..4] != b"MKE1"
            || record[4] != super::asset_handle::owner_tag(self.owner)
            || record[6..8] != object.0.to_be_bytes()
        {
            return Err(CryptoError::Corrupt);
        }
        ExchangeAlgorithm::decode(record[5])?;
        if record[8..40]
            .iter()
            .zip(reference)
            .fold(0u8, |v, (a, b)| v | (a ^ b))
            != 0
        {
            return Err(CryptoError::Denied);
        }
        if record[5] <= 2 && record[72..].iter().any(|byte| *byte != 0) {
            return Err(CryptoError::Corrupt);
        }
        Ok(record)
    }
    fn header(&self, record: &mut [u8; LENGTH], object: ObjectId, algorithm: ExchangeAlgorithm) {
        record[..4].copy_from_slice(b"MKE1");
        record[4] = super::asset_handle::owner_tag(self.owner);
        record[5] = algorithm.tag();
        record[6..8].copy_from_slice(&object.0.to_be_bytes());
    }


    pub fn create(
        &mut self,
        object: ObjectId,
        algorithm: ExchangeAlgorithm,
        entropy: &mut dyn EntropySource,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
    ) -> Result<[u8; 32], CryptoError> {
        self.authorize(session, grant, Operation::GenerateKey, object, now)?;
        self.blank(object)?;
        let mut record = Zeroizing::new([0; LENGTH]);
        self.header(&mut record, object, algorithm);
        let end = if matches!(algorithm, ExchangeAlgorithm::MlKem(_)) {
            LENGTH
        } else {
            72
        };
        entropy
            .fill_entropy(&mut record[8..end])
            .map_err(|_| CryptoError::Entropy)?;
        self.store
            .write(
                self.owner,
                object,
                ObjectKind::PrivateState,
                record.as_ref(),
            )
            .map_err(error)?;
        Ok(record[8..40].try_into().unwrap())
    }
    pub fn public_key(
        &mut self,
        object: ObjectId,
        reference: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.fill(0);
        let record = self.record(object, reference)?;
        match ExchangeAlgorithm::decode(record[5])? {
            ExchangeAlgorithm::X25519 => {
                let output = output.get_mut(..32).ok_or(CryptoError::BufferTooSmall)?;
                output.copy_from_slice(
                    &self
                        .crypto
                        .x25519_public(record[40..72].try_into().unwrap())?,
                );
                Ok(32)
            }
            ExchangeAlgorithm::MlKem(algorithm) => {
                self.crypto
                    .kem_public(algorithm, record[40..].try_into().unwrap(), output)
            }
            ExchangeAlgorithm::Aes256Gcm => Err(CryptoError::Denied),
        }
    }


    pub fn derive_aes(
        &mut self,
        source: ObjectId,
        reference: &[u8; 32],
        destination: ObjectId,
        peer: &[u8],
        salt: &[u8],
        info: &[u8],
        entropy: &mut dyn EntropySource,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
    ) -> Result<[u8; 32], CryptoError> {
        self.authorize(session, grant, Operation::DeriveKey, source, now)?;
        self.blank(destination)?;
        let parent = self.record(source, reference)?;
        let shared = Zeroizing::new(match ExchangeAlgorithm::decode(parent[5])? {
            ExchangeAlgorithm::X25519 => self.crypto.x25519_shared(
                parent[40..72].try_into().unwrap(),
                peer.try_into().map_err(|_| CryptoError::InvalidKey)?,
            )?,
            ExchangeAlgorithm::MlKem(a) => {
                self.crypto
                    .kem_decapsulate(a, parent[40..].try_into().unwrap(), peer)?
            }
            ExchangeAlgorithm::Aes256Gcm => return Err(CryptoError::Denied),
        });
        let mut record = Zeroizing::new([0; LENGTH]);
        self.header(&mut record, destination, ExchangeAlgorithm::Aes256Gcm);
        entropy
            .fill_entropy(&mut record[8..40])
            .map_err(|_| CryptoError::Entropy)?;
        let mut context = Sha256::new();
        context.update(b"ManeKey exchange AES asset v1");
        context.update(&parent[..40]);
        context.update(&record[..40]);
        context.update((info.len() as u64).to_be_bytes());
        context.update(info);
        super::kdf::hkdf_sha256(
            shared.as_ref(),
            salt,
            &context.finalize(),
            &mut record[40..72],
        )?;
        self.store
            .write(
                self.owner,
                destination,
                ObjectKind::PrivateState,
                record.as_ref(),
            )
            .map_err(error)?;
        Ok(record[8..40].try_into().unwrap())
    }
    pub fn seal(
        &mut self,
        object: ObjectId,
        reference: &[u8; 32],
        aad: &[u8],
        plaintext: &[u8],
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
        output: &mut [u8],
    ) -> Result<usize, CryptoError>
    where
        S: NonceStore,
    {
        output.fill(0);
        self.authorize(session, grant, Operation::Seal, object, now)?;
        let record = self.record(object, reference)?;
        if ExchangeAlgorithm::decode(record[5])? != ExchangeAlgorithm::Aes256Gcm {
            return Err(CryptoError::Denied);
        }
        let len = plaintext
            .len()
            .checked_add(28)
            .ok_or(CryptoError::BufferTooSmall)?;
        if output.len() < len {
            return Err(CryptoError::BufferTooSmall);
        }
        let nonce = self
            .store
            .reserve(reference, 1)?
            .next_nonce()
            .ok_or(CryptoError::Corrupt)?;
        let result = self.crypto.seal(
            record[40..72].try_into().unwrap(),
            &nonce,
            aad,
            plaintext,
            &mut output[12..len],
        );
        match result {
            Ok(used) if used == len - 12 => {
                output[..12].copy_from_slice(&nonce);
                Ok(len)
            }
            result => {
                output.fill(0);
                Err(result.err().unwrap_or(CryptoError::Corrupt))
            }
        }
    }
    pub fn open(
        &mut self,
        object: ObjectId,
        reference: &[u8; 32],
        aad: &[u8],
        encrypted: &[u8],
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.fill(0);
        self.authorize(session, grant, Operation::Open, object, now)?;
        let record = self.record(object, reference)?;
        if ExchangeAlgorithm::decode(record[5])? != ExchangeAlgorithm::Aes256Gcm
            || encrypted.len() < 28
        {
            return Err(CryptoError::InvalidKey);
        }
        let result = self.crypto.open(
            record[40..72].try_into().unwrap(),
            encrypted[..12].try_into().unwrap(),
            aad,
            &encrypted[12..],
            output,
        );
        match result {
            Ok(used) if used == encrypted.len() - 28 && used <= output.len() => Ok(used),
            result => {
                output.fill(0);
                Err(result.err().unwrap_or(CryptoError::Corrupt))
            }
        }
    }
    pub fn release(
        &mut self,
        object: ObjectId,
        reference: &[u8; 32],
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
    ) -> Result<(), CryptoError> {
        self.authorize(session, grant, Operation::Delete, object, now)?;
        self.record(object, reference)?;
        self.store.remove(self.owner, object).map_err(error)
    }
}
