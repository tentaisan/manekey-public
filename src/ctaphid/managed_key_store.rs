


use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    credential::CredentialAlgorithm,
    crypto::{self, Es256Backend},
    entropy::EntropySource,
    hash::{Sha256Backend, SoftwareSha256},
    key_handle::{ManagedKeyHeader, authenticate_managed_key, bind_managed_key},
    key_store::{KeyLifecycleError, PrivateKeyStore},
    storage::{MAX_RECORDS, Storage, StorageBackend},
    webauthn_payload::WebAuthnPayload,
};

pub use crate::application::key_storage::{
    KeyPersistenceProtection, ManagedKeyError, RamKeyStorage,
};
pub use crate::crypto_service::key_provider::DerivedEs256Slot;

const DEVICE_KEY_MAGIC: &[u8; 4] = b"MKE1";

pub struct ManagedPrivateKeyStore<
    S,
    C,
    H = SoftwareSha256,
    D: DerivedEs256Slot + ?Sized + 'static = dyn DerivedEs256Slot,
> {
    storage: S,
    root: Zeroizing<[u8; 32]>,
    signature: C,
    hash: H,
    domain: &'static [u8],
    cred_random_domain: &'static [u8],
    device_keys: Option<(&'static D, [u8; 32])>,
}

impl<S: RamKeyStorage, C: Es256Backend> ManagedPrivateKeyStore<S, C> {
    pub fn new(
        storage: S,
        root: Zeroizing<[u8; 32]>,
        signature: C,
        domain: &'static [u8],
        cred_random_domain: &'static [u8],
    ) -> Result<Self, ManagedKeyError> {
        Self::new_with_hash(
            storage,
            root,
            signature,
            domain,
            cred_random_domain,
            SoftwareSha256,
        )
    }
}

impl<S: RamKeyStorage, C: Es256Backend, H: Sha256Backend> ManagedPrivateKeyStore<S, C, H> {
    pub fn new_with_hash(
        storage: S,
        root: Zeroizing<[u8; 32]>,
        signature: C,
        domain: &'static [u8],
        cred_random_domain: &'static [u8],
        hash: H,
    ) -> Result<Self, ManagedKeyError> {
        Self::new_with_hash_and_device_keys(
            storage,
            root,
            signature,
            domain,
            cred_random_domain,
            hash,
            None,
        )
    }
}

impl<S, C, H, D> ManagedPrivateKeyStore<S, C, H, D>
where
    S: RamKeyStorage,
    C: Es256Backend,
    H: Sha256Backend,
    D: DerivedEs256Slot + ?Sized + 'static,
{
    pub(crate) fn new_with_hash_and_device_keys(
        storage: S,
        root: Zeroizing<[u8; 32]>,
        signature: C,
        domain: &'static [u8],
        cred_random_domain: &'static [u8],
        hash: H,
        device_keys: Option<&'static D>,
    ) -> Result<Self, ManagedKeyError> {
        if storage.capacity() == 0
            || storage.capacity() > MAX_RECORDS
            || domain.is_empty()
            || cred_random_domain.is_empty()
        {
            return Err(ManagedKeyError::InvalidConfiguration);
        }
        let mut store = Self {
            storage,
            root,
            signature,
            hash,
            domain,
            cred_random_domain,
            device_keys: None,
        };
        store.set_device_keys(device_keys)?;
        Ok(store)
    }

    fn set_device_keys(&mut self, keys: Option<&'static D>) -> Result<(), ManagedKeyError> {
        self.device_keys = match keys {
            Some(keys) => Some((keys, keys.binding()?)),
            None => None,
        };
        Ok(())
    }

    fn device_key_mac(&mut self, reference: &[u8; 16]) -> Option<[u8; 32]> {
        let (_, binding) = self.device_keys.as_ref()?;
        crypto::hmac_sha256_with_hash(
            &mut self.hash,
            &*self.root,
            &[
                self.domain,
                b"ManeKey device-owned ES256 v1",
                binding,
                reference,
            ],
        )
    }

    fn device_reference(&mut self, material: &[u8; 32]) -> Option<[u8; 12]> {
        if self.device_keys.is_none() || !material.starts_with(DEVICE_KEY_MAGIC) {
            return None;
        }
        let expected = self.device_key_mac(material[..16].try_into().ok()?)?;
        bool::from(expected[..16].ct_eq(&material[16..]))
            .then(|| material[4..16].try_into().unwrap())
    }

    // Separate the hardware-return signature verification stack from the
    // software signer's stack on compact RISC-V configurations.
    #[cfg_attr(feature = "ctaphid-small-message-buffers", inline(never))]
    fn sign_device_key<'a>(
        &mut self,
        reference: &[u8; 12],
        auth_data: &[u8],
        client_hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let (auth_data, client_hash) = WebAuthnPayload::new(auth_data, client_hash)?.parts();
        let digest = self.hash.digest_parts(&[auth_data, client_hash]).ok()?;
        let (public, raw) = self.device_keys?.0.sign_digest(reference, &digest).ok()?;
        let signature =
            crate::crypto_service::p256::verify_raw_prehash(&public, &digest, &raw).ok()?;
        crypto::encode_es256_der(&signature, output).ok()
    }

    pub fn protection(&self) -> KeyPersistenceProtection {
        self.storage.protection()
    }

    pub fn into_storage(self) -> S {
        self.storage
    }

    fn authenticate(&mut self, material: &[u8; 32]) -> Result<ManagedKeyHeader, ManagedKeyError> {
        let header =
            ManagedKeyHeader::decode(&material[..16]).ok_or(ManagedKeyError::InvalidHandle)?;
        if usize::from(header.resource) >= self.storage.capacity() {
            return Err(ManagedKeyError::InvalidHandle);
        }
        let nonce = self
            .storage
            .nonce(usize::from(header.resource))?
            .ok_or(ManagedKeyError::InvalidHandle)?;
        authenticate_managed_key(
            &mut self.hash,
            &self.root,
            self.domain,
            material,
            &nonce,
            self.storage.capacity(),
        )
        .ok_or(ManagedKeyError::InvalidHandle)
    }

    fn private(&mut self, material: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError> {
        let header = self.authenticate(material)?;
        let private = self.storage.load_private(usize::from(header.resource))?;
        if !crypto::p256_private_scalar_is_valid(&private) {
            return Err(ManagedKeyError::InvalidHandle);
        }
        Ok(private)
    }


    pub fn reconcile<B: StorageBackend>(
        &mut self,
        journal: &mut Storage<B>,
    ) -> Result<(), ManagedKeyError> {
        let mut live = [false; MAX_RECORDS];
        journal.for_each_record_checked(
            |_| ManagedKeyError::CorruptStorage,
            |record| {
                if record.credential.algorithm != CredentialAlgorithm::Es256 {
                    return Ok(());
                }
                if record.credential.key_material.starts_with(DEVICE_KEY_MAGIC) {
                    self.device_reference(&record.credential.key_material)
                        .ok_or(ManagedKeyError::InvalidHandle)?;
                    return Ok(());
                }
                let header = self.authenticate(&record.credential.key_material)?;
                let resource = usize::from(header.resource);
                if live[resource] {
                    return Err(ManagedKeyError::InvalidHandle);
                }
                self.private(&record.credential.key_material)?;
                live[resource] = true;
                Ok(())
            },
        )?;
        for (index, active) in live[..self.storage.capacity()].iter().enumerate() {
            if !active {
                self.storage.release(index)?;
            }
        }
        Ok(())
    }

    fn generate<E: EntropySource>(&mut self, entropy: &mut E) -> Result<[u8; 32], ManagedKeyError> {
        let mut available = None;
        for index in 0..self.storage.capacity() {
            if self.storage.nonce(index)?.is_none() {
                available = Some(index);
                break;
            }
        }
        let index = available.ok_or(ManagedKeyError::Full)?;
        self.storage.release(index)?;
        let private =
            Zeroizing::new(crypto::generate_private_key(entropy).ok_or(ManagedKeyError::Entropy)?);
        let nonce: [u8; 16] =
            crypto::generate_random_bytes(entropy).ok_or(ManagedKeyError::Entropy)?;
        let handle = bind_managed_key(
            &mut self.hash,
            &self.root,
            self.domain,
            ManagedKeyHeader {
                resource: index as u16,
                generation: u64::from_le_bytes(nonce[..8].try_into().unwrap()),
            },
            &nonce,
        )
        .ok_or(ManagedKeyError::Hardware)?;
        if let Err(error) = self.storage.provision(index, &private, &nonce) {
            self.storage.release(index)?;
            return Err(error);
        }
        Ok(handle)
    }
}

impl<S, C, H, D> PrivateKeyStore for ManagedPrivateKeyStore<S, C, H, D>
where
    S: RamKeyStorage,
    C: Es256Backend,
    H: Sha256Backend,
    D: DerivedEs256Slot + ?Sized + 'static,
{
    fn supports_hmac_secret(&self, a: crate::ctaphid::credential::CredentialAlgorithm) -> bool {
        a == crate::ctaphid::credential::CredentialAlgorithm::Es256
    }
    fn create_key_material<E: EntropySource>(
        &mut self,
        id: &[u8; 16],
        entropy: &mut E,
    ) -> Option<[u8; 32]> {
        if self.device_keys.is_some() {
            // The dispatcher supplies a fresh, random identifier for each registration.
            let mut material = [0; 32];
            material[..4].copy_from_slice(DEVICE_KEY_MAGIC);
            material[4..16].copy_from_slice(&id[..12]);
            let mac = self.device_key_mac(material[..16].try_into().ok()?)?;
            material[16..].copy_from_slice(&mac[..16]);
            return Some(material);
        }
        self.generate(entropy).ok()
    }

    fn public_key_xy(&mut self, material: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        if material.starts_with(DEVICE_KEY_MAGIC) {
            let reference = self.device_reference(material)?;
            let point = self.device_keys?.0.public_key(&reference).ok()?;
            return Some((point[..32].try_into().ok()?, point[32..].try_into().ok()?));
        }
        let private = self.private(material).ok()?;
        self.signature.public_key_xy(&private).ok()
    }

    fn sign<'a>(
        &mut self,
        material: &[u8; 32],
        auth_data: &[u8],
        client_hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        if material.starts_with(DEVICE_KEY_MAGIC) {
            output.fill(0);
            let reference = self.device_reference(material)?;
            return self.sign_device_key(&reference, auth_data, client_hash, output);
        }
        let private = self.private(material).ok()?;
        self.signature
            .sign_webauthn_der(&private, auth_data, client_hash, output)
            .ok()
    }

    fn hmac_secret_cred_random(&mut self, material: &[u8; 32], verified: bool) -> Option<[u8; 32]> {
        if material.starts_with(DEVICE_KEY_MAGIC) {
            self.device_reference(material)?;
        } else {
            self.private(material).ok()?;
        }
        crypto::hmac_sha256_with_hash(
            &mut self.hash,
            &*self.root,
            &[self.cred_random_domain, &[u8::from(verified)], material],
        )
    }

    fn release_key_material(
        &mut self,
        algorithm: CredentialAlgorithm,
        material: &[u8; 32],
    ) -> Result<(), KeyLifecycleError> {
        if algorithm != CredentialAlgorithm::Es256 {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        if material.starts_with(DEVICE_KEY_MAGIC) {
            // Only the credential journal persists this reference.
            return self
                .device_reference(material)
                .map(|_| ())
                .ok_or(KeyLifecycleError::InvalidHandle);
        }
        let header =
            ManagedKeyHeader::decode(&material[..16]).ok_or(KeyLifecycleError::InvalidHandle)?;
        let index = usize::from(header.resource);
        if index >= self.storage.capacity() {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        if self
            .storage
            .nonce(index)
            .map_err(|_| KeyLifecycleError::BackendFailure)?
            .is_some()
        {
            self.authenticate(material)
                .map_err(|_| KeyLifecycleError::InvalidHandle)?;
        }
        self.storage
            .release(index)
            .map_err(|_| KeyLifecycleError::BackendFailure)
    }

    fn reset_credential_keys(&mut self) -> Result<(), KeyLifecycleError> {
        for index in 0..self.storage.capacity() {
            self.storage
                .release(index)
                .map_err(|_| KeyLifecycleError::BackendFailure)?;
        }
        Ok(())
    }
}



