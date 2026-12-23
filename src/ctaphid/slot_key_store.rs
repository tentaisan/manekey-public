

use super::{
    CancellationContext, CreatedCredential, KeyLifecycleError, NoCancellation, PrivateKeyStore,
};
use crate::application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind};
use crate::ctaphid::{
    credential::CredentialAlgorithm,
    entropy::EntropySource,
    hash::{SoftwareSha256, sha256_digest_parts},
    key_handle::{ManagedKeyHeader, authenticate_managed_key, bind_managed_key},
    webauthn_payload::WebAuthnPayload,
};
use p256::ecdsa::{Signature, VerifyingKey};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"manekey-fido-slot-p256-v1";
const RECORD_LEN: usize = 144;
const PENDING: u8 = 1;
const ACTIVE: u8 = 2;
const FREE: u8 = 3;

pub use crate::crypto_service::key_provider::SlotKeyBackend;

struct Record([u8; RECORD_LEN]);
impl Record {
    fn new(state: u8, slot: u16, nonce: &[u8; 16], id: &[u8; 16], device: &[u8; 32]) -> Self {
        let mut r = Self([0; RECORD_LEN]);
        r.0[..4].copy_from_slice(b"MSK1");
        r.0[4] = state;
        r.0[6..8].copy_from_slice(&slot.to_le_bytes());
        r.0[8..24].copy_from_slice(nonce);
        r.0[24..40].copy_from_slice(id);
        r.0[104..136].copy_from_slice(device);
        r
    }
    fn nonce(&self) -> &[u8; 16] {
        self.0[8..24].try_into().unwrap()
    }
    fn public(&self) -> &[u8; 64] {
        self.0[40..104].try_into().unwrap()
    }
}


pub struct SlotPrivateKeyStore<O, B, C = NoCancellation, const N: usize = 3> {
    objects: O,
    backend: B,
    root: Zeroizing<[u8; 32]>,
    device: [u8; 32],
    slots: [u16; N],
    base: u16,
    cancellation: C,
    created: Option<CreatedCredential>,
    stopped: bool,
}
impl<O: ObjectBackend, B: SlotKeyBackend, const N: usize>
    SlotPrivateKeyStore<O, B, NoCancellation, N>
{
    pub fn new(
        objects: O,
        backend: B,
        root: [u8; 32],
        device: [u8; 32],
        slots: [u16; N],
        base: u16,
    ) -> Result<Self, KeyLifecycleError> {
        Self::with_cancellation(objects, backend, root, device, slots, base, NoCancellation)
    }
}
impl<O: ObjectBackend, B: SlotKeyBackend, C: CancellationContext, const N: usize>
    SlotPrivateKeyStore<O, B, C, N>
{
    pub fn with_cancellation(
        objects: O,
        backend: B,
        root: [u8; 32],
        device: [u8; 32],
        slots: [u16; N],
        base: u16,
        cancellation: C,
    ) -> Result<Self, KeyLifecycleError> {
        if N == 0
            || N > 16
            || base.checked_add((N - 1) as u16).is_none()
            || slots
                .iter()
                .enumerate()
                .any(|(i, s)| slots[..i].contains(s))
        {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        Ok(Self {
            objects,
            backend,
            root: Zeroizing::new(root),
            device,
            slots,
            base,
            cancellation,
            created: None,
            stopped: false,
        })
    }
    pub fn into_parts(self) -> (O, B) {
        (self.objects, self.backend)
    }

    pub fn with_runtime_cancellation<D: CancellationContext>(
        self,
        cancellation: D,
    ) -> SlotPrivateKeyStore<O, B, D, N> {
        SlotPrivateKeyStore {
            objects: self.objects,
            backend: self.backend,
            root: self.root,
            device: self.device,
            slots: self.slots,
            base: self.base,
            cancellation,
            created: self.created,
            stopped: self.stopped,
        }
    }

    pub fn reconcile<S: crate::ctaphid::storage::StorageBackend>(
        &mut self,
        storage: &mut crate::ctaphid::storage::Storage<S>,
    ) -> Result<(), KeyLifecycleError> {
        let mut live = [false; N];
        storage.for_each_record_checked(
            |_| KeyLifecycleError::BackendFailure,
            |record| {
                let c = record.credential;
                if c.algorithm != CredentialAlgorithm::Es256 {
                    return Err(KeyLifecycleError::InvalidHandle);
                }
                let (i, r) = self
                    .resolve(&c.key_material)
                    .ok_or(KeyLifecycleError::InvalidHandle)?;
                if r.0[24..40] != c.id || live[i] {
                    return Err(KeyLifecycleError::InvalidHandle);
                }
                live[i] = true;
                Ok(())
            },
        )?;
        let mut reclaim = [false; N];
        for i in 0..N {
            reclaim[i] = self.load(i)?.is_some_and(|r| r.0[4] == ACTIVE && !live[i]);
        }
        for i in 0..N {
            if reclaim[i] {
                let mut r = self.load(i)?.ok_or(KeyLifecycleError::BackendFailure)?;
                r.0[4] = FREE;
                self.save(i, &r)?;
            }
        }
        Ok(())
    }
    fn load(&mut self, index: usize) -> Result<Option<Record>, KeyLifecycleError> {
        let id = ObjectId(self.base + index as u16);
        match self.objects.kind(ApplicationId::Fido, id) {
            Err(ObjectError::Missing) => return Ok(None),
            Ok(ObjectKind::KeyReference) => (),
            _ => return Err(KeyLifecycleError::BackendFailure),
        }
        let mut r = Record([0; RECORD_LEN]);
        let n = self
            .objects
            .read(ApplicationId::Fido, id, &mut r.0)
            .map_err(|_| KeyLifecycleError::BackendFailure)?;
        if n != RECORD_LEN
            || &r.0[..4] != b"MSK1"
            || ![PENDING, ACTIVE, FREE].contains(&r.0[4])
            || r.0[5] != 0
            || r.0[6..8] != self.slots[index].to_le_bytes()
            || r.0[136..].iter().any(|v| *v != 0)
        {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        Ok(Some(r))
    }
    fn save(&mut self, index: usize, r: &Record) -> Result<(), KeyLifecycleError> {
        self.objects
            .write(
                ApplicationId::Fido,
                ObjectId(self.base + index as u16),
                ObjectKind::KeyReference,
                &r.0,
            )
            .map_err(|_| KeyLifecycleError::BackendFailure)
    }
    fn live(&mut self) -> Option<()> {
        if self.stopped || self.cancellation.cancelled() {
            return None;
        }
        if self.backend.identity().ok() != Some(self.device) {
            self.stopped = true;
            return None;
        }
        Some(())
    }
    fn resolve(&mut self, material: &[u8; 32]) -> Option<(usize, Record)> {
        self.live()?;
        let h = ManagedKeyHeader::decode(&material[..16])?;
        let i = usize::from(h.resource);
        if i >= N {
            return None;
        }
        let r = self.load(i).ok()??;
        if r.0[4] != ACTIVE || r.0[104..136] != self.device {
            return None;
        }
        authenticate_managed_key(
            &mut SoftwareSha256,
            &self.root,
            DOMAIN,
            material,
            r.nonce(),
            N,
        )?;
        if self.backend.public_key(self.slots[i]).ok().as_ref() != Some(r.public()) {
            self.stopped = true;
            return None;
        }
        if self.cancellation.cancelled() {
            return None;
        }
        Some((i, r))
    }
}
impl<O: ObjectBackend, B: SlotKeyBackend, C: CancellationContext, const N: usize> PrivateKeyStore
    for SlotPrivateKeyStore<O, B, C, N>
{
    fn operation_cancelled(&self) -> bool {
        self.cancellation.cancelled()
    }
    fn begin_transaction(&mut self) {
        self.created = None;
    }
    fn take_created_credential(&mut self) -> Option<CreatedCredential> {
        self.created.take()
    }
    fn create_key_material<E: EntropySource>(
        &mut self,
        id: &[u8; 16],
        entropy: &mut E,
    ) -> Option<[u8; 32]> {
        self.live()?;
        let mut free = None;
        for i in 0..N {
            if self.load(i).ok()?.is_none_or(|r| r.0[4] == FREE) && free.is_none() {
                free = Some(i);
            }
        }
        let i = free?;
        let mut nonce = [0; 16];
        entropy.fill_entropy(&mut nonce).ok()?;
        if self.load(i).ok()?.is_some_and(|r| r.nonce() == &nonce) {
            return None;
        }
        let mut r = Record::new(PENDING, self.slots[i], &nonce, id, &self.device);
        self.save(i, &r).ok()?;
        if self.cancellation.cancelled() {
            return None;
        }
        // The durable pending record quarantines an interrupted/uncertain generation across reboot.
        let public = self.backend.generate(self.slots[i]).ok()?;
        let mut point = [4; 65];
        point[1..].copy_from_slice(&public);
        VerifyingKey::from_sec1_bytes(&point).ok()?;
        if self.backend.public_key(self.slots[i]).ok()? != public || self.cancellation.cancelled() {
            return None;
        }
        r.0[40..104].copy_from_slice(&public);
        r.0[4] = ACTIVE;
        let material = bind_managed_key(
            &mut SoftwareSha256,
            &self.root,
            DOMAIN,
            ManagedKeyHeader {
                resource: i as u16,
                generation: u64::from_le_bytes(nonce[..8].try_into().ok()?),
            },
            &nonce,
        )?;
        self.save(i, &r).ok()?;
        self.created = Some(CreatedCredential {
            id: *id,
            algorithm: CredentialAlgorithm::Es256,
            material,
        });
        Some(material)
    }
    fn public_key_xy(&mut self, material: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        let (_, r) = self.resolve(material)?;
        Some((
            r.public()[..32].try_into().ok()?,
            r.public()[32..].try_into().ok()?,
        ))
    }
    fn sign<'a>(
        &mut self,
        material: &[u8; 32],
        auth: &[u8],
        client: &[u8; 32],
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        out.fill(0);
        let payload = WebAuthnPayload::new(auth, client)?;
        let (i, r) = self.resolve(material)?;
        let (auth, client) = payload.parts();
        let digest = sha256_digest_parts(&[auth, client]);
        let raw = match self.backend.sign_digest(self.slots[i], &digest) {
            Ok(raw) => raw,
            Err(_) => {
                self.stopped = true;
                return None;
            }
        };
        let signature = match Signature::from_slice(&raw) {
            Ok(signature) => signature,
            Err(_) => {
                self.stopped = true;
                return None;
            }
        };
        if self
            .backend
            .verify_digest(r.public(), &digest, &raw)
            .is_err()
        {
            self.stopped = true;
            return None;
        }
        self.resolve(material)?;
        let der = signature.to_der();
        let bytes = der.as_bytes();
        out.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(&out[..bytes.len()])
    }
    fn release_key_material(
        &mut self,
        algorithm: CredentialAlgorithm,
        material: &[u8; 32],
    ) -> Result<(), KeyLifecycleError> {
        if algorithm != CredentialAlgorithm::Es256 {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        let h =
            ManagedKeyHeader::decode(&material[..16]).ok_or(KeyLifecycleError::InvalidHandle)?;
        let i = usize::from(h.resource);
        if i >= N {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        let mut r = self.load(i)?.ok_or(KeyLifecycleError::InvalidHandle)?;
        authenticate_managed_key(
            &mut SoftwareSha256,
            &self.root,
            DOMAIN,
            material,
            r.nonce(),
            N,
        )
        .ok_or(KeyLifecycleError::InvalidHandle)?;
        if r.0[104..136] != self.device || r.0[4] == PENDING {
            return Err(KeyLifecycleError::InvalidHandle);
        }
        if r.0[4] != FREE {
            r.0[4] = FREE;
            self.save(i, &r)?;
        }
        Ok(())
    }
    fn reset_credential_keys(&mut self) -> Result<(), KeyLifecycleError> {
        for i in 0..N {
            if let Some(mut r) = self.load(i)? {
                r.0[4] = FREE;
                self.save(i, &r)?;
            }
        }
        self.created = None;
        Ok(())
    }
}
