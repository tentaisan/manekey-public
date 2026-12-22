

use super::{AdminBackend, KeyAlgorithm, KeyBackend, KeyOperation, PinBackend, Slot};
use crate::{
    application::{
        ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind,
        snapshot::{ObjectChange, ObjectSnapshot, SnapshotStorage},
    },
    authorization::AuthorizationClock,
    crypto_service::{
        CryptoError, SignatureAlgorithm,
        rsa::{NoRsa, RsaPrivateOperations},
    },
    ctaphid::{crypto, entropy::EntropySource},
};
#[cfg(not(feature = "p256-compact-card-provider"))]
use p256::ecdsa::Signature;
#[cfg(not(any(
    feature = "p256-compact-card-provider",
    feature = "p256-scalar-signing"
)))]
use p256::ecdsa::signature::hazmat::PrehashSigner;
#[cfg(not(feature = "piv-no-certificate-import"))]
use x509_cert::{
    Certificate, SubjectPublicKeyInfo,
    der::{Decode, Encode, asn1::ObjectIdentifier},
};
use zeroize::Zeroizing;

#[cfg(all(
    feature = "piv-restartable-apdu",
    target_os = "none",
    not(any(
        any()                           ,
        feature = "piv-restartable-embedded-experimental"
    ))
))]
compile_error!("piv-restartable-apdu requires an explicit embedded experimental feature");

const OWNER: ApplicationId = ApplicationId::Piv;
const MAGIC: &[u8; 8] = b"PVP25601";
const RECORD: usize = 40;
const RSA_MAGIC: &[u8; 8] = b"PVRSA001";
const RSA_RECORD: usize = 2059;

fn rsa_generation_error(error: CryptoError) -> ObjectError {
    match error {
        CryptoError::Expired => ObjectError::Expired,
        _ => ObjectError::Io,
    }
}



#[cfg(feature = "piv-external-admin-aes")]
pub trait SharedAdminAes: Sync {
    fn encrypt_block(
        &self,
        key: &[u8; 32],
        block: &mut [u8; 16],
    ) -> Result<(), crate::crypto_service::aes::Aes256Error>;
}

#[cfg(feature = "piv-external-admin-aes")]
struct AdminAesAdapter(&'static dyn SharedAdminAes);

#[cfg(feature = "piv-external-admin-aes")]
impl crate::crypto_service::aes::Aes256BlockBackend for AdminAesAdapter {
    fn encrypt_block(
        &mut self,
        key: &[u8; 32],
        block: &mut [u8; 16],
    ) -> Result<(), crate::crypto_service::aes::Aes256Error> {
        self.0.encrypt_block(key, block)
    }
    fn decrypt_block(
        &mut self,
        _: &[u8; 32],
        _: &mut [u8; 16],
    ) -> Result<(), crate::crypto_service::aes::Aes256Error> {
        Err(crate::crypto_service::aes::Aes256Error::HardwareUnavailable)
    }
}
#[cfg(feature = "piv-p384-experimental")]
const P384_MAGIC: &[u8; 8] = b"PVP38401";

// Keep the full certificate decoder's stack frame out of the subsequent
// private-key/public-key calculation on memory-constrained targets.
#[inline(never)]
#[cfg(not(feature = "piv-no-certificate-import"))]
fn certificate_public_key_info(der: &[u8]) -> Result<SubjectPublicKeyInfo, ObjectError> {
    let cert = Certificate::from_der(der).map_err(|_| ObjectError::Corrupt)?;
    if cert.signature_algorithm() != cert.tbs_certificate().signature() {
        return Err(ObjectError::Corrupt);
    }
    Ok(cert.tbs_certificate().subject_public_key_info().clone())
}

pub struct P256Backend<S, E, C, const N: usize, R = NoRsa> {
    objects: ObjectSnapshot<S, N>,
    root: Zeroizing<[u8; 32]>,
    entropy: E,
    clock: C,
    rsa: R,
    #[cfg(feature = "p256-external-point")]
    p256_point: Option<&'static dyn crate::crypto_service::p256::P256PointOperations>,
    #[cfg(feature = "p256-external-sign")]
    p256_signer: Option<&'static dyn crate::crypto_service::p256::P256PrehashSigner>,
    #[cfg(feature = "card-external-sha256")]
    pin_hash: Option<&'static dyn crate::crypto_service::hash::SharedSha256>,
    #[cfg(feature = "piv-external-admin-aes")]
    admin_aes: Option<&'static dyn SharedAdminAes>,
    #[cfg(feature = "piv-p384-experimental")]
    p384: Option<&'static dyn super::key::P384Operations>,
    #[cfg(feature = "piv-restartable-apdu")]
    pending_private: Option<usize>,
    #[cfg(feature = "piv-restartable-apdu")]
    pending_generation: Option<(Slot, KeyAlgorithm, bool)>,
}

const fn key_id(slot: Slot) -> ObjectId {
    ObjectId(0xe000 | slot as u16)
}

impl<S: SnapshotStorage, E, C, const N: usize> P256Backend<S, E, C, N> {
    pub fn new(
        objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        entropy: E,
        clock: C,
    ) -> Self {


        Self {
            objects,
            root,
            entropy,
            clock,
            rsa: NoRsa,
            #[cfg(feature = "p256-external-point")]
            p256_point: None,
            #[cfg(feature = "p256-external-sign")]
            p256_signer: None,
            #[cfg(feature = "card-external-sha256")]
            pin_hash: None,
            #[cfg(feature = "piv-external-admin-aes")]
            admin_aes: None,
            #[cfg(feature = "piv-p384-experimental")]
            p384: None,
            #[cfg(feature = "piv-restartable-apdu")]
            pending_private: None,
            #[cfg(feature = "piv-restartable-apdu")]
            pending_generation: None,
        }
    }

    pub fn with_rsa<R: RsaPrivateOperations>(self, rsa: R) -> P256Backend<S, E, C, N, R> {
        P256Backend {
            objects: self.objects,
            root: self.root,
            entropy: self.entropy,
            clock: self.clock,
            rsa,
            #[cfg(feature = "p256-external-point")]
            p256_point: self.p256_point,
            #[cfg(feature = "p256-external-sign")]
            p256_signer: self.p256_signer,
            #[cfg(feature = "card-external-sha256")]
            pin_hash: self.pin_hash,
            #[cfg(feature = "piv-external-admin-aes")]
            admin_aes: self.admin_aes,
            #[cfg(feature = "piv-p384-experimental")]
            p384: self.p384,
            #[cfg(feature = "piv-restartable-apdu")]
            pending_private: None,
            #[cfg(feature = "piv-restartable-apdu")]
            pending_generation: None,
        }
    }
}

impl<S: SnapshotStorage, E, C, const N: usize, R> P256Backend<S, E, C, N, R> {
    #[cfg(feature = "card-external-sha256")]
    pub fn set_pin_hash(&mut self, hash: &'static dyn crate::crypto_service::hash::SharedSha256) {
        self.pin_hash = Some(hash);
    }
    #[cfg(feature = "p256-external-point")]
    pub fn set_p256_point(
        &mut self,
        provider: &'static dyn crate::crypto_service::p256::P256PointOperations,
    ) {
        self.p256_point = Some(provider);
    }

    #[cfg(feature = "p256-external-sign")]
    pub fn set_p256_signer(
        &mut self,
        signer: &'static dyn crate::crypto_service::p256::P256PrehashSigner,
    ) {
        self.p256_signer = Some(signer);
    }

    #[cfg(feature = "piv-external-admin-aes")]
    pub fn set_admin_aes(&mut self, aes: &'static dyn SharedAdminAes) {
        self.admin_aes = Some(aes);
    }

    fn supports_p384(&self) -> bool {
        #[cfg(feature = "piv-p384-experimental")]
        {
            self.p384.is_some()
        }
        #[cfg(not(feature = "piv-p384-experimental"))]
        {
            false
        }
    }
    #[cfg(feature = "piv-p384-experimental")]
    pub fn set_p384(&mut self, provider: &'static dyn super::key::P384Operations) {
        self.p384 = Some(provider);
    }

    #[cfg(feature = "piv-p384-experimental")]
    fn scalar384(&mut self, slot: Slot) -> Result<Zeroizing<[u8; 48]>, ObjectError> {
        if self.objects.kind(OWNER, key_id(slot))? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut record = Zeroizing::new([0u8; 56]);
        if self.objects.read(OWNER, key_id(slot), &mut record[..])? != 56
            || &record[..8] != P384_MAGIC
        {
            return Err(ObjectError::Corrupt);
        }
        let mut key = Zeroizing::new([0u8; 48]);
        key.copy_from_slice(&record[8..]);
        Ok(key)
    }

    pub fn into_entropy(self) -> E {
        self.entropy
    }

    pub fn storage_usage(
        &self,
    ) -> Result<crate::application::snapshot::SnapshotUsage, ObjectError> {
        self.objects.usage(OWNER)
    }
    #[cfg(feature = "object-transactions")]
    pub fn begin_transaction(&mut self) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.objects.begin_transaction(OWNER)
    }
    #[cfg(feature = "object-transactions")]
    pub fn finish_transaction(&mut self, accepted: bool) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.objects.finish_transaction(OWNER, accepted)
    }
    fn rsa_record_into(
        &mut self,
        slot: Slot,
        record: &mut [u8; RSA_RECORD],
    ) -> Result<(KeyAlgorithm, usize), ObjectError> {
        if self.objects.kind(OWNER, key_id(slot))? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let length = self.objects.read(OWNER, key_id(slot), &mut record[..])?;
        if length < 12 || &record[..8] != RSA_MAGIC {
            return Err(ObjectError::Corrupt);
        }
        let algorithm = KeyAlgorithm::from_reference(record[8])
            .filter(|a| a.is_rsa())
            .ok_or(ObjectError::Corrupt)?;
        let size = u16::from_be_bytes(record[9..11].try_into().unwrap()) as usize;
        if size + 11 != length {
            return Err(ObjectError::Corrupt);
        }
        Ok((algorithm, size))
    }

    fn scalar(&mut self, slot: Slot) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
        if self.objects.kind(OWNER, key_id(slot))? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut record = Zeroizing::new([0; RECORD]);
        let len = self.objects.read(OWNER, key_id(slot), &mut record[..])?;
        if len != RECORD || &record[..8] != MAGIC {
            return Err(ObjectError::Corrupt);
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&record[8..]);
        if !crypto::p256_private_scalar_is_valid(&key) {
            return Err(ObjectError::Corrupt);
        }
        Ok(key)
    }


    pub fn initialize(
        &mut self,
        interface: super::Interface,
        pin: &[u8; 8],
        puk: &[u8; 8],
        admin_key: &[u8; 32],
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        use crate::authorization::Operation;
        let scope = session.current().ok_or(ObjectError::Denied)?;
        if interface != super::Interface::Contact
            || scope.application != OWNER
            || scope.operation != Operation::Write
            || scope.object.is_some()
        {
            return Err(ObjectError::Denied);
        }
        grant
            .consume(scope, now_ms)
            .map_err(|_| ObjectError::Denied)?;
        if !self.objects.is_empty(OWNER)? {
            return Err(ObjectError::Denied);
        }
        let pin = super::pin::initial_record(self, pin, puk)?;
        let mut admin = Zeroizing::new([0; 36]);
        admin[..4].copy_from_slice(b"PVA1");
        admin[4..].copy_from_slice(admin_key);
        self.objects.update(
            OWNER,
            &[
                ObjectChange {
                    object: super::PIN_STATE_OBJECT,
                    value: Some((ObjectKind::PrivateState, &pin[..])),
                },
                ObjectChange {
                    object: super::ADMIN_KEY_OBJECT,
                    value: Some((ObjectKind::PrivateState, &admin[..])),
                },
            ],
        )
    }
}

impl<S: SnapshotStorage, E, C, const N: usize, R: RsaPrivateOperations> P256Backend<S, E, C, N, R> {
    #[inline(never)]
    fn private_rsa_operation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let mut record = Zeroizing::new([0; RSA_RECORD]);
        let (stored, size) = self
            .rsa_record_into(slot, &mut record)
            .map_err(crypto_error)?;
        if stored != algorithm {
            return Err(CryptoError::InvalidKey);
        }
        if !matches!(
            (slot, operation),
            (Slot::KeyManagement, KeyOperation::DecryptPaddedRsa)
        ) && !(slot != Slot::KeyManagement && operation == KeyOperation::SignPaddedRsa)
        {
            return Err(CryptoError::Denied);
        }
        self.rsa.private_block(
            rsa_algorithm(algorithm),
            &record[11..11 + size],
            input,
            output,
        )
    }

    fn finish_rsa_generation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        record: &mut [u8; RSA_RECORD],
        secret_len: usize,
        has_certificate: bool,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        if secret_len > 2048 || output.len() < algorithm.public_len() {
            return Err(ObjectError::BufferTooSmall);
        }
        record[..8].copy_from_slice(RSA_MAGIC);
        record[8] = algorithm as u8;
        record[9..11].copy_from_slice(&(secret_len as u16).to_be_bytes());
        let mut public = [0; 384];
        let size = self
            .rsa
            .public_modulus(
                rsa_algorithm(algorithm),
                &record[11..11 + secret_len],
                &mut public,
            )
            .map_err(|_| ObjectError::Corrupt)?;
        if size != algorithm.public_len() {
            return Err(ObjectError::Corrupt);
        }
        let changes = [
            ObjectChange {
                object: key_id(slot),
                value: Some((ObjectKind::PrivateState, &record[..11 + secret_len])),
            },
            ObjectChange {
                object: slot.certificate_object(),
                value: None,
            },
        ];
        self.objects
            .update(OWNER, &changes[..if has_certificate { 2 } else { 1 }])?;
        output[..size].copy_from_slice(&public[..size]);
        Ok(size)
    }

    #[inline(never)]
    #[cfg(not(feature = "piv-no-certificate-import"))]
    fn validate_rsa_certificate_key(&mut self, slot: Slot, spki: &[u8]) -> Result<(), ObjectError> {
        let mut record = Zeroizing::new([0; RSA_RECORD]);
        let (algorithm, size) = self.rsa_record_into(slot, &mut record)?;
        let mut expected = [0; 512];
        let n = self
            .rsa
            .public_key(
                rsa_algorithm(algorithm),
                &record[11..11 + size],
                &mut expected,
            )
            .map_err(|_| ObjectError::Corrupt)?;
        if spki != &expected[..n] {
            return Err(ObjectError::Denied);
        }
        Ok(())
    }
}

impl<S: SnapshotStorage, E, C, const N: usize, R> ObjectBackend for P256Backend<S, E, C, N, R> {
    fn kind(&mut self, owner: ApplicationId, id: ObjectId) -> Result<ObjectKind, ObjectError> {
        self.objects.kind(owner, id)
    }
    fn read(
        &mut self,
        owner: ApplicationId,
        id: ObjectId,
        out: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.objects.read(owner, id, out)
    }
    fn write(
        &mut self,
        owner: ApplicationId,
        id: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        let limit = if kind == ObjectKind::PublicData {
            16384
        } else {
            8192
        };
        if data.len() > limit {
            return Err(ObjectError::Full);
        }
        self.objects.write(owner, id, kind, data)
    }
    fn remove(&mut self, owner: ApplicationId, id: ObjectId) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.objects.remove(owner, id)
    }
    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.objects.reset(owner)
    }
}

impl<S: SnapshotStorage, E, C, const N: usize, R> PinBackend for P256Backend<S, E, C, N, R> {
    fn pin_digest(&mut self, reference: u8, pin: &[u8; 8]) -> Result<[u8; 32], ObjectError> {
        #[cfg(feature = "card-external-sha256")]
        if let Some(hash) = self.pin_hash {
            return crate::crypto_service::hmac::hmac_sha256_with_hash(
                &mut crate::crypto_service::hash::SharedSha256Adapter(hash),
                &self.root[..],
                &[b"ManeKey PIV PIN protector v1", &[reference], pin],
            )
            .ok_or(ObjectError::Io);
        }
        Ok(super::protect_pin(&self.root, reference, pin))
    }
}

impl<
    S: SnapshotStorage,
    E: EntropySource,
    C: AuthorizationClock,
    const N: usize,
    R: RsaPrivateOperations,
> AdminBackend for P256Backend<S, E, C, N, R>
{
    fn admin_random(&mut self) -> Result<[u8; 16], ObjectError> {
        let mut bytes = Zeroizing::new([0; 16]);
        self.entropy
            .fill_entropy(&mut bytes[..])
            .map_err(|_| ObjectError::Io)?;
        Ok(*bytes)
    }
    fn admin_encrypt(&mut self, input: &[u8; 16]) -> Result<[u8; 16], ObjectError> {
        #[cfg(feature = "piv-external-admin-aes")]
        if let Some(aes) = self.admin_aes {
            return super::encrypt_admin_block(&mut self.objects, &mut AdminAesAdapter(aes), input);
        }
        super::encrypt_admin_block(&mut self.objects, &mut crypto::SoftwareAes256Block, input)
    }
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }
    #[cfg(not(feature = "piv-no-certificate-import"))]
    fn validate_certificate(&mut self, slot: Slot, der: &[u8]) -> Result<(), ObjectError> {
        if der.len() > 16384 {
            return Err(ObjectError::Full);
        }
        let spki = certificate_public_key_info(der)?;
        #[cfg(feature = "piv-p384-experimental")]
        let algorithm = self.key_algorithm(slot)?;
        #[cfg(feature = "piv-p384-experimental")]
        if algorithm.is_rsa() {
            return self.validate_rsa_certificate_key(
                slot,
                &spki.to_der().map_err(|_| ObjectError::Corrupt)?,
            );
        }
        #[cfg(not(feature = "piv-p384-experimental"))]
        if self.key_algorithm(slot)?.is_rsa() {
            return self.validate_rsa_certificate_key(
                slot,
                &spki.to_der().map_err(|_| ObjectError::Corrupt)?,
            );
        }
        let ec = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        #[cfg(feature = "piv-p384-experimental")]
        let curve = match algorithm {
            KeyAlgorithm::P256 => ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
            KeyAlgorithm::P384 => ObjectIdentifier::new_unwrap("1.3.132.0.34"),
            _ => return Err(ObjectError::Unsupported),
        };
        #[cfg(not(feature = "piv-p384-experimental"))]
        let curve = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        let parameters = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
        if spki.algorithm.oid != ec || parameters != Some(curve) {
            return Err(ObjectError::Corrupt);
        }
        #[cfg(feature = "piv-p384-experimental")]
        let mut public = [0; 97];
        #[cfg(feature = "piv-p384-experimental")]
        let (stored, length) = self.public_key(slot, &mut public)?;
        #[cfg(feature = "piv-p384-experimental")]
        if stored != algorithm || spki.subject_public_key.as_bytes() != Some(&public[..length]) {
            return Err(ObjectError::Denied);
        }
        #[cfg(not(feature = "piv-p384-experimental"))]
        {
            let mut public = [0; 65];
            self.public_key(slot, &mut public)?;
            if spki.subject_public_key.as_bytes() != Some(&public[..]) {
                return Err(ObjectError::Denied);
            }
        }
        Ok(())
    }
}

impl<
    S: SnapshotStorage,
    E: EntropySource,
    C: AuthorizationClock,
    const N: usize,
    R: RsaPrivateOperations,
> KeyBackend for P256Backend<S, E, C, N, R>
{
    fn supports_key(&self, _: Slot, algorithm: KeyAlgorithm) -> bool {
        algorithm == KeyAlgorithm::P256
            || (cfg!(feature = "piv-p384-experimental")
                && algorithm == KeyAlgorithm::P384
                && self.supports_p384())
            || (algorithm.is_rsa() && self.rsa.supports(rsa_algorithm(algorithm)))
    }
    fn generate_key(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        if !self.supports_key(slot, algorithm) {
            return Err(ObjectError::Unsupported);
        }
        if output.len() < algorithm.public_len() {
            return Err(ObjectError::BufferTooSmall);
        }
        let exists = match self.key_algorithm(slot) {
            Ok(_) => true,
            Err(ObjectError::Missing) => false,
            Err(e) => return Err(e),
        };
        let certificate = slot.certificate_object();
        let has_certificate = match self.objects.kind(OWNER, certificate) {
            Ok(ObjectKind::PublicData) if exists => true,
            Err(ObjectError::Missing) => false,
            Ok(_) => return Err(ObjectError::Corrupt),
            Err(e) => return Err(e),
        };
        if algorithm.is_rsa() {
            let mut record = Zeroizing::new([0; RSA_RECORD]);
            let n = self
                .rsa
                .generate_key(
                    rsa_algorithm(algorithm),
                    &mut self.entropy,
                    &mut record[11..],
                )
                .map_err(rsa_generation_error)?;
            return self.finish_rsa_generation(
                slot,
                algorithm,
                &mut record,
                n,
                has_certificate,
                output,
            );
        }
        #[cfg(feature = "piv-p384-experimental")]
        if algorithm == KeyAlgorithm::P384 {
            let provider = self.p384.ok_or(ObjectError::Unsupported)?;
            let mut record = Zeroizing::new([0u8; 56]);
            record[..8].copy_from_slice(P384_MAGIC);
            if provider
                .generate(&mut self.entropy, &mut record[8..])
                .map_err(|_| ObjectError::Io)?
                != 48
            {
                return Err(ObjectError::Corrupt);
            }
            let n = provider
                .public_key(&record[8..], output)
                .map_err(|_| ObjectError::Io)?;
            if n != 97 {
                return Err(ObjectError::Corrupt);
            }
            let changes = [
                ObjectChange {
                    object: key_id(slot),
                    value: Some((ObjectKind::PrivateState, &record[..])),
                },
                ObjectChange {
                    object: certificate,
                    value: None,
                },
            ];
            self.objects
                .update(OWNER, &changes[..if has_certificate { 2 } else { 1 }])?;
            return Ok(n);
        }
        let mut record = Zeroizing::new([0; RECORD]);
        record[..8].copy_from_slice(MAGIC);
        for _ in 0..128 {
            self.entropy
                .fill_entropy(&mut record[8..])
                .map_err(|_| ObjectError::Io)?;
            let scalar: &[u8; 32] = record[8..].try_into().unwrap();
            if !crypto::p256_private_scalar_is_valid(scalar) {
                continue;
            }
            let mut public = [0u8; 65];
            #[cfg(feature = "p256-compact-card-provider")]
            crate::crypto_service::p256::compact_card::public_key(scalar, &mut public)
                .map_err(|_| ObjectError::Io)?;
            #[cfg(all(
                feature = "p256-external-point",
                not(feature = "p256-compact-card-provider")
            ))]
            if let Some(provider) = self.p256_point {
                provider
                    .public_key(scalar, &mut public)
                    .map_err(|_| ObjectError::Io)?;
            } else {
                let key = crypto::signing_key_from_bytes(scalar).ok_or(ObjectError::Corrupt)?;
                public.copy_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
            }
            #[cfg(not(any(
                feature = "p256-external-point",
                feature = "p256-compact-card-provider"
            )))]
            {
                let key = crypto::signing_key_from_bytes(scalar).ok_or(ObjectError::Corrupt)?;
                public.copy_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
            }
            let changes = [
                ObjectChange {
                    object: key_id(slot),
                    value: Some((ObjectKind::PrivateState, &record[..])),
                },
                ObjectChange {
                    object: certificate,
                    value: None,
                },
            ];
            self.objects
                .update(OWNER, &changes[..if has_certificate { 2 } else { 1 }])?;
            output[..65].copy_from_slice(&public);
            return Ok(65);
        }
        Err(ObjectError::Io)
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn begin_key_generation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        output: &mut [u8],
    ) -> Result<super::key::KeyGeneration, ObjectError> {
        use super::key::KeyGeneration;
        output.fill(0);
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        if !algorithm.is_rsa() {
            return self
                .generate_key(slot, algorithm, output)
                .map(KeyGeneration::Ready);
        }
        if !self.supports_key(slot, algorithm) {
            return Err(ObjectError::Unsupported);
        }
        if output.len() < algorithm.public_len() {
            return Err(ObjectError::BufferTooSmall);
        }
        let exists = match self.key_algorithm(slot) {
            Ok(_) => true,
            Err(ObjectError::Missing) => false,
            Err(error) => return Err(error),
        };
        let has_certificate = match self.objects.kind(OWNER, slot.certificate_object()) {
            Ok(ObjectKind::PublicData) if exists => true,
            Err(ObjectError::Missing) => false,
            Ok(_) => return Err(ObjectError::Corrupt),
            Err(error) => return Err(error),
        };
        match self
            .rsa
            .begin_restartable_generation(rsa_algorithm(algorithm))
        {
            Ok(true) => {
                self.pending_generation = Some((slot, algorithm, has_certificate));
                Ok(KeyGeneration::Pending)
            }
            Ok(false) => self
                .generate_key(slot, algorithm, output)
                .map(KeyGeneration::Ready),
            Err(_) => {
                self.rsa.cancel_restartable_generation();
                Err(ObjectError::Io)
            }
        }
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn poll_key_generation(&mut self, output: &mut [u8]) -> Option<Result<usize, ObjectError>> {
        output.fill(0);
        let (slot, algorithm, has_certificate) = self.pending_generation?;
        let mut record = Zeroizing::new([0; RSA_RECORD]);
        match self.rsa.poll_restartable_generation(
            &mut self.entropy,
            &mut record[11..],
            crate::crypto_service::rsa::RESTARTABLE_GENERATION_APDU_BUDGET,
        ) {
            Ok(None) => None,
            Ok(Some(n)) if n <= 2048 => {
                self.pending_generation = None;
                Some(self.finish_rsa_generation(
                    slot,
                    algorithm,
                    &mut record,
                    n,
                    has_certificate,
                    output,
                ))
            }
            _ => {
                self.rsa.cancel_restartable_generation();
                self.pending_generation = None;
                Some(Err(ObjectError::Io))
            }
        }
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn cancel_key_generation(&mut self) -> bool {
        self.rsa.cancel_restartable_generation();
        self.pending_generation = None;
        true
    }
    fn key_algorithm(&mut self, slot: Slot) -> Result<KeyAlgorithm, ObjectError> {
        match self.scalar(slot) {
            Ok(_) => Ok(KeyAlgorithm::P256),
            Err(ObjectError::BufferTooSmall | ObjectError::Corrupt) => {
                #[cfg(feature = "piv-p384-experimental")]
                if let Ok(key) = self.scalar384(slot) {
                    let mut public = [0u8; 97];
                    let provider = self.p384.ok_or(ObjectError::Unsupported)?;
                    if provider
                        .public_key(&key[..], &mut public)
                        .map_err(|_| ObjectError::Corrupt)?
                        != 97
                    {
                        return Err(ObjectError::Corrupt);
                    }
                    return Ok(KeyAlgorithm::P384);
                }
                #[cfg(feature = "p256-compact-card-provider")]
                if !self.rsa.supports(SignatureAlgorithm::Rs2562048)
                    && !self.rsa.supports(SignatureAlgorithm::Rs2563072)
                {
                    return Err(ObjectError::Corrupt);
                }
                let mut record = Zeroizing::new([0; RSA_RECORD]);
                let (algorithm, n) = self.rsa_record_into(slot, &mut record)?;
                let mut public = [0; 384];
                self.rsa
                    .public_modulus(rsa_algorithm(algorithm), &record[11..11 + n], &mut public)
                    .map_err(|error| match error {
                        CryptoError::Unsupported => ObjectError::Unsupported,
                        _ => ObjectError::Corrupt,
                    })?;
                Ok(algorithm)
            }
            Err(e) => Err(e),
        }
    }
    fn public_key(
        &mut self,
        slot: Slot,
        out: &mut [u8],
    ) -> Result<(KeyAlgorithm, usize), ObjectError> {
        #[cfg(feature = "piv-p384-experimental")]
        if self.key_algorithm(slot)? == KeyAlgorithm::P384 {
            let scalar = self.scalar384(slot)?;
            let n = self
                .p384
                .ok_or(ObjectError::Unsupported)?
                .public_key(&scalar[..], out)
                .map_err(|e| {
                    if e == CryptoError::BufferTooSmall {
                        ObjectError::BufferTooSmall
                    } else {
                        ObjectError::Corrupt
                    }
                })?;
            return Ok((KeyAlgorithm::P384, n));
        }
        if self.key_algorithm(slot)?.is_rsa() {
            let mut record = Zeroizing::new([0; RSA_RECORD]);
            let (algorithm, size) = self.rsa_record_into(slot, &mut record)?;
            let n = self
                .rsa
                .public_modulus(rsa_algorithm(algorithm), &record[11..11 + size], out)
                .map_err(|e| {
                    if e == CryptoError::BufferTooSmall {
                        ObjectError::BufferTooSmall
                    } else {
                        ObjectError::Corrupt
                    }
                })?;
            return Ok((algorithm, n));
        }
        if out.len() < 65 {
            return Err(ObjectError::BufferTooSmall);
        }
        let scalar = self.scalar(slot)?;
        #[cfg(all(
            feature = "p256-external-point",
            not(feature = "p256-compact-card-provider")
        ))]
        if let Some(provider) = self.p256_point {
            let mut point = [0u8; 65];
            provider
                .public_key(&scalar, &mut point)
                .map_err(|_| ObjectError::Corrupt)?;
            out[..65].copy_from_slice(&point);
            return Ok((KeyAlgorithm::P256, 65));
        }
        #[cfg(feature = "p256-compact-card-provider")]
        crate::crypto_service::p256::compact_card::public_key(
            &scalar,
            (&mut out[..65]).try_into().unwrap(),
        )
        .map_err(|_| ObjectError::Corrupt)?;
        #[cfg(not(feature = "p256-compact-card-provider"))]
        {
            let key = crypto::signing_key_from_bytes(&scalar).ok_or(ObjectError::Corrupt)?;
            out[..65].copy_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
        }
        Ok((KeyAlgorithm::P256, 65))
    }
    fn private_operation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.fill(0);
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(CryptoError::Busy);
        }
        if algorithm.is_rsa() {
            #[cfg(feature = "p256-compact-card-provider")]
            if !self.rsa.supports(rsa_algorithm(algorithm)) {
                return Err(CryptoError::Unsupported);
            }
            return self.private_rsa_operation(slot, algorithm, operation, input, output);
        }
        #[cfg(feature = "piv-p384-experimental")]
        if algorithm == KeyAlgorithm::P384 {
            let scalar = self.scalar384(slot).map_err(crypto_error)?;
            let provider = self.p384.ok_or(CryptoError::Unsupported)?;
            return match operation {
                KeyOperation::SignPrehash if slot != Slot::KeyManagement && input.len() == 48 => {
                    provider.sign_prehash(&scalar[..], input, output)
                }
                KeyOperation::Ecdh
                    if slot == Slot::KeyManagement && input.len() == 97 && input[0] == 4 =>
                {
                    provider.ecdh(&scalar[..], input, output)
                }
                _ => Err(CryptoError::Denied),
            };
        }
        if algorithm != KeyAlgorithm::P256 {
            return Err(CryptoError::Unsupported);
        }
        match operation {
            KeyOperation::SignPrehash if slot != Slot::KeyManagement && input.len() == 32 => {
                if output.len() < 72 {
                    return Err(CryptoError::BufferTooSmall);
                }
                let scalar = self.scalar(slot).map_err(crypto_error)?;
                #[cfg(feature = "p256-compact-card-provider")]
                return crate::crypto_service::p256::compact_card::sign_der(&scalar, input, output)
                    .map(|encoded| encoded.len());
                #[cfg(all(
                    not(feature = "p256-compact-card-provider"),
                    feature = "p256-scalar-signing"
                ))]
                let software_sign = || crate::crypto_service::p256::sign_prehash(&scalar, input);
                #[cfg(not(any(
                    feature = "p256-compact-card-provider",
                    feature = "p256-scalar-signing"
                )))]
                let software_sign = || {
                    let key =
                        crypto::signing_key_from_bytes(&scalar).ok_or(CryptoError::InvalidKey)?;
                    key.sign_prehash(input).map_err(|_| CryptoError::Backend)
                };
                #[cfg(all(
                    feature = "p256-external-sign",
                    not(feature = "p256-compact-card-provider")
                ))]
                let signature: Signature = match self.p256_signer {
                    Some(signer) => signer.sign(&scalar, input)?,
                    None => software_sign()?,
                };
                #[cfg(not(any(
                    feature = "p256-external-sign",
                    feature = "p256-compact-card-provider"
                )))]
                let signature: Signature = software_sign()?;
                #[cfg(not(feature = "p256-compact-card-provider"))]
                return crypto::encode_es256_der(&signature, output)
                    .map(|encoded| encoded.len())
                    .map_err(|_| CryptoError::BufferTooSmall);
            }
            KeyOperation::Ecdh
                if slot == Slot::KeyManagement && input.len() == 65 && input[0] == 4 =>
            {
                if output.len() < 32 {
                    return Err(CryptoError::BufferTooSmall);
                }
                let scalar = self.scalar(slot).map_err(crypto_error)?;
                #[cfg(all(
                    feature = "p256-external-point",
                    not(feature = "p256-compact-card-provider")
                ))]
                if let Some(provider) = self.p256_point {
                    let peer: &[u8; 65] = input.try_into().map_err(|_| CryptoError::InvalidKey)?;
                    if !crate::crypto_service::p256::p256_public_point_is_valid(peer) {
                        return Err(CryptoError::InvalidSignature);
                    }
                    let mut shared = Zeroizing::new([0u8; 32]);
                    provider
                        .ecdh(&scalar, peer, &mut shared)
                        .map_err(|_| CryptoError::Backend)?;
                    output[..32].copy_from_slice(&shared[..]);
                    return Ok(32);
                }
                #[cfg(feature = "p256-compact-card-provider")]
                crate::crypto_service::p256::compact_card::ecdh(
                    &scalar,
                    input,
                    (&mut output[..32]).try_into().unwrap(),
                )?;
                #[cfg(not(feature = "p256-compact-card-provider"))]
                {
                    let secret = Zeroizing::new(
                        crypto::ecdh_shared_secret(
                            &scalar,
                            input[1..33].try_into().unwrap(),
                            input[33..].try_into().unwrap(),
                        )
                        .ok_or(CryptoError::InvalidSignature)?,
                    );
                    output[..32].copy_from_slice(&secret[..]);
                }
                Ok(32)
            }
            _ => Err(CryptoError::Denied),
        }
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn begin_private_operation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<super::key::PrivateOperationResult, CryptoError> {
        use super::key::PrivateOperationResult;
        use crate::crypto_service::rsa::RestartablePrivateOperation;
        output.fill(0);
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(CryptoError::Busy);
        }
        if !algorithm.is_rsa() {
            return self
                .private_operation(slot, algorithm, operation, input, output)
                .map(PrivateOperationResult::Ready);
        }
        if !matches!(
            (slot, operation),
            (Slot::KeyManagement, KeyOperation::DecryptPaddedRsa)
        ) && !(slot != Slot::KeyManagement && operation == KeyOperation::SignPaddedRsa)
        {
            return Err(CryptoError::Denied);
        }
        let width = algorithm.public_len();
        if input.len() != width {
            return Err(CryptoError::InvalidKey);
        }
        if output.len() < width {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut record = Zeroizing::new([0; RSA_RECORD]);
        let (stored, size) = self
            .rsa_record_into(slot, &mut record)
            .map_err(crypto_error)?;
        if stored != algorithm {
            return Err(CryptoError::InvalidKey);
        }
        match self.rsa.begin_restartable_private(
            rsa_algorithm(algorithm),
            RestartablePrivateOperation::PrivateBlock,
            &record[11..11 + size],
            input,
        ) {
            Ok(true) => {
                self.pending_private = Some(width);
                Ok(PrivateOperationResult::Pending)
            }
            Ok(false) => {
                drop(record);
                self.private_operation(slot, algorithm, operation, input, output)
                    .map(PrivateOperationResult::Ready)
            }
            Err(error) => {
                self.rsa.cancel_restartable_private();
                Err(error)
            }
        }
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn poll_private_operation(&mut self, output: &mut [u8]) -> Option<Result<usize, CryptoError>> {
        output.fill(0);
        let width = self.pending_private?;
        let mut result = Zeroizing::new([0; 384]);
        match self.rsa.poll_restartable_private(
            &mut self.entropy,
            &mut result[..],
            crate::crypto_service::rsa::RESTARTABLE_PRIVATE_APDU_BUDGET,
        ) {
            Ok(None) => None,
            Ok(Some(n)) if n == width && output.len() >= n => {
                output[..n].copy_from_slice(&result[..n]);
                self.pending_private = None;
                Some(Ok(n))
            }
            _ => {
                self.rsa.cancel_restartable_private();
                self.pending_private = None;
                Some(Err(CryptoError::Backend))
            }
        }
    }
    #[cfg(feature = "piv-restartable-apdu")]
    fn cancel_private_operation(&mut self) -> bool {
        self.rsa.cancel_restartable_private();
        self.pending_private = None;
        true
    }
    fn delete_slot(&mut self, slot: Slot) -> Result<(), ObjectError> {
        #[cfg(feature = "piv-restartable-apdu")]
        if self.pending_private.is_some() || self.pending_generation.is_some() {
            return Err(ObjectError::Denied);
        }
        self.key_algorithm(slot)?;
        let certificate = slot.certificate_object();
        let has_certificate = match self.objects.kind(OWNER, certificate) {
            Ok(ObjectKind::PublicData) => true,
            Err(ObjectError::Missing) => false,
            Ok(_) => return Err(ObjectError::Corrupt),
            Err(e) => return Err(e),
        };
        let changes = [
            ObjectChange {
                object: key_id(slot),
                value: None,
            },
            ObjectChange {
                object: certificate,
                value: None,
            },
        ];
        self.objects
            .update(OWNER, &changes[..if has_certificate { 2 } else { 1 }])
    }
}

fn rsa_algorithm(algorithm: KeyAlgorithm) -> SignatureAlgorithm {
    match algorithm {
        KeyAlgorithm::Rsa3072 => SignatureAlgorithm::Rs2563072,
        _ => SignatureAlgorithm::Rs2562048,
    }
}

fn crypto_error(error: ObjectError) -> CryptoError {
    match error {
        ObjectError::Missing => CryptoError::Missing,
        ObjectError::Denied => CryptoError::Denied,
        ObjectError::BufferTooSmall => CryptoError::BufferTooSmall,
        ObjectError::Corrupt => CryptoError::Corrupt,
        _ => CryptoError::Io,
    }
}
