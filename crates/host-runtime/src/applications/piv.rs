

pub use crate::object_store::read_private_input;
use crate::object_store::{HostObjectStore, crypto};


use manekey::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind},
    crypto_service::CryptoError,
    piv::{AdminBackend, KeyAlgorithm, KeyBackend, KeyOperation, PinBackend, Slot, protect_pin},
};


use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::{PKey, Private},
    rand::rand_bytes,
    rsa::Padding,
    x509::X509,
};




use std::{path::Path, time::Instant};
use zeroize::{Zeroize, Zeroizing};
const MAGIC: &[u8; 8] = b"MKPIV001";



#[path = "piv/diagnostics.rs"]
mod diagnostics;
#[cfg(feature = "experimental-piv-pqc")]
#[path = "piv/experimental.rs"]
mod experimental;
#[path = "piv/nonce.rs"]
mod nonce;
pub use diagnostics::{PivKeyInspection, PivPkcs11Attributes};


pub struct HostPivBackend {
    store: HostObjectStore,
    clock: Instant,
}
fn key_id(slot: Slot) -> ObjectId {
    ObjectId(0xf100 | slot as u16)
}
fn curve(algorithm: KeyAlgorithm) -> Result<EcGroup, ObjectError> {
    crypto(EcGroup::from_curve_name(match algorithm {
        KeyAlgorithm::P256 => Nid::X9_62_PRIME256V1,
        KeyAlgorithm::P384 => Nid::SECP384R1,
        _ => return Err(ObjectError::Unsupported),
    }))
}

impl HostPivBackend {

    pub fn open(path: &Path) -> Result<Self, ObjectError> {
        Ok(Self {
            store: HostObjectStore::open_owned(
                path,
                ApplicationId::Piv,
                MAGIC,
                b"ManeKey host PIV snapshot key v1",
            )?,
            clock: Instant::now(),
        })
    }








    fn ensure(&self) -> Result<(), ObjectError> {
        self.store.ensure()
    }
    pub fn begin_transaction(&mut self) -> Result<(), ObjectError> {
        self.store.begin_transaction()
    }
    pub fn finish_transaction(&mut self, accepted: bool) -> Result<(), ObjectError> {
        self.store.finish_transaction(accepted)
    }
    fn key(&self, slot: Slot) -> Result<(KeyAlgorithm, PKey<Private>), ObjectError> {
        self.ensure()?;
        let (kind, bytes) = self
            .store
            .objects
            .get(&key_id(slot).0)
            .ok_or(ObjectError::Missing)?;
        if *kind != ObjectKind::PrivateState
            || bytes.len() < 6
            || &bytes[..4] != b"PVK1"
            || bytes[4] != slot as u8
        {
            return Err(ObjectError::Corrupt);
        }
        let algorithm = KeyAlgorithm::from_reference(bytes[5]).ok_or(ObjectError::Corrupt)?;
        let key = if algorithm.is_rsa() {
            crate::rsa_material::private((algorithm.public_len() * 8) as u32, &bytes[6..])
                .map_err(|_| ObjectError::Corrupt)?
        } else {
            PKey::private_key_from_pkcs8(&bytes[6..]).map_err(|_| ObjectError::Corrupt)?
        };
        if !algorithm.is_rsa() {
            let ec = key.ec_key().map_err(|_| ObjectError::Corrupt)?;
            if ec.group().curve_name() != curve(algorithm)?.curve_name() || ec.check_key().is_err()
            {
                return Err(ObjectError::Corrupt);
            }
        }
        Ok((algorithm, key))
    }
}

impl ObjectBackend for HostPivBackend {
    fn kind(&mut self, o: ApplicationId, id: ObjectId) -> Result<ObjectKind, ObjectError> {
        self.store.kind(o, id)
    }
    fn read(
        &mut self,
        o: ApplicationId,
        id: ObjectId,
        out: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.store.read(o, id, out)
    }
    fn write(
        &mut self,
        o: ApplicationId,
        id: ObjectId,
        k: ObjectKind,
        v: &[u8],
    ) -> Result<(), ObjectError> {
        self.store.write(o, id, k, v)
    }
    fn remove(&mut self, o: ApplicationId, id: ObjectId) -> Result<(), ObjectError> {
        self.store.remove(o, id)
    }
    fn reset(&mut self, o: ApplicationId) -> Result<(), ObjectError> {
        self.store.reset(o)
    }
}
impl PinBackend for HostPivBackend {
    fn pin_digest(&mut self, reference: u8, pin: &[u8; 8]) -> Result<[u8; 32], ObjectError> {
        self.ensure()?;
        Ok(protect_pin(&self.store.root, reference, pin))
    }
}
impl manekey::boundary::host_apdu_worker::ApduWorkerContext for HostPivBackend {
    fn begin_apdu(&mut self, input: &[u8]) -> Result<(), u16> {
        self.ensure().map_err(|_| 0x6581u16)?;
        let command = manekey::frontend::apdu::parse_apdu(input)?;
        if matches!(command.ins, 0x47 | 0xdb) || (command.ins == 0x87 && command.p2 != 0x9b) {
            self.begin_transaction().map_err(|_| 0x6581u16)?;
        }
        Ok(())
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if self.store.transaction.is_some() {
            self.finish_transaction(accepted).map_err(|_| 0x6581u16)
        } else {
            self.ensure().map_err(|_| 0x6581u16)
        }
    }
}
impl AdminBackend for HostPivBackend {
    fn admin_random(&mut self) -> Result<[u8; 16], ObjectError> {
        self.ensure()?;
        let mut random = [0; 16];
        crypto(rand_bytes(&mut random))?;
        Ok(random)
    }
    fn admin_encrypt(&mut self, input: &[u8; 16]) -> Result<[u8; 16], ObjectError> {
        manekey::piv::encrypt_admin_block(
            self,
            &mut manekey::crypto_service::aes::SoftwareAes256Block,
            input,
        )
    }
    fn now_ms(&self) -> u64 {
        self.clock.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
    fn validate_certificate(&mut self, slot: Slot, der: &[u8]) -> Result<(), ObjectError> {
        let (_, key) = self.key(slot)?;
        let certificate = X509::from_der(der).map_err(|_| ObjectError::Corrupt)?;
        let public_key = certificate.public_key().map_err(|_| ObjectError::Corrupt)?;
        if certificate.to_der().map_err(|_| ObjectError::Corrupt)? != der
            || !key.public_eq(&public_key)
        {
            return Err(ObjectError::Corrupt);
        }
        Ok(())
    }
}

fn public(key: &PKey<Private>, algorithm: KeyAlgorithm) -> Result<Vec<u8>, ObjectError> {
    if algorithm.is_rsa() {
        crypto(key.rsa()).map(|rsa| rsa.n().to_vec())
    } else {
        let ec = crypto(key.ec_key())?;
        let mut context = crypto(BigNumContext::new())?;
        crypto(ec.public_key().to_bytes(
            ec.group(),
            PointConversionForm::UNCOMPRESSED,
            &mut context,
        ))
    }
}
fn crypto_error(error: ObjectError) -> CryptoError {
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
impl KeyBackend for HostPivBackend {
    #[cfg(feature = "experimental-piv-pqc")]
    fn experimental_generate_kem(
        &mut self,
        algorithm: manekey::crypto_service::key_establishment::KemAlgorithm,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.generate_experimental(algorithm, output)
    }
    #[cfg(feature = "experimental-piv-pqc")]
    fn experimental_decapsulate(
        &mut self,
        algorithm: manekey::crypto_service::key_establishment::KemAlgorithm,
        ciphertext: &[u8],
        output: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        self.decapsulate_experimental(algorithm, ciphertext, output)
    }
    fn supports_key(&self, _: Slot, _: KeyAlgorithm) -> bool {
        !self.store.faulted
    }
    fn generate_key(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        let result = (|| {
            self.ensure()?;
            if output.len() < algorithm.public_len() {
                return Err(ObjectError::BufferTooSmall);
            }
            if self
                .store
                .objects
                .get(&slot.certificate_object().0)
                .is_some_and(|v| v.0 != ObjectKind::PublicData)
                || self
                    .store
                    .objects
                    .get(&key_id(slot).0)
                    .is_some_and(|v| v.0 != ObjectKind::PrivateState)
            {
                return Err(ObjectError::Corrupt);
            }
            if self.store.objects.contains_key(&key_id(slot).0) {
                self.key(slot)?;
            }
            let key = if algorithm.is_rsa() {
                crate::rsa_material::generate((algorithm.public_len() * 8) as u32)
                    .map_err(|_| ObjectError::Io)?
            } else {
                let group = curve(algorithm)?;
                crypto(PKey::from_ec_key(crypto(EcKey::generate(&group))?))?
            };
            let encoded = Zeroizing::new(crypto(key.private_key_to_pkcs8())?);
            let raw = public(&key, algorithm)?;
            if raw.len() != algorithm.public_len() {
                return Err(ObjectError::Corrupt);
            }
            let mut bytes = Zeroizing::new(Vec::from(b"PVK1".as_slice()));
            bytes.extend_from_slice(&[slot as u8, algorithm as u8]);
            bytes.extend_from_slice(&encoded);
            let mut objects = self.store.objects.clone();
            objects.insert(key_id(slot).0, (ObjectKind::PrivateState, bytes));
            objects.remove(&slot.certificate_object().0);
            self.store.commit(objects)?;
            output[..raw.len()].copy_from_slice(&raw);
            Ok(raw.len())
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }
    fn key_algorithm(&mut self, slot: Slot) -> Result<KeyAlgorithm, ObjectError> {
        self.key(slot).map(|v| v.0)
    }
    fn public_key(
        &mut self,
        slot: Slot,
        output: &mut [u8],
    ) -> Result<(KeyAlgorithm, usize), ObjectError> {
        let (algorithm, key) = self.key(slot)?;
        let raw = public(&key, algorithm)?;
        output
            .get_mut(..raw.len())
            .ok_or(ObjectError::BufferTooSmall)?
            .copy_from_slice(&raw);
        Ok((algorithm, raw.len()))
    }
    fn private_operation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let result = (|| {
            let (stored, key) = self.key(slot).map_err(crypto_error)?;
            if stored != algorithm {
                return Err(CryptoError::InvalidKey);
            }
            let bytes = match operation {
                KeyOperation::SignPaddedRsa | KeyOperation::DecryptPaddedRsa => {
                    let decrypt = operation == KeyOperation::DecryptPaddedRsa;
                    if !algorithm.is_rsa() || decrypt != (slot == Slot::KeyManagement) {
                        return Err(CryptoError::Denied);
                    }
                    if input.len() != algorithm.public_len() {
                        return Err(CryptoError::InvalidSignature);
                    }
                    let rsa = key.rsa().map_err(|_| CryptoError::Corrupt)?;
                    let mut bytes = Zeroizing::new(vec![0; algorithm.public_len()]);
                    let n = if decrypt {
                        rsa.private_decrypt(input, &mut bytes, Padding::NONE)
                    } else {
                        rsa.private_encrypt(input, &mut bytes, Padding::NONE)
                    }
                    .map_err(|_| CryptoError::InvalidSignature)?;
                    if n != bytes.len() {
                        return Err(CryptoError::Backend);
                    }
                    bytes
                }
                KeyOperation::SignPrehash => {
                    if algorithm.is_rsa() || slot == Slot::KeyManagement {
                        return Err(CryptoError::Denied);
                    }
                    if input.len() != algorithm.digest_len() {
                        return Err(CryptoError::InvalidSignature);
                    }
                    let ec = key.ec_key().map_err(|_| CryptoError::Corrupt)?;
                    Zeroizing::new(
                        EcdsaSig::sign(input, &ec)
                            .and_then(|sig| sig.to_der())
                            .map_err(|_| CryptoError::Backend)?,
                    )
                }
                KeyOperation::Ecdh => {
                    if algorithm.is_rsa() || slot != Slot::KeyManagement {
                        return Err(CryptoError::Denied);
                    }
                    if input.len() != algorithm.public_len() || input.first() != Some(&4) {
                        return Err(CryptoError::InvalidSignature);
                    }
                    let group = curve(algorithm).map_err(crypto_error)?;
                    let mut ctx = BigNumContext::new().map_err(|_| CryptoError::Backend)?;
                    let point = EcPoint::from_bytes(&group, input, &mut ctx)
                        .map_err(|_| CryptoError::InvalidSignature)?;
                    let peer = EcKey::from_public_key(&group, &point)
                        .map_err(|_| CryptoError::InvalidSignature)?;
                    peer.check_key()
                        .map_err(|_| CryptoError::InvalidSignature)?;
                    let peer = PKey::from_ec_key(peer).map_err(|_| CryptoError::Backend)?;
                    let mut deriver = Deriver::new(&key).map_err(|_| CryptoError::Backend)?;
                    deriver
                        .set_peer(&peer)
                        .map_err(|_| CryptoError::InvalidSignature)?;
                    Zeroizing::new(deriver.derive_to_vec().map_err(|_| CryptoError::Backend)?)
                }
            };
            output
                .get_mut(..bytes.len())
                .ok_or(CryptoError::BufferTooSmall)?
                .copy_from_slice(&bytes);
            Ok(bytes.len())
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }
    fn delete_slot(&mut self, slot: Slot) -> Result<(), ObjectError> {
        self.key(slot)?;
        if self
            .store
            .objects
            .get(&slot.certificate_object().0)
            .is_some_and(|v| v.0 != ObjectKind::PublicData)
        {
            return Err(ObjectError::Corrupt);
        }
        let mut objects = self.store.objects.clone();
        objects.remove(&key_id(slot).0);
        objects.remove(&slot.certificate_object().0);
        self.store.commit(objects)
    }
}
