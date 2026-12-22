
#[cfg(all(
    feature = "openpgp-restartable-apdu",
    target_os = "none",
    not(any(
        any()                               ,
        feature = "openpgp-restartable-embedded-experimental"
    ))
))]
compile_error!("restartable OpenPGP scheduling is not qualified for firmware");
use super::{Backend, Operation, Slot, data, pin};
use crate::{
    application::{
        ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind,
        snapshot::{ObjectChange, ObjectSnapshot, SnapshotStorage},
    },
    authorization::pin::PinAttempt,
    crypto_service::{SignatureAlgorithm, rsa::RsaPrivateOperations},
    ctaphid::entropy::EntropySource,
};
use zeroize::{Zeroize, Zeroizing};

const OWNER: ApplicationId = ApplicationId::OpenPgp;

pub const PIN_OBJECT: ObjectId = ObjectId(0xf000);
pub const PIN_LENGTHS_OBJECT: ObjectId = ObjectId(0xf001);
pub const AID_OBJECT: ObjectId = ObjectId(0x4f);
const PIN: ObjectId = PIN_OBJECT;
const LENGTHS: ObjectId = PIN_LENGTHS_OBJECT;
const TERMINATED: ObjectId = ObjectId(0xf002);
const RSA: SignatureAlgorithm = SignatureAlgorithm::Rs2562048;
const P256_ATTRIBUTES: [u8; 9] = [0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P256_ECDH_ATTRIBUTES: [u8; 9] = [0x12, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
#[cfg(feature = "openpgp-curve25519")]
const ED25519_ATTRIBUTES: [u8; 10] = [0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
#[cfg(feature = "openpgp-curve25519")]
const X25519_ATTRIBUTES: [u8; 11] = [
    0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyAlgorithm {
    Rsa,
    P256,
    #[cfg(feature = "openpgp-curve25519")]
    Ed25519,
    #[cfg(feature = "openpgp-curve25519")]
    X25519,
}
fn selected_algorithm(slot: Slot, value: &[u8]) -> Option<KeyAlgorithm> {
    if value == super::RSA2048_ATTRIBUTES {
        return Some(KeyAlgorithm::Rsa);
    }
    if value == ec_attributes(slot) {
        return Some(KeyAlgorithm::P256);
    }
    #[cfg(feature = "openpgp-curve25519")]
    {
        if slot != Slot::Decryption && value == ED25519_ATTRIBUTES {
            return Some(KeyAlgorithm::Ed25519);
        }
        if slot == Slot::Decryption && value == X25519_ATTRIBUTES {
            return Some(KeyAlgorithm::X25519);
        }
    }
    None
}

fn ec_attributes(slot: Slot) -> &'static [u8; 9] {
    if slot == Slot::Decryption {
        &P256_ECDH_ATTRIBUTES
    } else {
        &P256_ATTRIBUTES
    }
}

fn attribute_slot(tag: u16) -> Result<Slot, u16> {
    match tag {
        0xc1 => Ok(Slot::Signature),
        0xc2 => Ok(Slot::Decryption),
        0xc3 => Ok(Slot::Authentication),
        _ => Err(0x6a88),
    }
}
fn slot_tag(slot: Slot) -> u16 {
    match slot {
        Slot::Signature => 0xc1,
        Slot::Decryption => 0xc2,
        Slot::Authentication => 0xc3,
    }
}

pub struct SoftwareBackend<S, E, R, const N: usize> {
    objects: ObjectSnapshot<S, N>,
    root: Zeroizing<[u8; 32]>,
    entropy: E,
    rsa: R,
    #[cfg(feature = "p256-external-point")]
    p256_point: Option<&'static dyn crate::crypto_service::p256::P256PointOperations>,
    #[cfg(feature = "p256-external-sign")]
    p256_signer: Option<&'static dyn crate::crypto_service::p256::P256PrehashSigner>,
    #[cfg(feature = "card-external-sha256")]
    pin_hash: Option<&'static dyn crate::crypto_service::hash::SharedSha256>,
    aid: [u8; 16],
    staged: bool,
    ecc_only: bool,
    #[cfg(feature = "openpgp-restartable-apdu")]
    pending_rsa: Option<Slot>,
    #[cfg(feature = "openpgp-restartable-apdu")]
    pending_private: Option<Operation>,
}

fn key_id(slot: Slot) -> ObjectId {
    ObjectId(0xf100 | slot.control_reference() as u16)
}
fn status(error: ObjectError) -> u16 {
    match error {
        ObjectError::Missing => 0x6a88,
        ObjectError::Denied => 0x6982,
        ObjectError::BufferTooSmall | ObjectError::Full => 0x6700,
        ObjectError::Unsupported => 0x6a81,
        _ => 0x6581,
    }
}

impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize>
    SoftwareBackend<S, E, R, N>
{
    #[inline(never)]
    fn rsa_public_key(&mut self, slot: Slot, generate: bool, out: &mut [u8]) -> Result<usize, u16> {
        if out.len() < 270 {
            return Err(0x6700);
        }
        let mut public = [0; 256];
        if generate {
            self.check_existing_rsa(slot)?;
            let mut secret = Zeroizing::new([0; 2048]);
            let n = self
                .rsa
                .generate_key(RSA, &mut self.entropy, &mut secret[..])
                .map_err(|_| 0x6581u16)?;
            return self.store_generated_rsa(slot, &secret[..n], out);
        }
        let mut secret = Zeroizing::new([0; 2048]);
        let n = self.key_into(slot, &mut secret)?;
        self.rsa
            .public_modulus(RSA, &secret[..n], &mut public)
            .map_err(|_| 0x6581u16)?;
        data::rsa_public(&public, out)
    }

    #[inline(never)]
    fn rsa_operation(
        &mut self,
        slot: Slot,
        operation: Operation,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, u16> {
        let mut secret = Zeroizing::new([0; 2048]);
        let size = self.key_into(slot, &mut secret)?;
        let mut result = Zeroizing::new([0; 256]);
        let n = if operation == Operation::Decipher {
            if input.len() != 257 || input[0] != 0 {
                return Err(0x6a80);
            }
            self.rsa
                .decrypt_pkcs1v15(RSA, &secret[..size], &input[1..], &mut result[..])
                .map_err(|_| 0x6581u16)?
        } else {
            if input.is_empty() || input.len() > 102 {
                return Err(0x6a80);
            }
            self.rsa
                .sign_digest_info(RSA, &secret[..size], input, &mut result[..])
                .map_err(|_| 0x6581u16)?
        };
        self.finish_operation(operation, result.get(..n).ok_or(0x6581u16)?, out)
    }

    fn check_existing_rsa(&mut self, slot: Slot) -> Result<(), u16> {
        match self.objects.kind(OWNER, key_id(slot)) {
            Err(ObjectError::Missing) => Ok(()),
            Ok(ObjectKind::PrivateState) => {
                let mut old = Zeroizing::new([0; 2048]);
                let n = self.key_into(slot, &mut old)?;
                let mut public = [0; 256];
                self.rsa
                    .public_modulus(RSA, &old[..n], &mut public)
                    .map_err(|_| 0x6581u16)?;
                Ok(())
            }
            _ => Err(0x6581),
        }
    }

    fn store_generated_rsa(
        &mut self,
        slot: Slot,
        secret: &[u8],
        out: &mut [u8],
    ) -> Result<usize, u16> {
        let mut public = [0; 256];
        self.rsa
            .public_modulus(RSA, secret, &mut public)
            .map_err(|_| 0x6581u16)?;
        let encoded = data::rsa_public(&public, out)?;
        let index = match slot {
            Slot::Signature => 0,
            Slot::Decryption => 1,
            Slot::Authentication => 2,
        };
        let fingerprint = [0; 20];
        let timestamp = [0; 4];
        let count = [0; 3];
        let changes = [
            ObjectChange {
                object: key_id(slot),
                value: Some((ObjectKind::PrivateState, secret)),
            },
            ObjectChange {
                object: ObjectId(0xc7 + index),
                value: Some((ObjectKind::PublicData, &fingerprint)),
            },
            ObjectChange {
                object: ObjectId(0xce + index),
                value: Some((ObjectKind::PublicData, &timestamp)),
            },
            ObjectChange {
                object: ObjectId(0x93),
                value: Some((ObjectKind::PublicData, &count)),
            },
        ];
        self.objects
            .update(
                OWNER,
                &changes[..if slot == Slot::Signature { 4 } else { 3 }],
            )
            .map_err(status)?;
        Ok(encoded)
    }
    pub fn storage_usage(
        &self,
    ) -> Result<crate::application::snapshot::SnapshotUsage, ObjectError> {
        self.objects.usage(OWNER)
    }
    pub fn open(
        objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        entropy: E,
        rsa: R,
    ) -> Result<Self, ObjectError> {
        Self::open_inner(objects, root, entropy, rsa, true, false)
    }


    pub fn open_existing(
        objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        entropy: E,
        rsa: R,
    ) -> Result<Self, ObjectError> {
        Self::open_inner(objects, root, entropy, rsa, false, false)
    }

    #[cfg_attr(feature = "object-snapshot-no-large-stack", inline(always))]
    fn open_inner(
        mut objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        mut entropy: E,
        rsa: R,
        initialize_aid: bool,
        ecc_only: bool,
    ) -> Result<Self, ObjectError> {


        if !ecc_only && !rsa.supports(RSA) {
            return Err(ObjectError::Unsupported);
        }
        let mut aid = [0; 16];
        match objects.kind(OWNER, AID_OBJECT) {
            Err(ObjectError::Missing) if initialize_aid && objects.is_empty(OWNER)? => {
                aid[..10].copy_from_slice(&[0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0xff]);
                entropy
                    .fill_entropy(&mut aid[10..14])
                    .map_err(|_| ObjectError::Io)?;
                if ecc_only {
                    objects.update(
                        OWNER,
                        &[
                            ObjectChange {
                                object: AID_OBJECT,
                                value: Some((ObjectKind::PublicData, &aid)),
                            },
                            ObjectChange {
                                object: ObjectId(0xc1),
                                value: Some((ObjectKind::PublicData, &P256_ATTRIBUTES)),
                            },
                            ObjectChange {
                                object: ObjectId(0xc2),
                                value: Some((ObjectKind::PublicData, &P256_ECDH_ATTRIBUTES)),
                            },
                            ObjectChange {
                                object: ObjectId(0xc3),
                                value: Some((ObjectKind::PublicData, &P256_ATTRIBUTES)),
                            },
                        ],
                    )?;
                } else {
                    objects.write(OWNER, AID_OBJECT, ObjectKind::PublicData, &aid)?;
                }
            }
            Err(ObjectError::Missing) if !initialize_aid && objects.is_empty(OWNER)? => {
                return Err(ObjectError::Missing);
            }
            Ok(ObjectKind::PublicData) => {
                if objects.read(OWNER, AID_OBJECT, &mut aid)? != 16 {
                    return Err(ObjectError::Corrupt);
                }
            }
            _ => return Err(ObjectError::Corrupt),
        }
        if aid[..10] != [0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0xff] || aid[14..] != [0; 2] {
            return Err(ObjectError::Corrupt);
        }
        if ecc_only {
            for slot in [Slot::Signature, Slot::Decryption, Slot::Authentication] {
                let tag = ObjectId(slot_tag(slot));
                match objects.kind(OWNER, tag) {
                    Ok(ObjectKind::PublicData) => {}
                    Err(ObjectError::Missing) => return Err(ObjectError::Unsupported),
                    Ok(_) => return Err(ObjectError::Corrupt),
                    Err(error) => return Err(error),
                }
                let mut attributes = [0; 11];
                let n = objects.read(OWNER, tag, &mut attributes)?;
                if !matches!(selected_algorithm(slot, &attributes[..n]), Some(a) if a != KeyAlgorithm::Rsa)
                {
                    return Err(ObjectError::Unsupported);
                }
            }
        }
        Ok(Self {
            objects,
            root,
            entropy,
            rsa,
            #[cfg(feature = "p256-external-point")]
            p256_point: None,
            #[cfg(feature = "p256-external-sign")]
            p256_signer: None,
            #[cfg(feature = "card-external-sha256")]
            pin_hash: None,
            aid,
            staged: false,
            ecc_only,
            #[cfg(feature = "openpgp-restartable-apdu")]
            pending_rsa: None,
            #[cfg(feature = "openpgp-restartable-apdu")]
            pending_private: None,
        })
    }
    #[cfg(feature = "card-external-sha256")]
    pub fn set_pin_hash(&mut self, hash: &'static dyn crate::crypto_service::hash::SharedSha256) {
        self.pin_hash = Some(hash);
    }

    fn digest_pin(&self, admin: bool, input: &[u8]) -> Result<[u8; 32], ObjectError> {
        #[cfg(feature = "card-external-sha256")]
        if let Some(hash) = self.pin_hash {
            return crate::crypto_service::hmac::hmac_sha256_with_hash(
                &mut crate::crypto_service::hash::SharedSha256Adapter(hash),
                &self.root[..],
                &[b"ManeKey OpenPGP PIN v1", &[u8::from(admin)], input],
            )
            .ok_or(ObjectError::Io);
        }
        pin::digest(&self.root, admin, input)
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


    pub fn provision(&mut self, pw1: &[u8], pw3: &[u8]) -> Result<(), ObjectError> {
        if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
            return Err(ObjectError::Denied);
        }
        if self.objects.kind(OWNER, PIN) != Err(ObjectError::Missing) {
            return Err(ObjectError::Denied);
        }
        if self.objects.object_count(OWNER)? != if self.ecc_only { 4 } else { 1 } {
            return Err(ObjectError::Corrupt);
        }
        for slot in [Slot::Signature, Slot::Decryption, Slot::Authentication] {
            if self.objects.kind(OWNER, key_id(slot)) != Err(ObjectError::Missing) {
                return Err(ObjectError::Corrupt);
            }
        }
        let lengths = [pw1.len() as u8, pw3.len() as u8];
        let pw1 = Zeroizing::new(self.digest_pin(false, pw1)?);
        let pw3_hash = Zeroizing::new(self.digest_pin(true, pw3)?);
        let record = pin::initial_record(&pw1, &pw3_hash);
        self.objects.update(
            OWNER,
            &[
                ObjectChange {
                    object: PIN,
                    value: Some((ObjectKind::PrivateState, &record[..])),
                },
                ObjectChange {
                    object: LENGTHS,
                    value: Some((ObjectKind::PrivateState, &lengths)),
                },
            ],
        )
    }


    pub fn initialize_authorized(
        &mut self,
        pw1: &[u8],
        pw3: &[u8],
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        self.consume_maintenance(
            session,
            grant,
            crate::authorization::Operation::Write,
            now_ms,
        )?;
        self.provision(pw1, pw3)
    }


    pub fn reset_authorized(
        &mut self,
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        self.consume_maintenance(
            session,
            grant,
            crate::authorization::Operation::Reset,
            now_ms,
        )?;
        self.objects.begin_transaction(OWNER)?;
        let result = self.reset_objects();
        self.objects.finish_transaction(OWNER, result.is_ok())?;
        result
    }



    pub fn remove_slot_authorized(
        &mut self,
        slot: Slot,
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        let object = key_id(slot);
        let scope = session.current().ok_or(ObjectError::Denied)?;
        if self.staged {
            return Err(ObjectError::Denied);
        }
        crate::authorization::consume_grant(
            grant,
            scope,
            OWNER,
            crate::authorization::Operation::Delete,
            Some(object),
            now_ms,
        )
        .map_err(|_| ObjectError::Denied)?;
        if self.objects.kind(OWNER, object)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let index = match slot {
            Slot::Signature => 0,
            Slot::Decryption => 1,
            Slot::Authentication => 2,
        };
        let fingerprint = [0; 20];
        let timestamp = [0; 4];
        let count = [0; 3];
        let changes = [
            ObjectChange {
                object,
                value: None,
            },
            ObjectChange {
                object: ObjectId(0xc7 + index),
                value: Some((ObjectKind::PublicData, &fingerprint)),
            },
            ObjectChange {
                object: ObjectId(0xce + index),
                value: Some((ObjectKind::PublicData, &timestamp)),
            },
            ObjectChange {
                object: ObjectId(0x93),
                value: Some((ObjectKind::PublicData, &count)),
            },
        ];
        self.objects.update(
            OWNER,
            &changes[..if slot == Slot::Signature { 4 } else { 3 }],
        )
    }

    fn reset_objects(&mut self) -> Result<(), ObjectError> {
        self.objects.reset(OWNER)?;
        self.objects
            .write(OWNER, AID_OBJECT, ObjectKind::PublicData, &self.aid)?;
        if self.ecc_only {
            for slot in [Slot::Signature, Slot::Decryption, Slot::Authentication] {
                self.objects.write(
                    OWNER,
                    ObjectId(slot_tag(slot)),
                    ObjectKind::PublicData,
                    ec_attributes(slot),
                )?;
            }
        }
        Ok(())
    }

    fn consume_maintenance(
        &self,
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        operation: crate::authorization::Operation,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        let scope = session.current().ok_or(ObjectError::Denied)?;
        if self.staged
            || scope.application != OWNER
            || scope.operation != operation
            || scope.object.is_some()
        {
            return Err(ObjectError::Denied);
        }
        grant
            .consume(scope, now_ms)
            .map_err(|_| ObjectError::Denied)
    }
    fn pin_record(&mut self) -> Result<Zeroizing<[u8; pin::RECORD_LEN]>, ObjectError> {
        if self.objects.kind(OWNER, PIN)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut record = Zeroizing::new([0; pin::RECORD_LEN]);
        if self.objects.read(OWNER, PIN, &mut record[..])? != pin::RECORD_LEN {
            return Err(ObjectError::Corrupt);
        }
        pin::validate_record(&record[..])?;
        Ok(record)
    }
    fn lengths(&mut self) -> Result<[u8; 2], ObjectError> {
        let mut lengths = [0; 2];
        if self.objects.kind(OWNER, LENGTHS)? != ObjectKind::PrivateState
            || self.objects.read(OWNER, LENGTHS, &mut lengths)? != 2
            || !(6..=127).contains(&lengths[0])
            || !(8..=127).contains(&lengths[1])
        {
            return Err(ObjectError::Corrupt);
        }
        Ok(lengths)
    }
    fn key_into(&mut self, slot: Slot, secret: &mut [u8; 2048]) -> Result<usize, u16> {
        if self.objects.kind(OWNER, key_id(slot)).map_err(status)? != ObjectKind::PrivateState {
            return Err(0x6581);
        }
        self.objects
            .read(OWNER, key_id(slot), &mut secret[..])
            .map_err(status)
    }
    fn algorithm(&mut self, slot: Slot) -> Result<KeyAlgorithm, u16> {
        let mut attributes = [0; 11];
        let n = data::DataBackend::algorithm_attributes(self, slot_tag(slot), &mut attributes)?;
        selected_algorithm(slot, &attributes[..n]).ok_or(0x6581)
    }
    fn data_or_zero(&mut self, tag: u16, out: &mut [u8], default: usize) -> Result<usize, u16> {
        match self.objects.kind(OWNER, ObjectId(tag)) {
            Err(ObjectError::Missing) => {
                out.get_mut(..default).ok_or(0x6700u16)?.fill(0);
                Ok(default)
            }
            Ok(ObjectKind::PublicData) => {
                self.objects.read(OWNER, ObjectId(tag), out).map_err(status)
            }
            _ => Err(0x6581),
        }
    }
    fn finish_operation(
        &mut self,
        operation: Operation,
        result: &[u8],
        out: &mut [u8],
    ) -> Result<usize, u16> {
        if out.len() < result.len() {
            return Err(0x6700);
        }
        if operation == Operation::Sign {
            let mut count = [0; 3];
            if self.data_or_zero(0x93, &mut count, 3)? != 3 {
                return Err(0x6581);
            }
            let next = u32::from_be_bytes([0, count[0], count[1], count[2]])
                .checked_add(1)
                .filter(|n| *n <= 0xffffff)
                .ok_or(0x6985u16)?;
            self.objects
                .write(
                    OWNER,
                    ObjectId(0x93),
                    ObjectKind::PublicData,
                    &next.to_be_bytes()[1..],
                )
                .map_err(status)?;
        }
        out[..result.len()].copy_from_slice(result);
        Ok(result.len())
    }
    pub fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        let command = crate::frontend::apdu::parse_apdu(command)?;
        if self.staged {
            return Err(0x6985);
        }
        if !matches!(command.ins, 0x20 | 0x24 | 0x2c) {
            self.objects.begin_transaction(OWNER).map_err(status)?;
            self.staged = true;
        }
        Ok(())
    }
    pub fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if self.staged {
            self.staged = false;
            self.objects
                .finish_transaction(OWNER, accepted)
                .map_err(status)?;
        }
        Ok(())
    }
}

impl<S: SnapshotStorage, E: EntropySource, const N: usize>
    SoftwareBackend<S, E, crate::crypto_service::rsa::NoRsa, N>
{


    pub fn open_ecc_only(
        objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        entropy: E,
    ) -> Result<Self, ObjectError> {
        Self::open_inner(
            objects,
            root,
            entropy,
            crate::crypto_service::rsa::NoRsa,
            true,
            true,
        )
    }


    pub fn open_existing_ecc_only(
        objects: ObjectSnapshot<S, N>,
        root: Zeroizing<[u8; 32]>,
        entropy: E,
    ) -> Result<Self, ObjectError> {
        Self::open_inner(
            objects,
            root,
            entropy,
            crate::crypto_service::rsa::NoRsa,
            false,
            true,
        )
    }
}

// A standalone OpenPGP image can use the same mailbox transaction contract as
// the composite image without constructing an unrelated PIV backend.
impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize>
    crate::boundary::apdu_mailbox::ApduContext for SoftwareBackend<S, E, R, N>
{
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        SoftwareBackend::begin_apdu(self, command)
    }

    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        SoftwareBackend::finish_apdu(self, accepted)
    }
}

impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize> pin::Backend
    for SoftwareBackend<S, E, R, N>
{
    type Error = ObjectError;
    fn remaining(&mut self, admin: bool) -> Result<u8, ObjectError> {
        Ok(self.pin_record()?[if admin { 7 } else { 5 }])
    }
    fn retry_limit(&mut self, admin: bool) -> Result<u8, ObjectError> {
        Ok(self.pin_record()?[if admin { 6 } else { 4 }])
    }
    fn matches(&mut self, admin: bool, input: &[u8]) -> Result<bool, ObjectError> {
        let record = self.pin_record()?;
        let digest = Zeroizing::new(self.digest_pin(admin, input)?);
        let offset = if admin { 40 } else { 8 };
        Ok(crate::authorization::pin::verifier_matches(
            &record[offset..offset + 32],
            &digest[..],
        ))
    }
    fn commit_remaining(&mut self, admin: bool, remaining: u8) -> Result<(), ObjectError> {
        let mut record = self.pin_record()?;
        if remaining > 3 {
            return Err(ObjectError::Corrupt);
        }
        record[if admin { 7 } else { 5 }] = remaining;
        self.objects
            .write(OWNER, PIN, ObjectKind::PrivateState, &record[..])
    }
}

impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize>
    data::DataBackend for SoftwareBackend<S, E, R, N>
{
    fn aid(&self) -> &[u8; 16] {
        &self.aid
    }
    fn pw_status(&mut self) -> Result<[u8; 7], u16> {
        let record = self.pin_record().map_err(status)?;
        Ok([
            u8::from(self.multiple_signatures()?),
            127,
            0,
            127,
            record[5],
            0,
            record[7],
        ])
    }
    fn algorithm_attributes_changeable(&self) -> bool {
        !self.ecc_only || cfg!(feature = "openpgp-curve25519")
    }
    fn algorithm_attributes(&mut self, tag: u16, out: &mut [u8]) -> Result<usize, u16> {
        let slot = attribute_slot(tag)?;
        let mut value = [0; 11];
        let n = match self.objects.kind(OWNER, ObjectId(tag)) {
            Err(ObjectError::Missing) => {
                value[..6].copy_from_slice(&super::RSA2048_ATTRIBUTES);
                6
            }
            Ok(ObjectKind::PublicData) => self
                .objects
                .read(OWNER, ObjectId(tag), &mut value)
                .map_err(status)?,
            _ => return Err(0x6581),
        };
        let algorithm = selected_algorithm(slot, &value[..n]).ok_or(0x6581u16)?;
        if self.ecc_only && algorithm == KeyAlgorithm::Rsa {
            return Err(0x6581);
        }
        out.get_mut(..n)
            .ok_or(0x6700u16)?
            .copy_from_slice(&value[..n]);
        Ok(n)
    }
    fn set_algorithm_attributes(&mut self, tag: u16, bytes: &[u8]) -> Result<(), u16> {
        let slot = attribute_slot(tag)?;
        let algorithm = selected_algorithm(slot, bytes).ok_or(0x6a80u16)?;
        if self.ecc_only && algorithm == KeyAlgorithm::Rsa {
            return Err(0x6a80);
        }
        let mut current = [0; 11];
        let n = self.algorithm_attributes(tag, &mut current)?;
        if bytes == &current[..n] {
            return Ok(());
        }
        match self.objects.kind(OWNER, key_id(slot)) {
            Err(ObjectError::Missing) => {}
            Ok(ObjectKind::PrivateState) => return Err(0x6985),
            _ => return Err(0x6581),
        }
        self.objects
            .write(OWNER, ObjectId(tag), ObjectKind::PublicData, bytes)
            .map_err(status)
    }
    fn read_public(&mut self, tag: u16, out: &mut [u8], default: usize) -> Result<usize, u16> {
        self.data_or_zero(tag, out, default)
    }
    fn write_public(&mut self, tag: u16, bytes: &[u8]) -> Result<(), u16> {
        if (0xc1..=0xc3).contains(&tag) {
            return Err(0x6a80);
        }
        if bytes.len() > 16384 {
            return Err(0x6700);
        }
        self.objects
            .write(OWNER, ObjectId(tag), ObjectKind::PublicData, bytes)
            .map_err(status)
    }
}

impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize> Backend
    for SoftwareBackend<S, E, R, N>
{
    fn aid(&self) -> &[u8; 16] {
        &self.aid
    }
    fn read_data(&mut self, tag: u16, out: &mut [u8]) -> Result<usize, u16> {
        data::read(self, tag, out)
    }
    fn write_data(&mut self, tag: u16, bytes: &[u8]) -> Result<(), u16> {
        data::write(self, tag, bytes)
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn begin_key_generation(
        &mut self,
        slot: Slot,
        out: &mut [u8],
    ) -> Result<super::application::KeyGeneration, u16> {
        use super::application::KeyGeneration;
        if self.pending_rsa.is_some() || self.pending_private.is_some() {
            return Err(0x6985);
        }
        if self.algorithm(slot)? != KeyAlgorithm::Rsa {
            return self.public_key(slot, true, out).map(KeyGeneration::Ready);
        }
        if out.len() < 270 {
            return Err(0x6700);
        }
        self.check_existing_rsa(slot)?;
        if !self
            .rsa
            .begin_restartable_generation(RSA)
            .map_err(|_| 0x6581u16)?
        {
            return self.public_key(slot, true, out).map(KeyGeneration::Ready);
        }
        self.pending_rsa = Some(slot);
        Ok(KeyGeneration::Pending)
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn poll_key_generation(&mut self, out: &mut [u8]) -> Option<Result<usize, u16>> {
        let slot = self.pending_rsa?;
        let mut secret = Zeroizing::new([0; 2048]);
        match self.rsa.poll_restartable_generation(
            &mut self.entropy,
            &mut secret[..],
            crate::crypto_service::rsa::RESTARTABLE_GENERATION_APDU_BUDGET,
        ) {
            Ok(None) => None,
            Ok(Some(n)) if n <= secret.len() => {
                self.pending_rsa = None;
                Some(self.store_generated_rsa(slot, &secret[..n], out))
            }
            _ => {
                self.rsa.cancel_restartable_generation();
                self.pending_rsa = None;
                Some(Err(0x6581))
            }
        }
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn cancel_key_generation(&mut self) -> bool {
        self.rsa.cancel_restartable_generation();
        self.pending_rsa = None;
        true
    }
    fn public_key(&mut self, slot: Slot, generate: bool, out: &mut [u8]) -> Result<usize, u16> {
        out.zeroize();
        let algorithm = self.algorithm(slot)?;
        if algorithm != KeyAlgorithm::Rsa {
            #[cfg(not(feature = "p256-compact-card-provider"))]
            use p256::elliptic_curve::sec1::ToSec1Point;
            if out.len()
                < if algorithm == KeyAlgorithm::P256 {
                    70
                } else {
                    37
                }
            {
                return Err(0x6700);
            }
            let secret = if generate {
                let mut scalar = Zeroizing::new([0u8; 32]);
                let mut valid = false;
                for _ in 0..128 {
                    self.entropy
                        .fill_entropy(&mut scalar[..])
                        .map_err(|_| 0x6581u16)?;
                    if algorithm != KeyAlgorithm::P256
                        || crate::crypto_service::p256::p256_private_scalar_is_valid(&scalar)
                    {
                        valid = true;
                        break;
                    }
                }
                if !valid {
                    return Err(0x6581);
                }
                scalar
            } else {
                let mut key = Zeroizing::new([0; 32]);
                if self.objects.kind(OWNER, key_id(slot)).map_err(status)?
                    != ObjectKind::PrivateState
                {
                    return Err(0x6581);
                }
                let n = self
                    .objects
                    .read(OWNER, key_id(slot), &mut key[..])
                    .map_err(|e| {
                        if e == ObjectError::BufferTooSmall {
                            0x6581
                        } else {
                            status(e)
                        }
                    })?;
                if n != 32 {
                    return Err(0x6581);
                }
                let mut scalar = Zeroizing::new([0; 32]);
                scalar.copy_from_slice(&key[..32]);
                scalar
            };
            let n = match algorithm {
                KeyAlgorithm::P256 => {
                    #[cfg(feature = "p256-compact-card-provider")]
                    {
                        let mut point = [0u8; 65];
                        crate::crypto_service::p256::compact_card::public_key(&secret, &mut point)
                            .map_err(|_| 0x6581u16)?;
                        data::ec_public(&point, out)?
                    }
                    #[cfg(all(
                        feature = "p256-external-point",
                        not(feature = "p256-compact-card-provider")
                    ))]
                    if let Some(provider) = self.p256_point {
                        let mut point = [0u8; 65];
                        provider
                            .public_key(&secret, &mut point)
                            .map_err(|_| 0x6581u16)?;
                        data::ec_public(&point, out)?
                    } else {
                        let key =
                            p256::SecretKey::from_slice(&secret[..]).map_err(|_| 0x6581u16)?;
                        let point = key.public_key().to_sec1_point(false);
                        data::ec_public(point.as_bytes(), out)?
                    }
                    #[cfg(not(any(
                        feature = "p256-external-point",
                        feature = "p256-compact-card-provider"
                    )))]
                    {
                        let key =
                            p256::SecretKey::from_slice(&secret[..]).map_err(|_| 0x6581u16)?;
                        let point = key.public_key().to_sec1_point(false);
                        data::ec_public(point.as_bytes(), out)?
                    }
                }
                #[cfg(feature = "openpgp-curve25519")]
                KeyAlgorithm::Ed25519 => {
                    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
                    data::ec_public(key.verifying_key().as_bytes(), out)?
                }
                #[cfg(feature = "openpgp-curve25519")]
                KeyAlgorithm::X25519 => {
                    let key = x25519_dalek::StaticSecret::from(*secret);
                    data::ec_public(x25519_dalek::PublicKey::from(&key).as_bytes(), out)?
                }
                KeyAlgorithm::Rsa => return Err(0x6581),
            };
            if generate {
                let index = match slot {
                    Slot::Signature => 0,
                    Slot::Decryption => 1,
                    Slot::Authentication => 2,
                };
                let fingerprint = [0; 20];
                let timestamp = [0; 4];
                let count = [0; 3];
                let changes = [
                    ObjectChange {
                        object: key_id(slot),
                        value: Some((ObjectKind::PrivateState, &secret[..])),
                    },
                    ObjectChange {
                        object: ObjectId(0xc7 + index),
                        value: Some((ObjectKind::PublicData, &fingerprint)),
                    },
                    ObjectChange {
                        object: ObjectId(0xce + index),
                        value: Some((ObjectKind::PublicData, &timestamp)),
                    },
                    ObjectChange {
                        object: ObjectId(0x93),
                        value: Some((ObjectKind::PublicData, &count)),
                    },
                ];
                self.objects
                    .update(
                        OWNER,
                        &changes[..if slot == Slot::Signature { 4 } else { 3 }],
                    )
                    .map_err(status)?;
            }
            return Ok(n);
        }
        self.rsa_public_key(slot, generate, out)
    }
    fn operate(
        &mut self,
        operation: Operation,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, u16> {
        out.zeroize();
        #[cfg(feature = "openpgp-restartable-apdu")]
        if self.pending_rsa.is_some() || self.pending_private.is_some() {
            return Err(0x6985);
        }
        let slot = match operation {
            Operation::Sign => Slot::Signature,
            Operation::Authenticate => Slot::Authentication,
            Operation::Decipher => Slot::Decryption,
        };
        let algorithm = self.algorithm(slot)?;
        if algorithm == KeyAlgorithm::Rsa && out.len() < 256 {
            return Err(0x6700);
        }
        if algorithm == KeyAlgorithm::Rsa {
            return self.rsa_operation(slot, operation, input, out);
        }
        let mut secret = Zeroizing::new([0; 32]);
        if self.objects.kind(OWNER, key_id(slot)).map_err(status)? != ObjectKind::PrivateState {
            return Err(0x6581);
        }
        let size = self
            .objects
            .read(OWNER, key_id(slot), &mut secret[..])
            .map_err(|e| {
                if e == ObjectError::BufferTooSmall {
                    0x6581
                } else {
                    status(e)
                }
            })?;
        // RSA returns above; the remaining ECC operations produce at most 64 bytes.
        let mut result = Zeroizing::new([0; 64]);
        let n = if algorithm == KeyAlgorithm::P256 {
            #[cfg(not(feature = "p256-compact-card-provider"))]
            use p256::ecdsa::Signature;
            #[cfg(not(any(
                feature = "p256-compact-card-provider",
                feature = "p256-scalar-signing"
            )))]
            use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
            if size != 32 {
                return Err(0x6581);
            }
            if operation == Operation::Decipher {
                let point = data::ecdh_public_input(input)?;
                #[cfg(feature = "p256-compact-card-provider")]
                crate::crypto_service::p256::compact_card::ecdh(
                    &secret,
                    point,
                    (&mut result[..32]).try_into().unwrap(),
                )
                .map_err(|error| match error {
                    crate::crypto_service::CryptoError::InvalidSignature => 0x6a80u16,
                    _ => 0x6581u16,
                })?;
                #[cfg(not(feature = "p256-compact-card-provider"))]
                let peer = p256::PublicKey::from_sec1_bytes(point).map_err(|_| 0x6a80u16)?;
                #[cfg(all(
                    feature = "p256-external-point",
                    not(feature = "p256-compact-card-provider")
                ))]
                if let Some(provider) = self.p256_point {
                    use p256::elliptic_curve::sec1::ToSec1Point;
                    let mut shared = Zeroizing::new([0u8; 32]);
                    let canonical = peer.to_sec1_point(false);
                    let peer_bytes: &[u8; 65] =
                        canonical.as_bytes().try_into().map_err(|_| 0x6a80u16)?;
                    provider
                        .ecdh(&secret, peer_bytes, &mut shared)
                        .map_err(|_| 0x6581u16)?;
                    result[..32].copy_from_slice(&shared[..]);
                } else {
                    let key =
                        p256::SecretKey::from_slice(&secret[..size]).map_err(|_| 0x6581u16)?;
                    let shared =
                        p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
                    result[..32].copy_from_slice(shared.raw_secret_bytes());
                }
                #[cfg(not(any(
                    feature = "p256-external-point",
                    feature = "p256-compact-card-provider"
                )))]
                {
                    let key =
                        p256::SecretKey::from_slice(&secret[..size]).map_err(|_| 0x6581u16)?;
                    let shared =
                        p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
                    result[..32].copy_from_slice(shared.raw_secret_bytes());
                }
                32
            } else {
                if !matches!(input.len(), 20 | 28 | 32 | 48 | 64) {
                    return Err(0x6a80);
                }
                #[cfg(feature = "p256-compact-card-provider")]
                crate::crypto_service::p256::compact_card::sign_raw(&secret, input, &mut result)
                    .map_err(|_| 0x6581u16)?;
                #[cfg(all(
                    not(feature = "p256-compact-card-provider"),
                    feature = "p256-scalar-signing"
                ))]
                let software_sign = || {
                    crate::crypto_service::p256::sign_prehash(&secret, input).map_err(|_| 0x6581u16)
                };
                #[cfg(not(any(
                    feature = "p256-compact-card-provider",
                    feature = "p256-scalar-signing"
                )))]
                let software_sign = || {
                    let key = SigningKey::from_slice(&secret[..size]).map_err(|_| 0x6581u16)?;
                    key.sign_prehash(input).map_err(|_| 0x6581u16)
                };
                #[cfg(all(
                    feature = "p256-external-sign",
                    not(feature = "p256-compact-card-provider")
                ))]
                let signature: Signature = match self.p256_signer {
                    Some(signer) => signer.sign(&secret, input).map_err(|_| 0x6581u16)?,
                    None => software_sign()?,
                };
                #[cfg(not(any(
                    feature = "p256-external-sign",
                    feature = "p256-compact-card-provider"
                )))]
                let signature: Signature = software_sign()?;
                #[cfg(not(feature = "p256-compact-card-provider"))]
                result.copy_from_slice(&signature.to_bytes());
                64
            }
        } else if algorithm != KeyAlgorithm::Rsa {
            #[cfg(feature = "openpgp-curve25519")]
            {
                if size != 32 {
                    return Err(0x6581);
                }
                let private: &[u8; 32] = secret[..size].try_into().map_err(|_| 0x6581u16)?;
                match algorithm {
                    KeyAlgorithm::Ed25519 => {
                        use ed25519_dalek::Signer;
                        if (operation == Operation::Sign
                            && !matches!(input.len(), 20 | 28 | 32 | 48 | 64))
                            || (operation == Operation::Authenticate
                                && (input.is_empty() || input.len() > 4096))
                        {
                            return Err(0x6a80);
                        }
                        let signature = ed25519_dalek::SigningKey::from_bytes(private).sign(input);
                        result[..64].copy_from_slice(&signature.to_bytes());
                        64
                    }
                    KeyAlgorithm::X25519 => {
                        let point = data::ecdh_public_input(input)?;
                        let point: [u8; 32] = point.try_into().map_err(|_| 0x6a80u16)?;
                        let key = x25519_dalek::StaticSecret::from(*private);
                        let shared = key.diffie_hellman(&x25519_dalek::PublicKey::from(point));
                        if !shared.was_contributory() {
                            return Err(0x6a80);
                        }
                        result[..32].copy_from_slice(shared.as_bytes());
                        32
                    }
                    _ => return Err(0x6581),
                }
            }
            #[cfg(not(feature = "openpgp-curve25519"))]
            {
                return Err(0x6581);
            }
        } else {
            return Err(0x6581);
        };
        self.finish_operation(operation, result.get(..n).ok_or(0x6581u16)?, out)
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn begin_operation(
        &mut self,
        operation: Operation,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<super::application::OperationResult, u16> {
        use super::application::OperationResult;
        use crate::crypto_service::rsa::RestartablePrivateOperation;
        out.zeroize();
        if self.pending_rsa.is_some() || self.pending_private.is_some() {
            return Err(0x6985);
        }
        let slot = match operation {
            Operation::Sign => Slot::Signature,
            Operation::Authenticate => Slot::Authentication,
            Operation::Decipher => Slot::Decryption,
        };
        if self.algorithm(slot)? != KeyAlgorithm::Rsa {
            return self
                .operate(operation, input, out)
                .map(OperationResult::Ready);
        }
        if out.len() < 256 {
            return Err(0x6700);
        }
        let (kind, message) = if operation == Operation::Decipher {
            if input.len() != 257 || input[0] != 0 {
                return Err(0x6a80);
            }
            (RestartablePrivateOperation::DecryptPkcs1v15, &input[1..])
        } else {
            if input.is_empty() || input.len() > 102 {
                return Err(0x6a80);
            }
            (RestartablePrivateOperation::SignDigestInfo, input)
        };
        let mut secret = Zeroizing::new([0; 2048]);
        let len = self.key_into(slot, &mut secret)?;
        let started = match self
            .rsa
            .begin_restartable_private(RSA, kind, &secret[..len], message)
        {
            Ok(started) => started,
            Err(_) => {
                self.rsa.cancel_restartable_private();
                return Err(0x6581);
            }
        };
        if !started {
            drop(secret);
            return self
                .operate(operation, input, out)
                .map(OperationResult::Ready);
        }
        self.pending_private = Some(operation);
        Ok(OperationResult::Pending)
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn poll_operation(&mut self, out: &mut [u8]) -> Option<Result<usize, u16>> {
        out.zeroize();
        let operation = self.pending_private?;
        let mut result = Zeroizing::new([0; 256]);
        match self.rsa.poll_restartable_private(
            &mut self.entropy,
            &mut result[..],
            crate::crypto_service::rsa::RESTARTABLE_PRIVATE_APDU_BUDGET,
        ) {
            Ok(None) => None,
            Ok(Some(n)) if n <= result.len() && (operation == Operation::Decipher || n == 256) => {
                self.pending_private = None;
                Some(self.finish_operation(operation, &result[..n], out))
            }
            _ => {
                self.rsa.cancel_restartable_private();
                self.pending_private = None;
                Some(Err(0x6581))
            }
        }
    }
    #[cfg(feature = "openpgp-restartable-apdu")]
    fn cancel_operation(&mut self) -> bool {
        self.rsa.cancel_restartable_private();
        self.pending_private = None;
        true
    }
    fn multiple_signatures(&mut self) -> Result<bool, u16> {
        let mut value = [0];
        if self.data_or_zero(0xc4, &mut value, 1)? != 1 || value[0] > 1 {
            return Err(0x6581);
        }
        Ok(value[0] != 0)
    }
    fn change_pin(&mut self, reference: pin::Reference, bytes: &[u8]) -> Result<(), u16> {
        let admin = reference.is_admin();
        let index = usize::from(admin);
        let mut lengths = self.lengths().map_err(status)?;
        let split = lengths[index] as usize;
        let minimum = if admin { 8 } else { 6 };
        if bytes.len() < split + minimum || bytes.len() > split + 127 {
            return Err(0x6700);
        }
        let (old, new) = bytes.split_at(split);
        let mut session = pin::Session::new();
        match session
            .verify(self, reference, old)
            .map_err(|_| 0x6581u16)?
        {
            PinAttempt::Matched => {}
            PinAttempt::Blocked => return Err(0x6983),
            PinAttempt::Mismatched { remaining } => return Err(0x63c0 | u16::from(remaining)),
        }
        let mut record = self.pin_record().map_err(status)?;
        let offset = if admin { 40 } else { 8 };
        record[offset..offset + 32].copy_from_slice(&self.digest_pin(admin, new).map_err(status)?);
        lengths[index] = new.len() as u8;
        self.objects
            .update(
                OWNER,
                &[
                    ObjectChange {
                        object: PIN,
                        value: Some((ObjectKind::PrivateState, &record[..])),
                    },
                    ObjectChange {
                        object: LENGTHS,
                        value: Some((ObjectKind::PrivateState, &lengths)),
                    },
                ],
            )
            .map_err(status)
    }
    fn reset_pw1(&mut self, new: &[u8]) -> Result<(), u16> {
        if !(6..=127).contains(&new.len()) {
            return Err(0x6700);
        }
        let mut record = self.pin_record().map_err(status)?;
        let mut lengths = self.lengths().map_err(status)?;
        record[8..40].copy_from_slice(&self.digest_pin(false, new).map_err(status)?);
        record[5] = record[4];
        lengths[0] = new.len() as u8;
        self.objects
            .update(
                OWNER,
                &[
                    ObjectChange {
                        object: PIN,
                        value: Some((ObjectKind::PrivateState, &record[..])),
                    },
                    ObjectChange {
                        object: LENGTHS,
                        value: Some((ObjectKind::PrivateState, &lengths)),
                    },
                ],
            )
            .map_err(status)
    }
    fn terminated(&mut self) -> Result<bool, u16> {
        match self.objects.kind(OWNER, TERMINATED) {
            Err(ObjectError::Missing) => Ok(false),
            Ok(ObjectKind::PrivateState) => {
                let mut value = [0];
                if self
                    .objects
                    .read(OWNER, TERMINATED, &mut value)
                    .map_err(status)?
                    != 1
                    || value[0] > 1
                {
                    return Err(0x6581);
                }
                Ok(value[0] != 0)
            }
            _ => Err(0x6581),
        }
    }
    fn terminate(&mut self) -> Result<(), u16> {
        self.objects
            .write(OWNER, TERMINATED, ObjectKind::PrivateState, &[1])
            .map_err(status)
    }
    fn activate(&mut self) -> Result<(), u16> {
        if self.terminated()? {
            let own_transaction = !self.staged;
            if own_transaction {
                self.objects.begin_transaction(OWNER).map_err(status)?;
            }
            let result = self.reset_objects();
            if own_transaction {
                self.objects
                    .finish_transaction(OWNER, result.is_ok())
                    .map_err(status)?;
            }
            result.map_err(status)?;
        }
        Ok(())
    }
}
