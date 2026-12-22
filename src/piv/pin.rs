use super::Interface;
use crate::{
    application::{
        ApplicationId, ApplicationObjects, ObjectBackend, ObjectError, ObjectId, ObjectKind,
    },
    authorization::{
        AuthorizationGrant, AuthorizationSession,
        pin::{self, PinAttempt},
    },
    frontend::apdu::CommandApdu,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;


pub const PIN_STATE_OBJECT: ObjectId = ObjectId(0xf000);
const RECORD_LEN: usize = 72;


pub trait PinBackend: ObjectBackend {
    fn pin_digest(&mut self, reference: u8, padded: &[u8; 8]) -> Result<[u8; 32], ObjectError>;
}


pub fn protect_pin(root: &[u8; 32], reference: u8, padded: &[u8; 8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(root).expect("fixed HMAC key size");
    mac.update(b"ManeKey PIV PIN protector v1");
    mac.update(&[reference]);
    mac.update(padded);
    mac.finalize().into_bytes().into()
}

pub(super) fn valid_pin(pin: &[u8]) -> bool {
    if pin.len() != 8 {
        return false;
    }
    let length = pin.iter().position(|byte| *byte == 0xff).unwrap_or(8);
    (6..=8).contains(&length)
        && pin[..length].iter().all(u8::is_ascii_digit)
        && pin[length..].iter().all(|byte| *byte == 0xff)
}

fn load<B: PinBackend>(backend: &mut B) -> Result<Zeroizing<[u8; RECORD_LEN]>, ObjectError> {
    if backend.kind(ApplicationId::Piv, PIN_STATE_OBJECT)? != ObjectKind::PrivateState {
        return Err(ObjectError::Denied);
    }
    let mut record = Zeroizing::new([0; RECORD_LEN]);
    let length = ApplicationObjects::new(backend, ApplicationId::Piv)
        .read_state(PIN_STATE_OBJECT, &mut record[..])?;
    if length != RECORD_LEN
        || &record[..4] != b"PVP1"
        || !(1..=10).contains(&record[4])
        || !(1..=10).contains(&record[6])
        || record[5] > record[4]
        || record[7] > record[6]
    {
        return Err(ObjectError::Corrupt);
    }
    Ok(record)
}

pub(super) fn provision<B: PinBackend>(
    backend: &mut B,
    pin: &[u8; 8],
    puk: &[u8; 8],
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    let scope = session.current().ok_or(ObjectError::Denied)?;
    if scope.application != ApplicationId::Piv
        || scope.operation != crate::authorization::Operation::Write
        || scope.object != Some(PIN_STATE_OBJECT)
    {
        return Err(ObjectError::Denied);
    }
    if !valid_pin(pin) {
        return Err(ObjectError::Corrupt);
    }
    match backend.kind(ApplicationId::Piv, PIN_STATE_OBJECT) {
        Err(ObjectError::Missing) => {}
        Ok(_) => return Err(ObjectError::Denied),
        Err(error) => return Err(error),
    }
    let record = initial_record(backend, pin, puk)?;
    ApplicationObjects::new(backend, ApplicationId::Piv).write_authorized(
        PIN_STATE_OBJECT,
        ObjectKind::PrivateState,
        &record[..],
        grant,
        scope,
        now_ms,
    )
}

pub(super) fn initial_record<B: PinBackend>(
    backend: &mut B,
    pin: &[u8; 8],
    puk: &[u8; 8],
) -> Result<Zeroizing<[u8; RECORD_LEN]>, ObjectError> {
    if !valid_pin(pin) {
        return Err(ObjectError::Corrupt);
    }
    let mut record = Zeroizing::new([0; RECORD_LEN]);
    record[..4].copy_from_slice(b"PVP1");
    record[4..8].copy_from_slice(&[3, 3, 3, 3]);
    record[8..40].copy_from_slice(&backend.pin_digest(0x80, pin)?);
    record[40..72].copy_from_slice(&backend.pin_digest(0x81, puk)?);
    Ok(record)
}

pub(super) struct PinSession {
    verified: bool,
    faulted: bool,
}
impl PinSession {
    pub const fn new() -> Self {
        Self {
            verified: false,
            faulted: false,
        }
    }
    pub const fn verified(&self) -> bool {
        self.verified && !self.faulted
    }
    pub fn disconnect(&mut self) {
        self.verified = false;
    }

    fn persist<B: PinBackend>(&mut self, backend: &mut B, record: &[u8]) -> Result<(), u16> {
        if ApplicationObjects::new(backend, ApplicationId::Piv)
            .write(PIN_STATE_OBJECT, ObjectKind::PrivateState, record)
            .is_err()
        {
            self.verified = false;
            self.faulted = true;
            return Err(0x6581);
        }
        Ok(())
    }

    pub fn command<B: PinBackend>(
        &mut self,
        backend: &mut B,
        interface: Interface,
        command: CommandApdu<'_>,
    ) -> u16 {
        if interface != Interface::Contact {
            return 0x6a81;
        }
        let reference = command.p2;
        let unblock = command.ins == 0x2c;
        let verify = command.ins == 0x20;
        if (verify || unblock) && reference != 0x80
            || !verify && !unblock && ![0x80, 0x81].contains(&reference)
        {
            return 0x6a88;
        }
        if command.p1 != 0 && !(verify && command.p1 == 0xff) {
            return 0x6a86;
        }
        if command.le.is_some() {
            return 0x6700;
        }
        if verify && command.p1 == 0xff && !command.data.is_empty() {
            return 0x6a80;
        }
        if self.faulted {
            return 0x6581;
        }
        let mut record = match load(backend) {
            Ok(record) => record,
            Err(ObjectError::Missing) => {
                self.verified = false;
                return 0x6a88;
            }
            Err(_) => {
                self.verified = false;
                self.faulted = true;
                return 0x6581;
            }
        };
        if verify && command.p1 == 0xff {
            self.verified = false;
            return 0x9000;
        }
        if verify && command.data.is_empty() {
            return if self.verified {
                0x9000
            } else {
                0x63c0 | record[5] as u16
            };
        }
        let needed = if verify { 8 } else { 16 };
        if command.data.len() != needed {
            return 0x6a80;
        }
        let comparison_ref = if unblock { 0x81 } else { reference };
        let counter = if comparison_ref == 0x80 { 5 } else { 7 };
        let digest_offset = if comparison_ref == 0x80 { 8 } else { 40 };
        if record[counter] == 0 {
            return 0x6983;
        }
        if comparison_ref == 0x80 && !valid_pin(&command.data[..8]) {
            return 0x6a80;
        }
        if !verify && (unblock || reference == 0x80) && !valid_pin(&command.data[8..]) {
            return 0x6a80;
        }
        let candidate: &[u8; 8] = command.data[..8]
            .try_into()
            .expect("checked PIN field length");
        let attempt = match pin::attempt(record[counter], || {
            let digest = Zeroizing::new(backend.pin_digest(comparison_ref, candidate)?);
            Ok::<_, ObjectError>(pin::verifier_matches(
                &record[digest_offset..digest_offset + 32],
                &digest[..],
            ))
        }) {
            Ok(PinAttempt::Blocked) => return 0x6983,
            Ok(attempt) => attempt,
            Err(_) => {
                self.verified = false;
                self.faulted = true;
                return 0x6581;
            }
        };
        if let PinAttempt::Mismatched { remaining } = attempt {
            record[counter] = remaining;
            if comparison_ref == 0x80 || unblock {
                self.verified = false;
            }
            if let Err(status) = self.persist(backend, &record[..]) {
                return status;
            }
            return 0x63c0 | record[counter] as u16;
        }
        if !verify {
            let new: &[u8; 8] = command.data[8..]
                .try_into()
                .expect("checked new reference length");
            let target_ref = if unblock { 0x80 } else { reference };
            let replacement = match backend.pin_digest(target_ref, new) {
                Ok(digest) => Zeroizing::new(digest),
                Err(_) => {
                    self.verified = false;
                    self.faulted = true;
                    return 0x6581;
                }
            };
            let offset = if target_ref == 0x80 { 8 } else { 40 };
            record[offset..offset + 32].copy_from_slice(&replacement[..]);
            if unblock {
                record[5] = record[4];
            }
        }
        record[counter] = record[counter - 1];
        if let Err(status) = self.persist(backend, &record[..]) {
            return status;
        }
        if !unblock && reference == 0x80 {
            self.verified = true;
        }
        0x9000
    }
}
