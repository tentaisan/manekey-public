

use crate::authorization::pin::{PinAttempt, attempt};

pub const RECORD_LEN: usize = 72;

pub fn initial_record(pw1: &[u8; 32], pw3: &[u8; 32]) -> zeroize::Zeroizing<[u8; RECORD_LEN]> {
    let mut record = zeroize::Zeroizing::new([0; RECORD_LEN]);
    record[..4].copy_from_slice(b"OPW1");
    record[4..8].copy_from_slice(&[3, 3, 3, 3]);
    record[8..40].copy_from_slice(pw1);
    record[40..].copy_from_slice(pw3);
    record
}

pub fn validate_record(record: &[u8]) -> Result<(), crate::application::ObjectError> {
    if record.len() != RECORD_LEN
        || &record[..4] != b"OPW1"
        || record[4] != 3
        || record[6] != 3
        || record[5] > 3
        || record[7] > 3
    {
        return Err(crate::application::ObjectError::Corrupt);
    }
    Ok(())
}

pub fn digest(
    root: &[u8; 32],
    admin: bool,
    input: &[u8],
) -> Result<[u8; 32], crate::application::ObjectError> {
    crate::crypto_service::hmac::hmac_sha256_with_hash(
        &mut crate::crypto_service::hash::SoftwareSha256,
        root,
        &[b"ManeKey OpenPGP PIN v1", &[u8::from(admin)], input],
    )
    .ok_or(crate::application::ObjectError::Io)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reference {
    Signature,
    Other,
    Admin,
}

impl Reference {
    pub const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x81 => Some(Self::Signature),
            0x82 => Some(Self::Other),
            0x83 => Some(Self::Admin),
            _ => None,
        }
    }

    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}



pub trait Backend {
    type Error;
    fn remaining(&mut self, admin: bool) -> Result<u8, Self::Error>;
    fn matches(&mut self, admin: bool, input: &[u8]) -> Result<bool, Self::Error>;
    fn retry_limit(&mut self, admin: bool) -> Result<u8, Self::Error>;
    fn commit_remaining(&mut self, admin: bool, remaining: u8) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Faulted,
    Backend(E),
}

#[derive(Default)]
pub struct Session {
    signature: bool,
    other: bool,
    admin: bool,
    faulted: bool,
}

impl Session {
    pub const fn new() -> Self {
        Self {
            signature: false,
            other: false,
            admin: false,
            faulted: false,
        }
    }

    pub fn verified(&self, reference: Reference) -> bool {
        !self.faulted
            && match reference {
                Reference::Signature => self.signature,
                Reference::Other => self.other,
                Reference::Admin => self.admin,
            }
    }

    pub fn clear(&mut self) {
        self.signature = false;
        self.other = false;
        self.admin = false;
    }

    pub fn revoke(&mut self, reference: Reference) {
        match reference {
            Reference::Signature => self.signature = false,
            Reference::Other => self.other = false,
            Reference::Admin => self.admin = false,
        }
    }


    pub fn signature_completed(&mut self, multiple_signatures: bool) {
        if !multiple_signatures {
            self.signature = false;
        }
    }

    pub fn verify<B: Backend>(
        &mut self,
        backend: &mut B,
        reference: Reference,
        input: &[u8],
    ) -> Result<PinAttempt, Error<B::Error>> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        self.revoke(reference);
        let result = (|| {
            let remaining = backend.remaining(reference.is_admin())?;
            let result = attempt(remaining, || backend.matches(reference.is_admin(), input))?;
            let next = match result {
                PinAttempt::Matched => backend.retry_limit(reference.is_admin())?,
                PinAttempt::Mismatched { remaining } => remaining,
                PinAttempt::Blocked => return Ok(result),
            };
            backend.commit_remaining(reference.is_admin(), next)?;
            Ok(result)
        })();
        match result {
            Ok(PinAttempt::Matched) if !self.faulted => match reference {
                Reference::Signature => self.signature = true,
                Reference::Other => self.other = true,
                Reference::Admin => self.admin = true,
            },
            Err(_) => {
                self.clear();
                self.faulted = true;
            }
            Ok(PinAttempt::Blocked | PinAttempt::Mismatched { .. }) if !reference.is_admin() => {
                self.signature = false;
                self.other = false;
            }
            _ => {}
        }
        result.map_err(Error::Backend)
    }
}
