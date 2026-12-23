use super::{Interface, PinBackend};
use crate::{
    application::{
        ApplicationId, ApplicationObjects, ObjectBackend, ObjectError, ObjectId, ObjectKind,
    },
    authorization::{AuthorizationGrant, AuthorizationSession, Operation},
    crypto_service::aes::Aes256BlockBackend,
    frontend::{apdu::CommandApdu, tlv},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const ADMIN_KEY_OBJECT: ObjectId = ObjectId(0xf001);
const CHALLENGE_MS: u64 = 30_000;


pub trait AdminBackend: PinBackend {

    fn admin_random(&mut self) -> Result<[u8; 16], ObjectError>;
    fn admin_encrypt(&mut self, input: &[u8; 16]) -> Result<[u8; 16], ObjectError>;
    fn now_ms(&self) -> u64;

    fn validate_certificate(&mut self, _slot: super::Slot, _der: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Unsupported)
    }
}


pub fn encrypt_admin_block<B: ObjectBackend, A: Aes256BlockBackend>(
    backend: &mut B,
    aes: &mut A,
    input: &[u8; 16],
) -> Result<[u8; 16], ObjectError> {
    if backend.kind(ApplicationId::Piv, ADMIN_KEY_OBJECT)? != ObjectKind::PrivateState {
        return Err(ObjectError::Denied);
    }
    let mut record = Zeroizing::new([0; 36]);
    let length = ApplicationObjects::new(backend, ApplicationId::Piv)
        .read_state(ADMIN_KEY_OBJECT, &mut record[..])?;
    if length != 36 || &record[..4] != b"PVA1" {
        return Err(ObjectError::Corrupt);
    }
    let key: &[u8; 32] = record[4..].try_into().map_err(|_| ObjectError::Corrupt)?;
    let mut block = Zeroizing::new(*input);
    aes.encrypt_block(key, &mut block)
        .map_err(|_| ObjectError::Io)?;
    Ok(*block)
}

pub(super) fn provision<B: AdminBackend>(
    backend: &mut B,
    key: &[u8; 32],
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    let scope = session.current().ok_or(ObjectError::Denied)?;
    if scope.application != ApplicationId::Piv
        || scope.operation != Operation::Write
        || scope.object != Some(ADMIN_KEY_OBJECT)
    {
        return Err(ObjectError::Denied);
    }
    match backend.kind(ApplicationId::Piv, ADMIN_KEY_OBJECT) {
        Err(ObjectError::Missing) => {}
        Ok(_) => return Err(ObjectError::Denied),
        Err(error) => return Err(error),
    }
    let mut record = Zeroizing::new([0; 36]);
    record[..4].copy_from_slice(b"PVA1");
    record[4..].copy_from_slice(key);
    ApplicationObjects::new(backend, ApplicationId::Piv).write_authorized(
        ADMIN_KEY_OBJECT,
        ObjectKind::PrivateState,
        &record[..],
        grant,
        scope,
        now_ms,
    )
}

pub(super) struct AdminSession {
    authenticated: bool,
    pending: Option<crate::authorization::challenge::OneShotChallenge<([u8; 16], bool)>>,
}

impl AdminSession {
    pub const fn new() -> Self {
        Self {
            authenticated: false,
            pending: None,
        }
    }
    pub const fn authenticated(&self) -> bool {
        self.authenticated
    }
    pub fn cancel_challenge(&mut self) {
        self.pending = None;
    }
    pub fn disconnect(&mut self) {
        self.cancel_challenge();
        self.authenticated = false;
    }

    pub fn command<B: AdminBackend>(
        &mut self,
        backend: &mut B,
        interface: Interface,
        command: CommandApdu<'_>,
        output: &mut [u8],
    ) -> Result<usize, u16> {
        let result = self.exchange(backend, interface, command, output);
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn exchange<B: AdminBackend>(
        &mut self,
        backend: &mut B,
        interface: Interface,
        command: CommandApdu<'_>,
        output: &mut [u8],
    ) -> Result<usize, u16> {
        if interface != Interface::Contact {
            return Err(0x6a81);
        }
        if command.p1 != 0x0c {
            return Err(0x6a80);
        }
        if command.p2 != 0x9b {
            return Err(0x6a88);
        }
        let (template, rest) = tlv::take(command.data).map_err(|_| 0x6a80u16)?;
        if template.tag != 0x7c || !rest.is_empty() {
            return Err(0x6a80);
        }
        let mut fields = template.value;
        let mut count = 0;
        while !fields.is_empty() {
            let (field, rest) = tlv::take(fields).map_err(|_| 0x6a80u16)?;
            if ![0x80, 0x81, 0x82].contains(&field.tag) {
                return Err(0x6a80);
            }
            count += 1;
            fields = rest;
        }
        let witness = tlv::unique(template.value, 0x80).map_err(|_| 0x6a80u16)?;
        let challenge = tlv::unique(template.value, 0x81).map_err(|_| 0x6a80u16)?;
        let response = tlv::unique(template.value, 0x82).map_err(|_| 0x6a80u16)?;
        let start_mutual = count == 1 && witness == Some(&[][..]);
        let start_external = count == 1 && challenge == Some(&[][..]);
        if start_mutual || start_external {
            self.disconnect();
            if output.len() < 20 {
                return Err(0x6a84);
            }
            let issued = backend.now_ms();
            issued.checked_add(CHALLENGE_MS).ok_or(0x6581u16)?;
            let random = Zeroizing::new(backend.admin_random().map_err(|_| 0x6581u16)?);
            let encrypted = backend.admin_encrypt(&random).map_err(error_status)?;
            self.pending = Some(
                crate::authorization::challenge::OneShotChallenge::new(
                    (if start_mutual { *random } else { encrypted }, start_mutual),
                    issued,
                    CHALLENGE_MS,
                )
                .map_err(|_| 0x6581u16)?,
            );
            return reply(
                if start_mutual { 0x80 } else { 0x81 },
                if start_mutual { &encrypted } else { &random },
                output,
            );
        }
        let pending = self
            .pending
            .take()
            .ok_or(0x6985u16)?
            .consume(backend.now_ms())
            .map_err(|_| 0x6985u16)?;
        if !pending.1 {
            let proof = response
                .filter(|proof| proof.len() == 16)
                .ok_or(0x6a80u16)?;
            if count != 1 || !bool::from(proof.ct_eq(&pending.0[..])) {
                return Err(0x6982);
            }
            self.authenticated = true;
            return Ok(0);
        }
        let proof = witness.filter(|proof| proof.len() == 16).ok_or(0x6a80u16)?;
        let challenge = challenge.filter(|data| data.len() == 16).ok_or(0x6a80u16)?;
        if response.is_some_and(|data| !data.is_empty()) || !bool::from(proof.ct_eq(&pending.0[..]))
        {
            return Err(0x6982);
        }
        let challenge: &[u8; 16] = challenge.try_into().map_err(|_| 0x6a80u16)?;
        let encrypted = backend.admin_encrypt(challenge).map_err(error_status)?;
        let length = reply(0x82, &encrypted, output)?;
        self.authenticated = true;
        Ok(length)
    }
}

fn error_status(error: ObjectError) -> u16 {
    match error {
        ObjectError::Missing => 0x6a88,
        ObjectError::Denied => 0x6982,
        _ => 0x6581,
    }
}
fn reply(tag: u8, bytes: &[u8; 16], output: &mut [u8]) -> Result<usize, u16> {
    if output.len() < 20 {
        return Err(0x6a84);
    }
    output[..4].copy_from_slice(&[0x7c, 0x12, tag, 0x10]);
    output[4..20].copy_from_slice(bytes);
    Ok(20)
}
