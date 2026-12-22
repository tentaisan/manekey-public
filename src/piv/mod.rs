

use crate::application::{ApplicationId, ApplicationObjects, ObjectBackend, ObjectError, ObjectId};
use crate::frontend::{
    apdu::{ApduHandler, ApduOutcome, ApduReply, CommandApdu, parse_apdu},
    tlv,
};
use zeroize::Zeroize;

mod pin;
pub use pin::{PIN_STATE_OBJECT, PinBackend, protect_pin};
mod admin;
pub use admin::{ADMIN_KEY_OBJECT, AdminBackend, encrypt_admin_block};
mod certificate;
pub use certificate::Slot;


#[cfg(feature = "experimental-piv-pqc")]
pub mod experimental;
mod key;
pub mod maintenance;
#[cfg(feature = "piv-p256")]
pub mod p256_backend;
#[cfg(feature = "piv-p384-experimental")]
pub use key::P384Operations;
pub use key::{KeyAlgorithm, KeyBackend, KeyGeneration, KeyOperation, PrivateOperationResult};

pub const AID: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];
pub const VERSIONLESS_AID: &[u8] = AID.split_at(9).0;


pub fn valid_initial_pin(pin: &[u8; 8]) -> bool {
    pin::valid_pin(pin)
}


pub fn is_rsa_key_generation_apdu(raw: &[u8]) -> bool {
    let Ok(command) = parse_apdu(raw) else {
        return false;
    };
    command.cla == 0
        && command.ins == 0x47
        && command.p1 == 0
        && matches!(command.data, [0xac, 3, 0x80, 1, 5 | 7])
}
const APT: &[u8] = &[
    0x61, 0x1c, 0x4f, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0x79, 0x0d, 0x4f, 0x0b, 0xa0, 0,
    0, 3, 8, 0, 0, 0x10, 0, 1, 0,
];


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interface {
    Contact,
    Contactless,
}

#[derive(Clone, Copy)]
enum PendingOperation {
    Private(KeyOperation, usize, usize),
    Generation(KeyAlgorithm, usize),
}


pub struct PivApplication<const N: usize> {
    interface: Interface,
    selected: bool,
    #[cfg(feature = "experimental-piv-pqc")]
    experimental: bool,
    pin: pin::PinSession,
    admin: admin::AdminSession,
    response: [u8; N],
    response_len: usize,
    response_offset: usize,
    response_limit: usize,
    pending_operation: Option<PendingOperation>,
    cancelling_operation: bool,
}

impl<const N: usize> PivApplication<N> {
    pub const fn new(interface: Interface) -> Self {
        Self {
            interface,
            selected: false,
            #[cfg(feature = "experimental-piv-pqc")]
            experimental: false,
            pin: pin::PinSession::new(),
            admin: admin::AdminSession::new(),
            response: [0; N],
            response_len: 0,
            response_offset: 0,
            response_limit: N,
            pending_operation: None,
            cancelling_operation: false,
        }
    }

    pub const fn is_selected(&self) -> bool {
        self.selected
    }


    pub fn with_response_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0);
        self.response_limit = limit;
        self
    }


    pub fn with_chaining<const M: usize>(
        self,
    ) -> crate::frontend::apdu::ChainedApduHandler<Self, M> {
        crate::frontend::apdu::ChainedApduHandler::new(self, &[0x87, 0xdb, 0x47])
    }


    pub fn provision_pin<B: PinBackend>(
        &mut self,
        backend: &mut B,
        pin: &[u8; 8],
        puk: &[u8; 8],
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        if self.interface != Interface::Contact {
            return Err(ObjectError::Denied);
        }
        pin::provision(backend, pin, puk, session, grant, now_ms)?;
        self.pin.disconnect();
        Ok(())
    }

    pub const fn pin_verified(&self) -> bool {
        self.pin.verified()
    }

    pub const fn admin_authenticated(&self) -> bool {
        self.admin.authenticated()
    }


    pub fn reset<B: KeyBackend>(
        &mut self,
        backend: &mut B,
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        if self.pending_operation.is_some() || self.interface != Interface::Contact {
            return Err(ObjectError::Denied);
        }
        let scope = session.current().ok_or(ObjectError::Denied)?;
        let result = ApplicationObjects::new(backend, ApplicationId::Piv)
            .reset_authorized(grant, scope, now_ms);
        if result.is_ok() {
            self.pin = pin::PinSession::new();
            self.admin = admin::AdminSession::new();
        }
        if result != Err(ObjectError::Denied) {
            self.pin.disconnect();
            self.admin.disconnect();
            self.selected = false;
            #[cfg(feature = "experimental-piv-pqc")]
            {
                self.experimental = false;
            }
            self.clear_response();
        }
        result
    }


    pub fn provision_admin<B: AdminBackend>(
        &mut self,
        backend: &mut B,
        key: &[u8; 32],
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        if self.interface != Interface::Contact {
            return Err(ObjectError::Denied);
        }
        admin::provision(backend, key, session, grant, now_ms)?;
        self.admin.disconnect();
        Ok(())
    }

    fn empty(&self, status_word: u16) -> ApduOutcome<'_> {
        ApduOutcome::Reply(ApduReply {
            data: &[],
            status_word,
        })
    }

    fn clear_response(&mut self) {
        self.response.zeroize();
        self.response_len = 0;
        self.response_offset = 0;
    }

    fn drain(&mut self, le: usize) -> ApduOutcome<'_> {
        let begin = self.response_offset;
        let end = begin + le.min(self.response_limit).min(self.response_len - begin);
        self.response_offset = end;
        let remaining = self.response_len - end;
        let status_word = if remaining == 0 {
            0x9000
        } else {
            0x6100 | if remaining < 256 { remaining as u16 } else { 0 }
        };
        ApduOutcome::Reply(ApduReply {
            data: &self.response[begin..end],
            status_word,
        })
    }

    fn get_data<B: ObjectBackend>(
        &mut self,
        backend: &mut B,
        command: CommandApdu<'_>,
    ) -> ApduOutcome<'_> {
        if (command.p1, command.p2) != (0x3f, 0xff) {
            return self.empty(0x6a86);
        }
        let (field, rest) = match tlv::take(command.data) {
            Ok(parsed) => parsed,
            Err(_) => return self.empty(0x6a80),
        };
        if field.tag != 0x5c || !rest.is_empty() || field.value.is_empty() || field.value.len() > 3
        {
            return self.empty(0x6a80);
        }
        let tag = field
            .value
            .iter()
            .fold(0u32, |tag, byte| (tag << 8) | *byte as u32);
        if (tag == 0x7e && field.value.len() != 1) || (tag != 0x7e && field.value.len() != 3) {
            return self.empty(0x6a80);
        }
        let (id, contactless) = if let Some(slot) = Slot::from_certificate_tag(tag) {
            (
                slot.certificate_object().0,
                slot == Slot::CardAuthentication,
            )
        } else {
            match tag {
                0x7e => (0x6050, true),
                0x5fc102 => (0x3000, true),
                0x5fc107 => (0xdb00, false),
                0x5fc106 => (0x9000, false),
                0x5fc10c => (0x6060, false),
                _ => return self.empty(0x6a82),
            }
        };
        if self.interface == Interface::Contactless && !contactless {
            return self.empty(0x6982);
        }
        let Some(value_buffer) = self.response.get_mut(6..) else {
            return self.empty(0x6a84);
        };
        let mut objects = ApplicationObjects::new(backend, ApplicationId::Piv);
        let length = match objects.read_public(ObjectId(id), value_buffer) {
            Ok(length) if length <= value_buffer.len() => length,
            Ok(_) => return self.empty(0x6581),
            Err(ObjectError::Missing) => return self.empty(0x6a82),
            Err(ObjectError::Denied) => return self.empty(0x6982),
            Err(ObjectError::BufferTooSmall | ObjectError::Full) => return self.empty(0x6a84),
            Err(_) => return self.empty(0x6581),
        };
        let mut header = [0; 6];
        let response_tag = if tag == 0x7e { tag } else { 0x53 };
        let header_len = match tlv::write_header(response_tag, length, &mut header) {
            Ok(len) => len,
            Err(_) => return self.empty(0x6a84),
        };
        self.response.copy_within(6..6 + length, header_len);
        self.response[..header_len].copy_from_slice(&header[..header_len]);
        self.response_len = header_len + length;
        self.drain(command.le.unwrap_or(256))
    }
}

impl<B: KeyBackend, const N: usize> ApduHandler<B> for PivApplication<N> {
    fn handle_apdu<'a>(&'a mut self, backend: &mut B, apdu: &[u8]) -> ApduOutcome<'a> {
        if self.pending_operation.is_some() {
            return self.empty(0x6985);
        }
        let command = match parse_apdu(apdu) {
            Ok(command) => command,
            Err(status) => return self.empty(status),
        };
        if command.cla != 0 {
            return self.empty(0x6e00);
        }
        if command.ins == 0xc0 {
            if !self.selected || self.response_offset >= self.response_len {
                return self.empty(0x6985);
            }
            if (command.p1, command.p2) != (0, 0) {
                return self.empty(0x6a86);
            }
            if !command.data.is_empty() {
                return self.empty(0x6700);
            }
            return self.drain(command.le.unwrap_or(256));
        }
        self.clear_response();
        if command.ins != 0x87 || command.p2 != 0x9b {
            self.admin.cancel_challenge();
        }
        if command.ins == 0xa4 {
            #[cfg(feature = "experimental-piv-pqc")]
            {
                if command.data == experimental::AID {
                    if !self.experimental
                        && (command.p1, command.p2) == (4, 0)
                        && self.interface == Interface::Contact
                    {
                        self.pin.disconnect();
                        self.admin.disconnect();
                        self.selected = false;
                    }
                    return self.select_experimental(command);
                }
                if self.experimental
                    && (command.data == AID || command.data == VERSIONLESS_AID)
                    && (command.p1, command.p2) == (4, 0)
                {
                    self.pin.disconnect();
                    self.admin.disconnect();
                    self.selected = false;
                    self.experimental = false;
                }
            }
            if (command.p1, command.p2) != (4, 0) {
                return self.empty(0x6a86);
            }
            if command.data != AID && command.data != VERSIONLESS_AID {
                return self.empty(0x6a82);
            }
            if N < APT.len() {
                return self.empty(0x6a84);
            }
            self.selected = true;
            self.response[..APT.len()].copy_from_slice(APT);
            self.response_len = APT.len();
            return self.drain(command.le.unwrap_or(256));
        }
        if !self.selected {
            return self.empty(0x6985);
        }
        #[cfg(feature = "experimental-piv-pqc")]
        if self.experimental
            && !matches!(command.ins, 0x20 | 0x24 | 0x2c)
            && !(command.ins == 0x87 && command.p2 == 0x9b)
        {
            let result = self.experimental_command(backend, command);
            return match result {
                Ok(length) => {
                    self.response_len = length;
                    self.drain(command.le.unwrap_or(256))
                }
                Err(status) => {
                    self.clear_response();
                    self.empty(status)
                }
            };
        }
        match command.ins {
            0x87 if command.p2 == 0x9b => {
                match self
                    .admin
                    .command(backend, self.interface, command, &mut self.response)
                {
                    Ok(length) => {
                        self.response_len = length;
                        self.drain(command.le.unwrap_or(256))
                    }
                    Err(status) => self.empty(status),
                }
            }
            0x87 => match self.key_authenticate(backend, command) {
                Ok(Some(length)) => {
                    self.response_len = length;
                    self.drain(command.le.unwrap_or(256))
                }
                Ok(None) => ApduOutcome::Deferred,
                Err(status) => {
                    self.clear_response();
                    self.empty(status)
                }
            },
            0x47 => match self.generate(backend, command) {
                Ok(Some(length)) => {
                    self.response_len = length;
                    self.drain(command.le.unwrap_or(256))
                }
                Ok(None) => ApduOutcome::Deferred,
                Err(status) => {
                    self.clear_response();
                    self.empty(status)
                }
            },
            0x20 | 0x24 | 0x2c => {
                let status = self.pin.command(backend, self.interface, command);
                self.empty(status)
            }
            0xcb => self.get_data(backend, command),
            0xdb => {
                let status = self.put_data(backend, command);
                self.empty(status)
            }
            _ => self.empty(0x6d00),
        }
    }

    fn poll_deferred<'a>(&'a mut self, backend: &mut B) -> Option<ApduReply<'a>> {
        let pending = self.pending_operation?;
        if self.cancelling_operation {
            return None;
        }
        let (result, le) = match pending {
            PendingOperation::Private(operation, bound, le) => {
                let result = backend.poll_private_operation(&mut self.response[16..])?;
                (
                    result
                        .map_err(key::private_status)
                        .and_then(|length| self.finish_private_operation(operation, bound, length)),
                    le,
                )
            }
            PendingOperation::Generation(algorithm, le) => {
                let result = backend.poll_key_generation(&mut self.response[16..])?;
                (
                    result
                        .map_err(key::status)
                        .and_then(|length| self.finish_key_generation(algorithm, length)),
                    le,
                )
            }
        };
        self.pending_operation = None;
        match result {
            Ok(length) => {
                self.response_len = length;
                match self.drain(le) {
                    ApduOutcome::Reply(reply) => Some(reply),
                    _ => unreachable!(),
                }
            }
            Err(status_word) => {
                self.clear_response();
                Some(ApduReply {
                    data: &[],
                    status_word,
                })
            }
        }
    }
    fn poll_cancel(&mut self, backend: &mut B) {
        let done = self.cancelling_operation
            && match self.pending_operation {
                Some(PendingOperation::Private(..)) => backend.poll_private_operation_cancel(),
                Some(PendingOperation::Generation(..)) => backend.poll_key_generation_cancel(),
                None => false,
            };
        if done {
            self.pending_operation = None;
            self.cancelling_operation = false;
        }
    }
    fn owns_pending(&self, _: &B) -> bool {
        self.pending_operation.is_some()
    }
    fn disconnect(&mut self, backend: &mut B) {
        self.pin.disconnect();
        self.admin.disconnect();
        self.selected = false;
        #[cfg(feature = "experimental-piv-pqc")]
        {
            self.experimental = false;
        }
        self.cancel_exchange(backend);
    }
    fn cancel_exchange(&mut self, backend: &mut B) {
        self.admin.cancel_challenge();
        self.clear_response();
        if let Some(pending) = self
            .pending_operation
            .filter(|_| !self.cancelling_operation)
        {
            let done = match pending {
                PendingOperation::Private(..) => backend.cancel_private_operation(),
                PendingOperation::Generation(..) => backend.cancel_key_generation(),
            };
            if done {
                self.pending_operation = None;
            } else {
                self.cancelling_operation = true;
            }
        }
    }
}

impl<const N: usize> Drop for PivApplication<N> {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}
