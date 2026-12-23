
use super::mailbox::{MailboxClientTransport, MailboxError, MailboxOperationService};
use crate::application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind};
use zeroize::Zeroizing;

pub const OPERATION: u32 = 0x4f424a31;
pub const MAX_DATA: usize = 4096;
pub const REQUEST_MAX: usize = 6 + MAX_DATA;
pub const RESPONSE_MAX: usize = 1 + MAX_DATA;

fn error_code(error: ObjectError) -> u8 {
    match error {
        ObjectError::Missing => 1,
        ObjectError::Denied => 2,
        ObjectError::Full => 3,
        ObjectError::BufferTooSmall => 4,
        ObjectError::Corrupt => 5,
        ObjectError::Io => 6,
        ObjectError::Unsupported => 7,
        ObjectError::Expired => 8,
    }
}
fn decode_error(code: u8) -> ObjectError {
    match code {
        1 => ObjectError::Missing,
        2 => ObjectError::Denied,
        3 => ObjectError::Full,
        4 => ObjectError::BufferTooSmall,
        5 => ObjectError::Corrupt,
        7 => ObjectError::Unsupported,
        8 => ObjectError::Expired,
        _ => ObjectError::Io,
    }
}
fn kind_code(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::PublicData => 0,
        ObjectKind::PrivateState => 1,
        ObjectKind::KeyReference => 2,
    }
}
fn decode_kind(code: u8) -> Result<ObjectKind, ObjectError> {
    match code {
        0 => Ok(ObjectKind::PublicData),
        1 => Ok(ObjectKind::PrivateState),
        2 => Ok(ObjectKind::KeyReference),
        _ => Err(ObjectError::Io),
    }
}


pub struct ObjectService<B> {
    backend: B,
    owner: ApplicationId,
}
impl<B: ObjectBackend> MailboxOperationService for ObjectService<B> {
    fn process_operation(
        &mut self,
        operation: u32,
        request: &[u8],
        response: &mut [u8],
    ) -> Result<(u32, usize), MailboxError> {
        if operation != OPERATION {
            response.fill(0);
            return Ok((trusted_boundary::status::INVALID_OPERATION, 0));
        }
        Ok((
            trusted_boundary::status::OK,
            self.process(request, response),
        ))
    }
}
impl<B: ObjectBackend> ObjectService<B> {
    pub fn new(backend: B, owner: ApplicationId) -> Self {
        Self { backend, owner }
    }


    pub fn process(&mut self, request: &[u8], response: &mut [u8]) -> usize {
        response.fill(0);
        if response.is_empty() {
            return 0;
        }
        match self.process_inner(request, response) {
            Ok(len) => len + 1,
            Err(error) => {
                response.fill(0);
                response[0] = error_code(error);
                1
            }
        }
    }
    fn process_inner(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, ObjectError> {
        if request.len() < 6 || request.len() > REQUEST_MAX {
            return Err(ObjectError::Denied);
        }
        let op = request[0];
        let object = ObjectId(u16::from_le_bytes([request[2], request[3]]));
        let size = u16::from_le_bytes([request[4], request[5]]) as usize;
        if size > MAX_DATA || (op != 3 && (request.len() != 6 || request[1] != 0)) {
            return Err(ObjectError::Denied);
        }
        match op {
            1 if size == 0 && response.len() >= 2 => {
                response[1] = kind_code(self.backend.kind(self.owner, object)?);
                Ok(1)
            }
            2 if response.len() > size => {
                let len = self
                    .backend
                    .read(self.owner, object, &mut response[1..1 + size])?;
                if len > size {
                    return Err(ObjectError::Io);
                }
                Ok(len)
            }
            3 if request.len() == 6 + size => {
                let kind = decode_kind(request[1])?;
                self.backend
                    .write(self.owner, object, kind, &request[6..])?;
                Ok(0)
            }
            4 if size == 0 => {
                self.backend.remove(self.owner, object)?;
                Ok(0)
            }
            5 if size == 0 && object.0 == 0 => {
                self.backend.reset(self.owner)?;
                Ok(0)
            }
            _ => Err(ObjectError::Denied),
        }
    }
}




pub struct ObjectClient<T> {
    transport: T,
    owner: ApplicationId,
    poisoned: bool,
}
impl<T: MailboxClientTransport> ObjectClient<T> {
    pub fn new(transport: T, owner: ApplicationId) -> Self {
        Self {
            transport,
            owner,
            poisoned: false,
        }
    }
    pub fn into_transport(self) -> T {
        self.transport
    }
    fn call(
        &mut self,
        owner: ApplicationId,
        op: u8,
        object: ObjectId,
        kind: u8,
        data: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        if self.poisoned {
            return Err(ObjectError::Io);
        }
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        if data.len() > MAX_DATA {
            return Err(ObjectError::Full);
        }
        let mut request = Zeroizing::new([0; REQUEST_MAX]);
        request[0] = op;
        request[1] = kind;
        request[2..4].copy_from_slice(&object.0.to_le_bytes());
        let size = if op == 2 {
            output.len().min(MAX_DATA)
        } else {
            data.len()
        };
        request[4..6].copy_from_slice(&(size as u16).to_le_bytes());
        request[6..6 + data.len()].copy_from_slice(data);
        // Latch before publication: success/error responses below are the only
        // evidence permitting this instance to continue. No reset/retry fallback.
        self.poisoned = true;
        self.transport
            .submit_operation(OPERATION, &request[..6 + data.len()])
            .map_err(|_| ObjectError::Io)?;
        let mut response = Zeroizing::new([0; RESPONSE_MAX]);
        let (status, len) = loop {
            match self
                .transport
                .try_receive_response(&mut response[..])
                .map_err(|_| ObjectError::Io)?
            {
                Some(result) => break result,
                None => core::hint::spin_loop(),
            }
        };
        if status != 0 || len == 0 || len > response.len() {
            return Err(ObjectError::Io);
        }
        if response[0] != 0 {
            if len != 1 || response[0] > 7 {
                return Err(ObjectError::Io);
            }
            let error = decode_error(response[0]);
            if op < 3 && !matches!(error, ObjectError::Io | ObjectError::Corrupt) {
                self.poisoned = false;
            }
            return Err(error);
        }
        let count = len - 1;
        if (op == 1 && count != 1) || (op >= 3 && count != 0) || count > output.len() {
            return Err(ObjectError::Io);
        }
        output[..count].copy_from_slice(&response[1..len]);
        self.poisoned = false;
        Ok(count)
    }
}
impl<T: MailboxClientTransport> ObjectBackend for ObjectClient<T> {
    fn kind(&mut self, owner: ApplicationId, object: ObjectId) -> Result<ObjectKind, ObjectError> {
        let mut out = [0];
        self.call(owner, 1, object, 0, &[], &mut out)?;
        let result = decode_kind(out[0]);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn read(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.call(owner, 2, object, 0, &[], output)
    }
    fn write(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        self.call(owner, 3, object, kind_code(kind), data, &mut [])
            .map(|_| ())
    }
    fn remove(&mut self, owner: ApplicationId, object: ObjectId) -> Result<(), ObjectError> {
        self.call(owner, 4, object, 0, &[], &mut []).map(|_| ())
    }
    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        self.call(owner, 5, ObjectId(0), 0, &[], &mut [])
            .map(|_| ())
    }
}
