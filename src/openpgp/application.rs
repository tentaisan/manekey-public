use super::{Slot, pin};
use crate::{
    authorization::pin::PinAttempt,
    frontend::apdu::{
        ApduHandler, ApduOutcome, ApduReply, ChainedApduHandler, CommandApdu, parse_apdu,
    },
};
use zeroize::Zeroize;

pub const RID: [u8; 6] = [0xd2, 0x76, 0, 1, 0x24, 1];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Sign,
    Decipher,
    Authenticate,
}



pub enum KeyGeneration {
    Ready(usize),
    Pending,
}


pub enum OperationResult {
    Ready(usize),
    Pending,
}



pub trait Backend: pin::Backend {
    fn aid(&self) -> &[u8; 16];
    fn read_data(&mut self, tag: u16, output: &mut [u8]) -> Result<usize, u16>;
    fn write_data(&mut self, tag: u16, data: &[u8]) -> Result<(), u16>;
    fn public_key(&mut self, slot: Slot, generate: bool, output: &mut [u8]) -> Result<usize, u16>;


    fn begin_key_generation(
        &mut self,
        slot: Slot,
        output: &mut [u8],
    ) -> Result<KeyGeneration, u16> {
        self.public_key(slot, true, output)
            .map(KeyGeneration::Ready)
    }


    fn poll_key_generation(&mut self, _output: &mut [u8]) -> Option<Result<usize, u16>> {
        None
    }

    fn cancel_key_generation(&mut self) -> bool {
        false
    }
    fn poll_key_generation_cancel(&mut self) -> bool {
        false
    }
    fn operate(
        &mut self,
        operation: Operation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, u16>;


    fn begin_operation(
        &mut self,
        operation: Operation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<OperationResult, u16> {
        self.operate(operation, input, output)
            .map(OperationResult::Ready)
    }


    fn poll_operation(&mut self, _output: &mut [u8]) -> Option<Result<usize, u16>> {
        None
    }

    fn cancel_operation(&mut self) -> bool {
        false
    }
    fn poll_operation_cancel(&mut self) -> bool {
        false
    }
    fn multiple_signatures(&mut self) -> Result<bool, u16>;
    fn change_pin(&mut self, reference: pin::Reference, data: &[u8]) -> Result<(), u16>;
    fn reset_pw1(&mut self, _new_pin: &[u8]) -> Result<(), u16> {
        Err(0x6a81)
    }
    fn terminated(&mut self) -> Result<bool, u16> {
        Ok(false)
    }
    fn terminate(&mut self) -> Result<(), u16> {
        Err(0x6a81)
    }
    fn activate(&mut self) -> Result<(), u16> {
        Err(0x6a81)
    }
}

pub struct OpenPgpApplication<const N: usize> {
    selected: bool,
    pins: pin::Session,
    response: [u8; N],
    length: usize,
    offset: usize,
    response_limit: usize,
    pending_generation: bool,
    cancelling_generation: bool,
    pending_operation: Option<(Operation, bool)>,
    cancelling_operation: bool,
}

impl<const N: usize> Default for OpenPgpApplication<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> OpenPgpApplication<N> {
    pub const fn new() -> Self {
        Self {
            selected: false,
            pins: pin::Session::new(),
            response: [0; N],
            length: 0,
            offset: 0,
            response_limit: N,
            pending_generation: false,
            cancelling_generation: false,
            pending_operation: None,
            cancelling_operation: false,
        }
    }


    pub fn with_response_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0 && limit <= N);
        self.response_limit = limit;
        self
    }

    pub fn with_chaining<const M: usize>(self) -> ChainedApduHandler<Self, M> {
        ChainedApduHandler::new(self, &[0xda, 0x2a, 0x88, 0x24])
    }

    fn discard(&mut self) {
        self.response.zeroize();
        self.length = 0;
        self.offset = 0;
    }

    fn command<B: Backend>(&mut self, backend: &mut B, cmd: CommandApdu<'_>) -> Result<(), u16> {
        if cmd.cla != 0 {
            return Err(0x6e00);
        }
        if cmd.ins == 0xa4 {
            self.selected = false;
            self.pins.clear();
            if cmd.p1 != 4 || !matches!(cmd.p2, 0 | 0x0c) {
                return Err(0x6a86);
            }
            if cmd.data.len() < RID.len()
                || cmd.data.len() > 16
                || !backend.aid().starts_with(cmd.data)
            {
                return Err(0x6a82);
            }
            self.selected = true;
            if backend.terminated()? {
                return Err(0x6285);
            }
            return Ok(());
        }
        if !self.selected {
            return Err(0x6999);
        }
        if cmd.ins == 0x44 {
            if cmd.p1 != 0 || cmd.p2 != 0 {
                return Err(0x6a86);
            }
            if !cmd.data.is_empty() || cmd.le.is_some() {
                return Err(0x6700);
            }
            if backend.terminated()? {
                self.pins.clear();
                backend.activate()?;
            }
            return Ok(());
        }
        if backend.terminated()? {
            return Err(0x6985);
        }
        match cmd.ins {
            0xe6 => {
                if cmd.p1 != 0 || cmd.p2 != 0 {
                    return Err(0x6a86);
                }
                if !cmd.data.is_empty() || cmd.le.is_some() {
                    return Err(0x6700);
                }
                if !self.pins.verified(pin::Reference::Admin)
                    && backend.remaining(true).map_err(|_| 0x6581u16)? != 0
                {
                    return Err(0x6982);
                }
                self.pins.clear();
                backend.terminate()?;
            }
            0x2c => {
                if cmd.p1 != 2 || cmd.p2 != 0x81 {
                    return Err(0x6a86);
                }
                if !self.pins.verified(pin::Reference::Admin) {
                    return Err(0x6982);
                }
                self.pins.revoke(pin::Reference::Signature);
                self.pins.revoke(pin::Reference::Other);
                backend.reset_pw1(cmd.data)?;
            }
            0xc0 => {
                if cmd.p1 != 0 || cmd.p2 != 0 {
                    return Err(0x6a86);
                }
                if !cmd.data.is_empty() {
                    return Err(0x6700);
                }
                if self.offset == self.length {
                    return Err(0x6a86);
                }
            }
            0xca => {
                if !cmd.data.is_empty() {
                    return Err(0x6700);
                }
                self.length =
                    backend.read_data(u16::from_be_bytes([cmd.p1, cmd.p2]), &mut self.response)?;
            }
            0xda => {
                if !self.pins.verified(pin::Reference::Admin) {
                    return Err(0x6982);
                }
                backend.write_data(u16::from_be_bytes([cmd.p1, cmd.p2]), cmd.data)?;
            }
            0x20 => {
                let reference = pin::Reference::from_byte(cmd.p2).ok_or(0x6a88u16)?;
                if cmd.p1 == 0xff && cmd.data.is_empty() {
                    self.pins.revoke(reference);
                    return Ok(());
                }
                if cmd.p1 != 0 {
                    return Err(0x6a86);
                }
                if cmd.data.is_empty() {
                    if self.pins.verified(reference) {
                        return Ok(());
                    }
                    let remaining = backend
                        .remaining(reference.is_admin())
                        .map_err(|_| 0x6581u16)?;
                    return Err(if remaining == 0 {
                        0x6983
                    } else {
                        0x63c0 | u16::from(remaining.min(15))
                    });
                }
                match self
                    .pins
                    .verify(backend, reference, cmd.data)
                    .map_err(|_| 0x6581u16)?
                {
                    PinAttempt::Matched => {}
                    PinAttempt::Blocked => return Err(0x6983),
                    PinAttempt::Mismatched { remaining } => {
                        return Err(0x63c0 | u16::from(remaining.min(15)));
                    }
                }
            }
            0x24 => {
                if cmd.p1 != 0 {
                    return Err(0x6a86);
                }
                let reference = pin::Reference::from_byte(cmd.p2).ok_or(0x6a88u16)?;
                if reference == pin::Reference::Other {
                    return Err(0x6a88);
                }
                self.pins.clear();
                backend.change_pin(reference, cmd.data)?;
            }
            0x47 => {
                if cmd.p2 != 0 || !matches!(cmd.p1, 0x80 | 0x81) {
                    return Err(0x6a86);
                }
                if cmd.data.len() != 2 || cmd.data[1] != 0 {
                    return Err(0x6a80);
                }
                let slot = Slot::from_control_reference(cmd.data[0]).ok_or(0x6a80u16)?;
                let generate = cmd.p1 == 0x80;
                if generate && !self.pins.verified(pin::Reference::Admin) {
                    return Err(0x6982);
                }
                if generate {
                    match backend.begin_key_generation(slot, &mut self.response)? {
                        KeyGeneration::Ready(len) => self.length = len,
                        KeyGeneration::Pending => {
                            self.response.zeroize();
                            self.pending_generation = true;
                            self.offset = cmd.le.unwrap_or(256);
                        }
                    }
                } else {
                    self.length = backend.public_key(slot, false, &mut self.response)?;
                }
            }
            0x2a | 0x88 => {
                let operation = match (cmd.ins, cmd.p1, cmd.p2) {
                    (0x2a, 0x9e, 0x9a) => Operation::Sign,
                    (0x2a, 0x80, 0x86) => Operation::Decipher,
                    (0x88, 0, 0) => Operation::Authenticate,
                    _ => return Err(0x6a86),
                };
                let reference = if operation == Operation::Sign {
                    pin::Reference::Signature
                } else {
                    pin::Reference::Other
                };
                if !self.pins.verified(reference) {
                    return Err(0x6982);
                }
                let multiple = if operation == Operation::Sign {
                    backend.multiple_signatures()?
                } else {
                    false
                };
                match backend.begin_operation(operation, cmd.data, &mut self.response)? {
                    OperationResult::Ready(len) => {
                        self.length = len;
                        if operation == Operation::Sign {
                            self.pins.signature_completed(multiple);
                        }
                    }
                    OperationResult::Pending => {
                        self.response.zeroize();
                        self.pending_operation = Some((operation, multiple));
                        self.offset = cmd.le.unwrap_or(256);
                    }
                }
            }
            _ => return Err(0x6d00),
        }
        if self.length > N {
            return Err(0x6581);
        }
        Ok(())
    }
}

impl<B: Backend, const N: usize> ApduHandler<B> for OpenPgpApplication<N> {
    fn handle_apdu<'a>(&'a mut self, backend: &mut B, apdu: &[u8]) -> ApduOutcome<'a> {
        if self.pending_generation
            || self.cancelling_generation
            || self.pending_operation.is_some()
            || self.cancelling_operation
        {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        let cmd = match parse_apdu(apdu) {
            Ok(cmd) => cmd,
            Err(status_word) => {
                self.discard();
                return ApduOutcome::Reply(ApduReply {
                    data: &[],
                    status_word,
                });
            }
        };
        if cmd.ins != 0xc0 {
            self.discard();
        }
        if let Err(status_word) = self.command(backend, cmd) {
            self.discard();
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word,
            });
        }
        if self.pending_generation || self.pending_operation.is_some() {
            return ApduOutcome::Deferred;
        }
        let start = self.offset;
        self.offset += (self.length - self.offset)
            .min(cmd.le.unwrap_or(256))
            .min(self.response_limit);
        let remaining = self.length - self.offset;
        ApduOutcome::Reply(ApduReply {
            data: &self.response[start..self.offset],
            status_word: if remaining == 0 {
                0x9000
            } else {
                0x6100
                    | if remaining >= 256 {
                        0
                    } else {
                        remaining as u16
                    }
            },
        })
    }
    fn poll_deferred<'a>(&'a mut self, backend: &mut B) -> Option<ApduReply<'a>> {
        let operation = self.pending_operation;
        let result = if self.pending_generation && !self.cancelling_generation {
            let result = backend.poll_key_generation(&mut self.response)?;
            self.pending_generation = false;
            result
        } else if operation.is_some() && !self.cancelling_operation {
            let result = backend.poll_operation(&mut self.response)?;
            self.pending_operation = None;
            result
        } else {
            return None;
        };
        match result {
            Err(status_word) => {
                self.discard();
                Some(ApduReply {
                    data: &[],
                    status_word,
                })
            }
            Ok(len) if len > N => {
                self.discard();
                Some(ApduReply {
                    data: &[],
                    status_word: 0x6581,
                })
            }
            Ok(len) => {
                if let Some((Operation::Sign, multiple)) = operation {
                    self.pins.signature_completed(multiple);
                }
                self.length = len;
                self.offset = len.min(self.offset).min(self.response_limit);
                let remaining = len - self.offset;
                Some(ApduReply {
                    data: &self.response[..self.offset],
                    status_word: if remaining == 0 {
                        0x9000
                    } else {
                        0x6100
                            | if remaining >= 256 {
                                0
                            } else {
                                remaining as u16
                            }
                    },
                })
            }
        }
    }
    fn poll_cancel(&mut self, backend: &mut B) {
        if self.cancelling_generation && backend.poll_key_generation_cancel() {
            self.pending_generation = false;
            self.cancelling_generation = false;
        }
        if self.cancelling_operation && backend.poll_operation_cancel() {
            self.pending_operation = None;
            self.cancelling_operation = false;
        }
    }
    fn owns_pending(&self, _: &B) -> bool {
        self.pending_generation
            || self.cancelling_generation
            || self.pending_operation.is_some()
            || self.cancelling_operation
    }
    fn disconnect(&mut self, backend: &mut B) {
        self.selected = false;
        self.cancel_exchange(backend);
    }
    fn cancel_exchange(&mut self, backend: &mut B) {
        self.pins.clear();
        self.discard();
        if self.pending_generation && !self.cancelling_generation {
            if backend.cancel_key_generation() {
                self.pending_generation = false;
            } else {
                self.cancelling_generation = true;
            }
        }
        if self.pending_operation.is_some() && !self.cancelling_operation {
            if backend.cancel_operation() {
                self.pending_operation = None;
            } else {
                self.cancelling_operation = true;
            }
        }
    }
}

impl<const N: usize> Drop for OpenPgpApplication<N> {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}
