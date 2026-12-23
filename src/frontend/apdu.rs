

mod chaining;
pub use chaining::ChainedApduHandler;
pub mod sessions;


pub enum ApduOutcome<'a> {
    Reply(ApduReply<'a>),
    Deferred,
    Ignored,
}

pub struct ApduReply<'a> {
    pub data: &'a [u8],
    pub status_word: u16,
}



pub trait ExternalApduBackend {
    fn handle_into(&mut self, command: &[u8], out: &mut [u8]) -> ExternalOutcome;
    fn poll_into(&mut self, out: &mut [u8]) -> Option<ExternalReply>;
    fn poll_cancel_into(&mut self, out: &mut [u8]);
    fn owns_pending_external(&self) -> bool;
    fn disconnect_external(&mut self);
    fn cancel_external(&mut self);
}

pub enum ExternalOutcome {
    Reply(ExternalReply),
    Deferred,
    Ignored,
    Overflow,
}

pub struct ExternalReply {
    pub length: usize,
    pub status_word: u16,
}


pub trait ApduHandler<C> {
    fn handle_apdu<'a>(&'a mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'a>;
    fn poll_deferred<'a>(&'a mut self, context: &mut C) -> Option<ApduReply<'a>>;

    fn response_consumed(&mut self, _context: &mut C) {}
    fn poll_cancel(&mut self, context: &mut C);
    fn owns_pending(&self, context: &C) -> bool;
    fn disconnect(&mut self, context: &mut C);
    fn cancel_exchange(&mut self, context: &mut C);
}


pub struct BorrowedApdu<'a, A>(pub &'a mut A);

impl<C, A: ApduHandler<C>> ApduHandler<C> for BorrowedApdu<'_, A> {
    fn handle_apdu<'a>(&'a mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'a> {
        self.0.handle_apdu(context, apdu)
    }
    fn poll_deferred<'a>(&'a mut self, context: &mut C) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(context)
    }
    fn poll_cancel(&mut self, context: &mut C) {
        self.0.poll_cancel(context);
    }
    fn response_consumed(&mut self, context: &mut C) {
        self.0.response_consumed(context);
    }
    fn owns_pending(&self, context: &C) -> bool {
        self.0.owns_pending(context)
    }
    fn disconnect(&mut self, context: &mut C) {
        self.0.disconnect(context);
    }
    fn cancel_exchange(&mut self, context: &mut C) {
        self.0.cancel_exchange(context);
    }
}


pub struct SessionApduHandler<'s, A> {
    handler: A,
    session: &'s crate::authorization::AuthorizationSession,
}

impl<'s, A> SessionApduHandler<'s, A> {
    pub const fn new(handler: A, session: &'s crate::authorization::AuthorizationSession) -> Self {
        Self { handler, session }
    }
}

impl<C, A: ApduHandler<C>> ApduHandler<C> for SessionApduHandler<'_, A> {
    fn handle_apdu<'a>(&'a mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'a> {
        self.handler.handle_apdu(context, apdu)
    }
    fn poll_deferred<'a>(&'a mut self, context: &mut C) -> Option<ApduReply<'a>> {
        self.handler.poll_deferred(context)
    }
    fn poll_cancel(&mut self, context: &mut C) {
        self.handler.poll_cancel(context);
    }
    fn response_consumed(&mut self, context: &mut C) {
        self.handler.response_consumed(context);
    }
    fn owns_pending(&self, context: &C) -> bool {
        self.handler.owns_pending(context)
    }
    fn disconnect(&mut self, context: &mut C) {
        self.session.disconnect();
        self.handler.disconnect(context);
    }
    fn cancel_exchange(&mut self, context: &mut C) {
        self.session.finish();
        self.handler.cancel_exchange(context);
    }
}

const SW_WRONG_LENGTH: u16 = 0x6700;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandApdu<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    pub le: Option<usize>,
    pub extended: bool,
}

pub fn parse_apdu(apdu: &[u8]) -> Result<CommandApdu<'_>, u16> {
    if apdu.len() < 4 {
        return Err(SW_WRONG_LENGTH);
    }

    let mut command = CommandApdu {
        cla: apdu[0],
        ins: apdu[1],
        p1: apdu[2],
        p2: apdu[3],
        data: &[],
        le: None,
        extended: false,
    };
    if apdu.len() == 4 {
        return Ok(command);
    }

    let length = apdu[4] as usize;
    if length != 0 {
        if apdu.len() == 5 {
            command.le = Some(length);
            return Ok(command);
        }
        if apdu.len() != 5 + length && apdu.len() != 6 + length {
            return Err(SW_WRONG_LENGTH);
        }
        command.data = &apdu[5..5 + length];
        if apdu.len() == 6 + length {
            let le = apdu[5 + length] as usize;
            command.le = Some(if le == 0 { 256 } else { le });
        }
        return Ok(command);
    }

    if apdu.len() == 5 {
        command.le = Some(256);
        return Ok(command);
    }
    if apdu.len() < 7 {
        return Err(SW_WRONG_LENGTH);
    }

    command.extended = true;
    let extended_length = u16::from_be_bytes([apdu[5], apdu[6]]) as usize;
    if apdu.len() == 7 {
        command.le = Some(if extended_length == 0 {
            65_536
        } else {
            extended_length
        });
        return Ok(command);
    }
    if extended_length == 0
        || (apdu.len() != 7 + extended_length && apdu.len() != 9 + extended_length)
    {
        return Err(SW_WRONG_LENGTH);
    }
    command.data = &apdu[7..7 + extended_length];
    if apdu.len() == 9 + extended_length {
        let offset = 7 + extended_length;
        let le = u16::from_be_bytes([apdu[offset], apdu[offset + 1]]) as usize;
        command.le = Some(if le == 0 { 65_536 } else { le });
    }
    Ok(command)
}
