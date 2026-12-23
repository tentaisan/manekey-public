use super::{ApduHandler, ApduOutcome, ApduReply, parse_apdu};
use zeroize::Zeroize;


pub struct ChainedApduHandler<A, const N: usize> {
    handler: A,
    instructions: &'static [u8],
    buffer: [u8; N],
    length: usize,
    header: Option<[u8; 3]>,
}

impl<A, const N: usize> ChainedApduHandler<A, N> {
    pub const fn new(handler: A, instructions: &'static [u8]) -> Self {
        Self {
            handler,
            instructions,
            buffer: [0; N],
            length: 0,
            header: None,
        }
    }

    pub const fn has_chain(&self) -> bool {
        self.header.is_some()
    }

    fn clear(&mut self) {
        self.buffer.zeroize();
        self.length = 0;
        self.header = None;
    }

    fn append(&mut self, data: &[u8]) -> bool {
        let Some(end) = self.length.checked_add(data.len()) else {
            return false;
        };
        if end > u16::MAX as usize || end.checked_add(9).is_none_or(|n| n > N) {
            return false;
        }
        self.buffer[7 + self.length..7 + end].copy_from_slice(data);
        self.length = end;
        true
    }
}

fn empty(status_word: u16) -> ApduOutcome<'static> {
    ApduOutcome::Reply(ApduReply {
        data: &[],
        status_word,
    })
}

impl<C, A: ApduHandler<C>, const N: usize> ApduHandler<C> for ChainedApduHandler<A, N> {
    fn handle_apdu<'a>(&'a mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'a> {
        let command = match parse_apdu(apdu) {
            Ok(command) => command,
            Err(status) => {
                self.clear();
                return empty(status);
            }
        };
        if command.cla != 0 && command.cla != 0x10 {
            self.clear();
            return empty(0x6e00);
        }
        let header = [command.ins, command.p1, command.p2];
        if self.header.is_some_and(|pending| pending != header) {
            self.clear();
            // The unrelated command runs against the pre-chain application state.
        }
        if command.cla == 0x10 {
            if !self.instructions.contains(&command.ins) {
                self.clear();
                return empty(0x6884);
            }
            if command.le.is_some() || command.data.is_empty() {
                self.clear();
                return empty(0x6700);
            }
            if !self.append(command.data) {
                self.clear();
                return empty(0x6700);
            }
            self.header = Some(header);
            return empty(0x9000);
        }
        if self.header.is_none() {
            self.clear();
            return self.handler.handle_apdu(context, apdu);
        }
        if command.data.is_empty() || !self.append(command.data) {
            self.clear();
            return empty(0x6700);
        }
        self.buffer[..4].copy_from_slice(&[0, header[0], header[1], header[2]]);
        self.buffer[4] = 0;
        self.buffer[5..7].copy_from_slice(&(self.length as u16).to_be_bytes());
        let mut end = 7 + self.length;
        if let Some(le) = command.le {
            self.buffer[end..end + 2].copy_from_slice(&(le as u16).to_be_bytes());
            end += 2;
        }
        self.header = None;
        self.length = 0;
        let result = self.handler.handle_apdu(context, &self.buffer[..end]);
        // ApduHandler replies borrow the handler, not its request argument.
        self.buffer.zeroize();
        result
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
        self.clear();
        self.handler.disconnect(context);
    }
    fn cancel_exchange(&mut self, context: &mut C) {
        self.clear();
        self.handler.cancel_exchange(context);
    }
}

impl<A, const N: usize> Drop for ChainedApduHandler<A, N> {
    fn drop(&mut self) {
        self.clear();
    }
}
