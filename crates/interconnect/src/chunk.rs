// SPDX-License-Identifier: Apache-2.0






use crate::{InterconnectFrame, InterconnectFrameError, InterconnectFrameKind};
use zeroize::Zeroize;

pub const PAYLOAD_MAX: usize = 64;
pub const HEADER_LEN: usize = 10;
pub const DATA_MAX: usize = PAYLOAD_MAX - HEADER_LEN;
pub const FRAME_MAX: usize = crate::HEADER_LEN + PAYLOAD_MAX + crate::TRAILER_LEN;
const START: u8 = 1;
const END: u8 = 2;
const RESPONSE: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Channel {
    Ctap2 = 3,
    Apdu = 4,
    Ccid = 5,

    Echo = 7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Request,
    Response,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame(InterconnectFrameError),
    Malformed,
    WrongChannel,
    WrongTransfer,
    WrongDirection,
    OutOfOrder,
    TooLong,
    Busy,
    Stopped,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub transfer_id: u32,
    pub received: u16,
    pub total: u16,
    pub complete: bool,
}


pub struct Receiver<'a> {
    buffer: &'a mut [u8],
    channel: Channel,
    direction: Direction,
    next_id: Option<u32>,
    received: usize,
    total: usize,
    sequence: u16,
    complete: bool,
    credit_pending: bool,
    stopped: bool,
    cancel_sequence: Option<u16>,
}

impl<'a> Receiver<'a> {



    pub fn swap_idle_profile(
        &mut self,
        channel: &mut Channel,
        next_id: &mut Option<u32>,
    ) -> Result<(), Error> {
        if self.stopped
            || self.received != 0
            || self.total != 0
            || self.complete
            || self.credit_pending
            || self.cancel_sequence.is_some()
        {
            return Err(Error::Busy);
        }
        core::mem::swap(&mut self.channel, channel);
        core::mem::swap(&mut self.next_id, next_id);
        Ok(())
    }
    pub fn new(buffer: &'a mut [u8], channel: Channel, direction: Direction) -> Self {
        buffer.zeroize();
        Self {
            buffer,
            channel,
            direction,
            next_id: Some(0),
            received: 0,
            total: 0,
            sequence: 0,
            complete: false,
            credit_pending: false,
            stopped: false,
            cancel_sequence: None,
        }
    }

    pub fn accept(&mut self, frame: InterconnectFrame<'_>) -> Result<Progress, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.complete || self.credit_pending || self.cancel_sequence.is_some() {
            return Err(Error::Busy);
        }
        let result = self.accept_inner(frame);
        if result.is_err() {
            self.stopped = true;
            self.buffer.zeroize();
            self.received = 0;
        }
        result
    }

    fn accept_inner(&mut self, frame: InterconnectFrame<'_>) -> Result<Progress, Error> {
        if frame.channel() != self.channel as u8 {
            return Err(Error::WrongChannel);
        }
        let p = frame.payload();
        if frame.kind() != InterconnectFrameKind::Data
            || p.len() <= HEADER_LEN
            || p.len() > PAYLOAD_MAX
            || p[0] != 1
            || p[1] & !7 != 0
        {
            return Err(Error::Malformed);
        }
        let response = p[1] & RESPONSE != 0;
        if response != (self.direction == Direction::Response) {
            return Err(Error::WrongDirection);
        }
        let id = u32::from_be_bytes(p[2..6].try_into().unwrap());
        if id != self.next_id.ok_or(Error::Exhausted)? {
            return Err(Error::WrongTransfer);
        }
        let total = u16::from_be_bytes([p[6], p[7]]) as usize;
        let offset = u16::from_be_bytes([p[8], p[9]]) as usize;
        let end = offset + p.len() - HEADER_LEN;
        if total == 0
            || end > total
            || (p[1] & START != 0) != (offset == 0)
            || (p[1] & END != 0) != (end == total)
        {
            return Err(Error::Malformed);
        }
        if total > self.buffer.len() {
            return Err(Error::TooLong);
        }
        if frame.sequence() != self.sequence
            || offset != self.received
            || (self.received != 0 && total != self.total)
        {
            return Err(Error::OutOfOrder);
        }
        self.buffer[offset..end].copy_from_slice(&p[HEADER_LEN..]);
        self.received = end;
        self.total = total;
        self.complete = end == total;
        self.credit_pending = true;
        self.sequence += 1;
        Ok(Progress {
            transfer_id: id,
            received: end as u16,
            total: total as u16,
            complete: self.complete,
        })
    }

    pub fn message(&self) -> Option<&[u8]> {
        (self.complete && !self.stopped && self.cancel_sequence.is_none())
            .then(|| &self.buffer[..self.total])
    }


    pub fn encode_credit(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if !self.credit_pending || self.cancel_sequence.is_some() {
            return Err(Error::Busy);
        }
        let mut payload = [0; 6];
        payload[..4].copy_from_slice(&self.next_id.ok_or(Error::Exhausted)?.to_be_bytes());
        payload[4..].copy_from_slice(&(self.received as u16).to_be_bytes());
        let len = encode(
            InterconnectFrameKind::Poll,
            self.channel,
            self.sequence - 1,
            &payload,
            output,
        )?;
        self.credit_pending = false;
        Ok(len)
    }



    pub fn release_after_owner_complete(&mut self) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if !self.complete || self.credit_pending || self.cancel_sequence.is_some() {
            return Err(Error::Busy);
        }
        self.advance();
        Ok(())
    }



    pub fn begin_cancel(&mut self, frame: InterconnectFrame<'_>) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if frame.channel() != self.channel as u8
            || frame.kind() != InterconnectFrameKind::Cancel
            || frame.payload().len() != 4
        {
            return Err(Error::Malformed);
        }
        let id = u32::from_be_bytes(frame.payload().try_into().unwrap());
        if Some(id) != self.next_id {
            return Err(Error::WrongTransfer);
        }
        self.cancel_sequence = Some(frame.sequence());
        self.buffer.zeroize();
        Ok(())
    }

    pub fn finish_cancel_after_owner_release(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let sequence = self.cancel_sequence.ok_or(Error::Busy)?;
        let id = self.next_id.ok_or(Error::Exhausted)?;
        let len = encode(
            InterconnectFrameKind::Cancel,
            self.channel,
            sequence,
            &id.to_be_bytes(),
            output,
        )?;
        self.advance();
        Ok(len)
    }


    pub fn disconnect(&mut self) {
        self.buffer.zeroize();
        self.stopped = true;
        self.complete = false;
        self.credit_pending = false;
    }



    pub fn restart_after_cleanup(&mut self) -> Result<(), Error> {
        if !self.stopped {
            return Err(Error::Busy);
        }
        let buffer = core::mem::take(&mut self.buffer);
        *self = Self::new(buffer, self.channel, self.direction);
        Ok(())
    }

    fn advance(&mut self) {
        self.buffer.zeroize();
        self.next_id = self.next_id.and_then(|id| id.checked_add(1));
        self.received = 0;
        self.total = 0;
        self.sequence = 0;
        self.complete = false;
        self.credit_pending = false;
        self.cancel_sequence = None;
    }
}

impl Drop for Receiver<'_> {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}



pub struct Sender<'a> {
    message: &'a [u8],
    state: SendState,
}




pub struct SendState {
    total: usize,
    channel: Channel,
    direction: Direction,
    id: u32,
    offset: usize,
    sequence: u16,
    awaiting: Option<usize>,
    stopped: bool,
}

impl<'a> Sender<'a> {
    pub fn new(
        message: &'a [u8],
        channel: Channel,
        direction: Direction,
        id: u32,
    ) -> Result<Self, Error> {
        Ok(Self {
            message,
            state: SendState::new(message.len(), channel, direction, id)?,
        })
    }

    pub fn encode_next(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        self.state.encode_next(self.message, output)
    }
    pub fn accept_credit(&mut self, frame: InterconnectFrame<'_>) -> Result<(), Error> {
        self.state.accept_credit(frame)
    }
    pub fn is_complete(&self) -> bool {
        self.state.is_complete()
    }
    pub fn disconnect(&mut self) {
        self.state.disconnect();
    }
}

impl SendState {
    pub fn new(
        total: usize,
        channel: Channel,
        direction: Direction,
        id: u32,
    ) -> Result<Self, Error> {
        if total == 0 || total > u16::MAX as usize {
            return Err(Error::TooLong);
        }
        Ok(Self {
            total,
            channel,
            direction,
            id,
            offset: 0,
            sequence: 0,
            awaiting: None,
            stopped: false,
        })
    }



    pub fn encode_next(&mut self, message: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.awaiting.is_some() || self.is_complete() {
            return Err(Error::Busy);
        }
        if message.len() != self.total {
            self.stopped = true;
            return Err(Error::TooLong);
        }
        let end = (self.offset + DATA_MAX).min(message.len());
        let mut payload = [0; PAYLOAD_MAX];
        payload[0] = 1;
        payload[1] = u8::from(self.offset == 0) * START
            | u8::from(end == message.len()) * END
            | u8::from(self.direction == Direction::Response) * RESPONSE;
        payload[2..6].copy_from_slice(&self.id.to_be_bytes());
        payload[6..8].copy_from_slice(&(message.len() as u16).to_be_bytes());
        payload[8..10].copy_from_slice(&(self.offset as u16).to_be_bytes());
        payload[HEADER_LEN..HEADER_LEN + end - self.offset]
            .copy_from_slice(&message[self.offset..end]);
        let result = encode(
            InterconnectFrameKind::Data,
            self.channel,
            self.sequence,
            &payload[..HEADER_LEN + end - self.offset],
            output,
        );
        payload.zeroize();
        let len = result?;
        self.awaiting = Some(end);
        Ok(len)
    }

    pub fn accept_credit(&mut self, frame: InterconnectFrame<'_>) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let p = frame.payload();
        if frame.kind() != InterconnectFrameKind::Poll
            || frame.channel() != self.channel as u8
            || frame.sequence() != self.sequence
            || p.len() != 6
            || u32::from_be_bytes(p[..4].try_into().unwrap()) != self.id
            || self.awaiting != Some(u16::from_be_bytes([p[4], p[5]]) as usize)
        {
            self.stopped = true;
            return Err(Error::OutOfOrder);
        }
        self.offset = self.awaiting.take().unwrap();
        self.sequence += 1;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        !self.stopped && self.offset == self.total
    }
    pub fn disconnect(&mut self) {
        self.stopped = true;
    }
}

fn encode(
    kind: InterconnectFrameKind,
    channel: Channel,
    sequence: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    InterconnectFrame::new(kind, channel as u8, sequence, payload)
        .encode_into(output)
        .map_err(Error::Frame)
}
