// SPDX-License-Identifier: Apache-2.0


use crate::{
    InterconnectFrame, InterconnectFrameKind,
    chunk::{Channel, Error},
};

pub const CHANNEL: u8 = 6;
pub const PAYLOAD_LEN: usize = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum State {
    Processing = 1,
    UserPresencePending = 2,
    Busy = 3,
    InvalidRequest = 4,
}

impl State {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Busy | Self::InvalidRequest)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    pub application: Channel,
    pub transfer_id: u32,
    pub state: State,
}

impl Status {
    pub fn payload(self) -> [u8; PAYLOAD_LEN] {
        let id = self.transfer_id.to_be_bytes();
        [
            1,
            self.application as u8,
            id[0],
            id[1],
            id[2],
            id[3],
            self.state as u8,
        ]
    }

    pub fn decode(frame: InterconnectFrame<'_>) -> Result<Self, Error> {
        if frame.channel() != CHANNEL {
            return Err(Error::WrongChannel);
        }
        let p = frame.payload();
        if frame.kind() != InterconnectFrameKind::Data || p.len() != PAYLOAD_LEN || p[0] != 1 {
            return Err(Error::Malformed);
        }
        let application = match p[1] {
            3 => Channel::Ctap2,
            4 => Channel::Apdu,
            5 => Channel::Ccid,
            _ => return Err(Error::WrongChannel),
        };
        let state = match p[6] {
            1 => State::Processing,
            2 => State::UserPresencePending,
            3 => State::Busy,
            4 => State::InvalidRequest,
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            application,
            transfer_id: u32::from_be_bytes(p[2..6].try_into().unwrap()),
            state,
        })
    }
}




pub struct Sender {
    sequence: Option<u16>,
    pending: Option<Status>,
    stopped: bool,
}

impl Sender {
    pub const fn new() -> Self {
        Self {
            sequence: Some(0),
            pending: None,
            stopped: false,
        }
    }



    pub fn stop(&mut self) {
        self.pending = None;
        self.stopped = true;
    }
    pub fn encode(&mut self, status: Status, output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self.sequence.ok_or(Error::Exhausted)?;
        let payload = status.payload();
        let len = InterconnectFrame::new(InterconnectFrameKind::Data, CHANNEL, sequence, &payload)
            .encode_into(output)
            .map_err(Error::Frame)?;
        self.pending = Some(status);
        Ok(len)
    }
    pub fn accept_ack(&mut self, frame: InterconnectFrame<'_>) -> Result<Status, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let status = self.pending.ok_or(Error::Busy)?;
        if frame.kind() != InterconnectFrameKind::Poll
            || frame.channel() != CHANNEL
            || Some(frame.sequence()) != self.sequence
            || frame.payload() != status.payload()
        {
            self.stopped = true;
            return Err(Error::Malformed);
        }
        self.pending = None;
        self.sequence = self.sequence.and_then(|s| s.checked_add(1));
        Ok(status)
    }
}

impl Default for Sender {
    fn default() -> Self {
        Self::new()
    }
}
