// SPDX-License-Identifier: Apache-2.0








use crate::{
    InterconnectDecoder, InterconnectFrame, InterconnectFrameError, InterconnectFrameKind,
};

pub const REPORT_SIZE: usize = 64;
pub const FRAME_SIZE: usize = 75;
pub const CHANNEL: u8 = 1;

#[derive(Debug, Eq, PartialEq)]
pub enum Input<'a> {
    ResetRequired,
    Report(&'a [u8; REPORT_SIZE]),
    ReportDelivered,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Frame(InterconnectFrameError),
    Protocol,
    NotReady,
    Busy,
}

pub struct MainPeer {
    decoder: InterconnectDecoder<FRAME_SIZE>,
    epoch: Option<u16>,
    ready: bool,
    stopped: bool,
    rx_sequence: u16,
    tx_sequence: u16,
    rx_pending: bool,
    tx_pending: bool,
}

impl MainPeer {
    pub const fn new() -> Self {
        Self {
            decoder: InterconnectDecoder::new(),
            epoch: None,
            ready: false,
            stopped: false,
            rx_sequence: 0,
            tx_sequence: 0,
            rx_pending: false,
            tx_pending: false,
        }
    }


    pub fn disconnect(&mut self) {
        self.decoder.wipe();
        self.ready = false;
        self.stopped = true;
        self.epoch = None;
    }


    pub fn reconnect(&mut self) {
        *self = Self::new();
    }

    pub fn is_receiving(&self) -> bool {
        self.decoder.is_receiving()
    }

    pub fn push(&mut self, byte: u8) -> Result<Option<Input<'_>>, Error> {
        if self.stopped {
            return Err(Error::NotReady);
        }
        let frame = match self.decoder.push(byte) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(None),
            Err(error) => {
                self.stopped = true;
                return Err(Error::Frame(error));
            }
        };
        if frame.channel() == CHANNEL {
            match frame.kind() {
                InterconnectFrameKind::Reset if frame.payload().is_empty() => {
                    self.ready = false;
                    self.epoch = Some(frame.sequence());
                    self.rx_pending = false;
                    self.tx_pending = false;
                    return Ok(Some(Input::ResetRequired));
                }
                InterconnectFrameKind::Data
                    if self.ready
                        && !self.rx_pending
                        && frame.sequence() == self.rx_sequence
                        && frame.payload().len() == REPORT_SIZE =>
                {
                    self.rx_pending = true;
                    let report = frame.payload().try_into().map_err(|_| Error::Protocol)?;
                    return Ok(Some(Input::Report(report)));
                }
                InterconnectFrameKind::Poll
                    if self.ready
                        && self.tx_pending
                        && frame.sequence() == self.tx_sequence
                        && frame.payload().is_empty() =>
                {
                    self.tx_pending = false;
                    self.tx_sequence = self.tx_sequence.wrapping_add(1);
                    return Ok(Some(Input::ReportDelivered));
                }
                _ => {}
            }
        }
        self.stopped = true;
        Err(Error::Protocol)
    }


    pub fn ack_reset(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped || self.ready {
            return Err(Error::NotReady);
        }
        let epoch = self.epoch.ok_or(Error::NotReady)?;
        let len = encode(InterconnectFrameKind::Reset, epoch, &[], output)?;
        self.rx_sequence = 0;
        self.tx_sequence = 0;
        self.rx_pending = false;
        self.tx_pending = false;
        self.ready = true;
        Ok(len)
    }


    pub fn ack_report(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if self.stopped || !self.ready || !self.rx_pending {
            return Err(Error::NotReady);
        }
        let len = encode(InterconnectFrameKind::Poll, self.rx_sequence, &[], output)?;
        self.rx_pending = false;
        self.rx_sequence = self.rx_sequence.wrapping_add(1);
        Ok(len)
    }


    pub fn encode_report(
        &mut self,
        report: &[u8; REPORT_SIZE],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if self.stopped || !self.ready {
            return Err(Error::NotReady);
        }
        if self.tx_pending {
            return Err(Error::Busy);
        }
        let len = encode(
            InterconnectFrameKind::Data,
            self.tx_sequence,
            report,
            output,
        )?;
        self.tx_pending = true;
        Ok(len)
    }
}

impl Default for MainPeer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MainPeer {
    fn drop(&mut self) {
        self.decoder.wipe();
    }
}

fn encode(
    kind: InterconnectFrameKind,
    sequence: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    InterconnectFrame::new(kind, CHANNEL, sequence, payload)
        .encode_into(output)
        .map_err(Error::Frame)
}
