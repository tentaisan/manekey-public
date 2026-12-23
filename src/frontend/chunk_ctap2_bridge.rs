

use super::{
    chunk_ctap2::ChunkCtap2Ingress, ingress::IngressArbiter, internal::InternalCtapResult,
};
use crate::{
    ctaphid::trusted::TrustedBackend,
    transport::interconnect::{
        InterconnectFrame, InterconnectFrameKind,
        chunk::{Channel, Direction, Error, SendState},
        chunk_status::{self, State, Status},
    },
};
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Receiving,
    Credit(bool),
    Ready,
    Pending,
    Status(State),
    Reply,
    ReplyAck,
    Canceling,
    Stopped,
}
#[derive(Clone, Copy)]
enum Flight {
    Credit(bool),
    Status,
    Reply,
    Cancel,
}



pub struct ChunkCtap2Bridge<'a> {
    ingress: ChunkCtap2Ingress<'a>,
    response: &'a mut [u8],
    response_len: usize,
    reply: Option<SendState>,
    status: chunk_status::Sender,
    status_waiting: bool,
    transfer_id: u32,
    phase: Phase,
    flight: Option<Flight>,
    receiving_partial: bool,
}

impl<'a> ChunkCtap2Bridge<'a> {


    pub fn needs_poll(&self) -> bool {
        self.phase != Phase::Receiving || self.flight.is_some()
    }
    pub fn new(request: &'a mut [u8], response: &'a mut [u8], instance: u8) -> Self {
        response.zeroize();
        Self {
            ingress: ChunkCtap2Ingress::new(request, instance),
            response,
            response_len: 0,
            reply: None,
            status: chunk_status::Sender::new(),
            status_waiting: false,
            transfer_id: 0,
            phase: Phase::Receiving,
            flight: None,
            receiving_partial: false,
        }
    }



    pub fn receive<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        frame: InterconnectFrame<'_>,
    ) -> Result<(), Error> {
        if self.phase == Phase::Stopped {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if frame.channel() == chunk_status::CHANNEL {
            if !self.status_waiting {
                return Err(Error::OutOfOrder);
            }
            let status = self.status.accept_ack(frame)?;
            self.status_waiting = false;
            if self.phase == Phase::Canceling {
                return Ok(());
            }
            if !matches!(self.phase, Phase::Status(_)) {
                return Err(Error::OutOfOrder);
            }
            if status.state.is_terminal() {
                self.ingress.release_after_reply_delivery(arbiter)?;
                self.phase = Phase::Receiving;
            } else {
                self.phase = Phase::Pending;
            }
            return Ok(());
        }
        if frame.kind() == InterconnectFrameKind::Cancel {
            self.ingress.begin_cancel(arbiter, frame)?;
            self.receiving_partial = false;
            self.wipe_reply();
            self.phase = Phase::Canceling;
            return Ok(());
        }
        match self.phase {
            Phase::Receiving => {
                let progress = self.ingress.accept(frame)?;
                self.transfer_id = progress.transfer_id;
                self.receiving_partial = !progress.complete;
                self.phase = Phase::Credit(progress.complete);
                Ok(())
            }
            Phase::ReplyAck => {
                let reply = self.reply.as_mut().ok_or(Error::Stopped)?;
                reply.accept_credit(frame)?;
                if reply.is_complete() {
                    self.ingress.release_after_reply_delivery(arbiter)?;
                    self.wipe_reply();
                    self.phase = Phase::Receiving;
                } else {
                    self.phase = Phase::Reply;
                }
                Ok(())
            }
            _ => Err(Error::Busy),
        }
    }




    pub fn poll<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if self.phase == Phase::Stopped {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Ok(0);
        }
        if self.phase == Phase::Ready || self.phase == Phase::Pending {
            let outcome = if self.phase == Phase::Ready {
                if self.ingress.channel() == Channel::Echo {
                    Some(InternalCtapResult::Response(self.ingress.echo_response()?))
                } else {
                    Some(self.ingress.dispatch(arbiter)?)
                }
            } else {
                self.ingress.poll(arbiter)
            };
            if let Some(outcome) = outcome {
                match outcome {
                    InternalCtapResult::Response(bytes) => {
                        if bytes.is_empty() || bytes.len() > self.response.len() {
                            return Err(Error::TooLong);
                        }
                        self.response[..bytes.len()].copy_from_slice(bytes);
                        self.response_len = bytes.len();
                        self.reply = Some(SendState::new(
                            bytes.len(),
                            self.ingress.channel(),
                            Direction::Response,
                            self.transfer_id,
                        )?);
                        self.phase = Phase::Reply;
                    }
                    InternalCtapResult::UserPresencePending => {
                        self.phase = Phase::Status(State::UserPresencePending)
                    }
                    InternalCtapResult::Busy => self.phase = Phase::Status(State::Busy),
                    InternalCtapResult::InvalidRequest => {
                        self.phase = Phase::Status(State::InvalidRequest)
                    }
                }
            }
        }
        let (len, flight) = match self.phase {
            Phase::Credit(complete) => (
                self.ingress.encode_credit(output)?,
                Flight::Credit(complete),
            ),
            Phase::Status(state) if !self.status_waiting => {
                let len = self.status.encode(
                    Status {
                        application: Channel::Ctap2,
                        transfer_id: self.transfer_id,
                        state,
                    },
                    output,
                )?;
                self.status_waiting = true;
                (len, Flight::Status)
            }
            Phase::Reply => {
                let len = self
                    .reply
                    .as_mut()
                    .ok_or(Error::Stopped)?
                    .encode_next(&self.response[..self.response_len], output)?;
                (len, Flight::Reply)
            }
            Phase::Canceling if !self.status_waiting => {
                match self.ingress.finish_cancel(arbiter, output) {
                    Ok(len) => (len, Flight::Cancel),
                    Err(Error::Busy) => return Ok(0),
                    Err(error) => return Err(error),
                }
            }
            _ => return Ok(0),
        };
        self.flight = Some(flight);
        Ok(len)
    }



    pub fn sent(&mut self) -> Result<(), Error> {
        match self.flight.take().ok_or(Error::OutOfOrder)? {
            Flight::Credit(complete) => {
                self.phase = if complete {
                    Phase::Ready
                } else {
                    Phase::Receiving
                }
            }
            Flight::Status => {}
            Flight::Reply => self.phase = Phase::ReplyAck,
            Flight::Cancel => self.phase = Phase::Receiving,
        }
        Ok(())
    }

    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) {
        self.ingress.disconnect(arbiter);
        self.status.stop();
        self.status_waiting = false;
        self.flight = None;
        self.receiving_partial = false;
        self.wipe_reply();
        self.phase = Phase::Stopped;
    }
    pub fn settle_disconnect<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
    ) -> bool {
        self.phase == Phase::Stopped && self.ingress.settle_disconnect(arbiter)
    }
    fn wipe_reply(&mut self) {
        self.reply = None;
        self.response.zeroize();
        self.response_len = 0;
    }

    pub fn restart_after_cleanup<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<T>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Stopped {
            return Err(Error::Busy);
        }
        self.ingress.restart_after_cleanup(arbiter)?;
        self.status = chunk_status::Sender::new();
        self.transfer_id = 0;
        self.phase = Phase::Receiving;
        Ok(())
    }
    pub fn waiting_for_link(&self) -> bool {
        self.receiving_partial
            || self.flight.is_some()
            || self.status_waiting
            || self.phase == Phase::ReplyAck
    }
}

impl Drop for ChunkCtap2Bridge<'_> {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}
