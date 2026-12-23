

use super::{
    apdu::ApduHandler,
    chunk_ccid::{ChunkCcidIngress, Outcome},
};
use crate::transport::interconnect::{
    InterconnectFrame, InterconnectFrameKind,
    chunk::{Channel, Direction, Error, SendState},
    chunk_status::{self, State, Status},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Receiving,
    Credit(bool),
    Ready,
    Pending,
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

pub struct ChunkCcidBridge<'a, A> {
    ingress: ChunkCcidIngress<'a, A>,
    phase: Phase,
    flight: Option<Flight>,
    sender: Option<SendState>,
    status: chunk_status::Sender,
    status_waiting: bool,
    transfer_id: u32,
    partial: bool,
}
impl<'a, A> ChunkCcidBridge<'a, A> {


    pub fn needs_poll(&self) -> bool {
        self.phase != Phase::Receiving || self.flight.is_some()
    }

    pub fn init_in_place<'d>(destination: &'d mut core::mem::MaybeUninit<Self>, request: &'a mut [u8], response: &'a mut [u8], initialize: impl for<'b> FnOnce(&'b mut core::mem::MaybeUninit<A>) -> &'b mut A) -> &'d mut Self {
        let pointer = destination.as_mut_ptr();
        unsafe {
            let ingress = &mut *core::ptr::addr_of_mut!((*pointer).ingress).cast::<core::mem::MaybeUninit<ChunkCcidIngress<'a, A>>>();
            ChunkCcidIngress::init_in_place(ingress, request, response, initialize);
            core::ptr::addr_of_mut!((*pointer).phase).write(Phase::Receiving);
            core::ptr::addr_of_mut!((*pointer).flight).write(None);
            core::ptr::addr_of_mut!((*pointer).sender).write(None);
            core::ptr::addr_of_mut!((*pointer).status).write(chunk_status::Sender::new());
            core::ptr::addr_of_mut!((*pointer).status_waiting).write(false);
            core::ptr::addr_of_mut!((*pointer).transfer_id).write(0);
            core::ptr::addr_of_mut!((*pointer).partial).write(false);
            destination.assume_init_mut()
        }
    }
    pub fn new(request: &'a mut [u8], response: &'a mut [u8], handler: A) -> Self {
        Self {
            ingress: ChunkCcidIngress::new(request, response, handler),
            phase: Phase::Receiving,
            flight: None,
            sender: None,
            status: chunk_status::Sender::new(),
            status_waiting: false,
            transfer_id: 0,
            partial: false,
        }
    }
    pub fn receive<C>(&mut self, context: &mut C, frame: InterconnectFrame<'_>) -> Result<(), Error>
    where
        A: ApduHandler<C>,
    {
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
            self.status.accept_ack(frame)?;
            self.status_waiting = false;
            return Ok(());
        }
        if frame.kind() == InterconnectFrameKind::Cancel {
            self.ingress.begin_abort(context, frame)?;
            self.sender = None;
            self.partial = false;
            self.phase = Phase::Canceling;
            return Ok(());
        }
        match self.phase {
            Phase::Receiving => {
                let progress = self.ingress.accept(frame)?;
                self.transfer_id = progress.transfer_id;
                self.partial = !progress.complete;
                self.phase = Phase::Credit(progress.complete);
            }
            Phase::ReplyAck => {
                let sender = self.sender.as_mut().ok_or(Error::Stopped)?;
                sender.accept_credit(frame)?;
                if sender.is_complete() {
                    self.ingress.release_after_reply_delivery(context)?;
                    self.sender = None;
                    self.phase = Phase::Receiving;
                } else {
                    self.phase = Phase::Reply;
                }
            }
            _ => return Err(Error::Busy),
        }
        Ok(())
    }

    pub fn poll<C>(&mut self, context: &mut C, output: &mut [u8]) -> Result<usize, Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase == Phase::Stopped {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() || self.status_waiting {
            return Ok(0);
        }
        if matches!(self.phase, Phase::Ready | Phase::Pending) {
            let result = if self.phase == Phase::Ready {
                self.ingress.dispatch(context)?
            } else {
                self.ingress.poll(context)?
            };
            match result {
                Outcome::Reply(len) => {
                    self.sender = Some(SendState::new(
                        len,
                        Channel::Ccid,
                        Direction::Response,
                        self.transfer_id,
                    )?);
                    self.phase = Phase::Reply;
                }
                Outcome::Processing => {
                    self.phase = Phase::Pending;
                    let len = self.status.encode(
                        Status {
                            application: Channel::Ccid,
                            transfer_id: self.transfer_id,
                            state: State::Processing,
                        },
                        output,
                    )?;
                    self.status_waiting = true;
                    self.flight = Some(Flight::Status);
                    return Ok(len);
                }
            }
        }
        let (len, flight) = match self.phase {
            Phase::Credit(complete) => (
                self.ingress.encode_credit(output)?,
                Flight::Credit(complete),
            ),
            Phase::Reply => (
                self.sender
                    .as_mut()
                    .ok_or(Error::Stopped)?
                    .encode_next(self.ingress.response().ok_or(Error::Busy)?, output)?,
                Flight::Reply,
            ),
            Phase::Canceling => match self.ingress.finish_abort(context, output) {
                Ok(len) => (len, Flight::Cancel),
                Err(Error::Busy) => return Ok(0),
                Err(error) => return Err(error),
            },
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
            Flight::Reply => self.phase = Phase::ReplyAck,
            Flight::Cancel => self.phase = Phase::Receiving,
            Flight::Status => {}
        }
        Ok(())
    }
    pub fn disconnect<C>(&mut self, context: &mut C)
    where
        A: ApduHandler<C>,
    {
        self.ingress.disconnect(context);
        self.status.stop();
        self.status_waiting = false;
        self.sender = None;
        self.flight = None;
        self.partial = false;
        self.phase = Phase::Stopped;
    }
    pub fn settle_disconnect<C>(&mut self, context: &mut C) -> bool
    where
        A: ApduHandler<C>,
    {
        self.phase == Phase::Stopped && self.ingress.settle_disconnect(context)
    }
    pub fn restart_after_cleanup<C>(&mut self, context: &C) -> Result<(), Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Stopped {
            return Err(Error::Busy);
        }
        self.ingress.restart_after_cleanup(context)?;
        self.status = chunk_status::Sender::new();
        self.transfer_id = 0;
        self.phase = Phase::Receiving;
        Ok(())
    }
    pub fn waiting_for_link(&self) -> bool {
        self.partial
            || self.flight.is_some()
            || self.status_waiting
            || self.phase == Phase::ReplyAck
    }
}
