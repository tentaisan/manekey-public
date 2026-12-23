

use super::apdu::{ApduHandler, ApduOutcome, ApduReply};
use manekey_interconnect::{
    InterconnectFrame,
    chunk::{self, Channel, Direction, Progress, Receiver},
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Receiving,
    Ready,
    Pending,
    Reply,
    Canceling,
    Stopped,
}

pub struct ChunkApduIngress<'a, A> {
    receiver: Receiver<'a>,
    handler: A,
    phase: Phase,
    final_credit: bool,
}

impl<'a, A> ChunkApduIngress<'a, A> {
    pub fn new(request: &'a mut [u8], handler: A) -> Self {
        Self {
            receiver: Receiver::new(request, Channel::Apdu, Direction::Request),
            handler,
            phase: Phase::Receiving,
            final_credit: false,
        }
    }
    pub fn accept(&mut self, frame: InterconnectFrame<'_>) -> Result<Progress, chunk::Error> {
        if self.phase != Phase::Receiving {
            return Err(chunk::Error::Busy);
        }
        // Caller must disconnect the handler after an invalid frame. Do not
        // hide that obligation by switching to Stopped before it can do so.
        let progress = self.receiver.accept(frame)?;
        self.final_credit = progress.complete;
        Ok(progress)
    }
    pub fn encode_credit(&mut self, output: &mut [u8]) -> Result<usize, chunk::Error> {
        let len = self.receiver.encode_credit(output)?;
        if self.final_credit {
            self.phase = Phase::Ready;
        }
        Ok(len)
    }


    pub fn dispatch<C>(&mut self, context: &mut C) -> Result<ApduOutcome<'_>, chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Ready {
            return Err(chunk::Error::Busy);
        }
        self.phase = Phase::Pending;
        let outcome = self
            .handler
            .handle_apdu(context, self.receiver.message().ok_or(chunk::Error::Busy)?);
        if !matches!(outcome, ApduOutcome::Deferred) {
            self.phase = Phase::Reply;
        }
        Ok(outcome)
    }
    pub fn poll<C>(&mut self, context: &mut C) -> Option<ApduReply<'_>>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Pending {
            return None;
        }
        let reply = self.handler.poll_deferred(context)?;
        self.phase = Phase::Reply;
        Some(reply)
    }


    pub fn release_after_reply_delivery<C>(&mut self, context: &C) -> Result<(), chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Reply || self.handler.owns_pending(context) {
            return Err(chunk::Error::Busy);
        }
        self.receiver.release_after_owner_complete()?;
        self.phase = Phase::Receiving;
        self.final_credit = false;
        Ok(())
    }
    pub fn begin_cancel<C>(
        &mut self,
        context: &mut C,
        frame: InterconnectFrame<'_>,
    ) -> Result<(), chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if matches!(self.phase, Phase::Stopped | Phase::Canceling) {
            return Err(chunk::Error::Stopped);
        }
        self.receiver.begin_cancel(frame)?;
        self.handler.cancel_exchange(context);
        self.phase = Phase::Canceling;
        Ok(())
    }
    pub fn finish_cancel<C>(
        &mut self,
        context: &mut C,
        output: &mut [u8],
    ) -> Result<usize, chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Canceling {
            return Err(chunk::Error::Busy);
        }
        self.handler.poll_cancel(context);
        if self.handler.owns_pending(context) {
            return Err(chunk::Error::Busy);
        }
        let len = self.receiver.finish_cancel_after_owner_release(output)?;
        self.phase = Phase::Receiving;
        self.final_credit = false;
        Ok(len)
    }
    pub fn disconnect<C>(&mut self, context: &mut C)
    where
        A: ApduHandler<C>,
    {
        self.receiver.disconnect();
        self.handler.disconnect(context);
        self.phase = Phase::Stopped;
    }


    pub fn settle_disconnect<C>(&mut self, context: &mut C) -> bool
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Stopped {
            return false;
        }
        self.handler.poll_cancel(context);
        !self.handler.owns_pending(context)
    }
}
