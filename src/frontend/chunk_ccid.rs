


use super::{
    apdu::ApduHandler,
    ccid::{CcidError, CcidFrontend},
};
use crate::transport::interconnect::{
    InterconnectFrame,
    chunk::{self, Channel, Direction, Progress, Receiver},
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {

    Reply(usize),

    Processing,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Receiving,
    Ready,
    Pending,
    DrainReply(usize),
    Reply(usize),
    Canceling,
    Stopped,
}

pub struct ChunkCcidIngress<'a, A> {
    receiver: Receiver<'a>,
    response: &'a mut [u8],
    frontend: CcidFrontend<A>,
    phase: Phase,
    final_credit: bool,
}

impl<'a, A> ChunkCcidIngress<'a, A> {

    pub fn init_in_place<'d>(destination: &'d mut core::mem::MaybeUninit<Self>, request: &'a mut [u8], response: &'a mut [u8], initialize: impl for<'b> FnOnce(&'b mut core::mem::MaybeUninit<A>) -> &'b mut A) -> &'d mut Self {
        response.zeroize();
        let pointer = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).receiver).write(Receiver::new(request, Channel::Ccid, Direction::Request));
            core::ptr::addr_of_mut!((*pointer).response).write(response);
            let frontend = &mut *core::ptr::addr_of_mut!((*pointer).frontend).cast::<core::mem::MaybeUninit<CcidFrontend<A>>>();
            CcidFrontend::init_in_place(frontend, initialize);
            core::ptr::addr_of_mut!((*pointer).phase).write(Phase::Receiving);
            core::ptr::addr_of_mut!((*pointer).final_credit).write(false);
            destination.assume_init_mut()
        }
    }
    pub fn new(request: &'a mut [u8], response: &'a mut [u8], handler: A) -> Self {
        response.zeroize();
        Self {
            receiver: Receiver::new(request, Channel::Ccid, Direction::Request),
            response,
            frontend: CcidFrontend::with_apdu(handler),
            phase: Phase::Receiving,
            final_credit: false,
        }
    }
    pub fn accept(&mut self, frame: InterconnectFrame<'_>) -> Result<Progress, chunk::Error> {
        if self.phase != Phase::Receiving {
            return Err(chunk::Error::Busy);
        }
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
    pub fn dispatch<C>(&mut self, context: &mut C) -> Result<Outcome, chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Ready {
            return Err(chunk::Error::Busy);
        }
        self.phase = Phase::Pending; // Before any AP side effect.
        let len = self
            .frontend
            .handle_message_or_defer(
                context,
                self.receiver.message().ok_or(chunk::Error::Busy)?,
                self.response,
            )
            .map_err(map_error)?;
        self.result(context, len)
    }

    pub fn poll<C>(&mut self, context: &mut C) -> Result<Outcome, chunk::Error>
    where
        A: ApduHandler<C>,
    {
        match self.phase {
            Phase::DrainReply(len) => {
                self.frontend.poll_cancel(context);
                if self.frontend.owns_pending(context) {
                    return Ok(Outcome::Processing);
                }
                if len > self.response.len() {
                    return Err(chunk::Error::TooLong);
                }
                self.phase = Phase::Reply(len);
                Ok(Outcome::Reply(len))
            }
            Phase::Pending => {
                let len = self
                    .frontend
                    .poll(context, self.response)
                    .map_err(map_error)?;
                self.result(context, len)
            }
            _ => Err(chunk::Error::Busy),
        }
    }
    fn result<C>(&mut self, context: &C, len: Option<usize>) -> Result<Outcome, chunk::Error>
    where
        A: ApduHandler<C>,
    {
        let Some(len) = len else {
            return Ok(Outcome::Processing);
        };
        if len < 10 || len > self.response.len() {
            return Err(chunk::Error::Malformed);
        }
        if self.response[7] & 0xc0 == 0x80 {
            // CCID time extension is progress for the same request, not a
            // terminal response stream that would consume the transfer ID.
            self.response.zeroize();
            return Ok(Outcome::Processing);
        }
        if self.frontend.owns_pending(context) {
            self.phase = Phase::DrainReply(len);
            return Ok(Outcome::Processing);
        }
        self.phase = Phase::Reply(len);
        Ok(Outcome::Reply(len))
    }


    pub fn release_after_reply_delivery<C>(&mut self, context: &C) -> Result<(), chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if !matches!(self.phase, Phase::Reply(_)) || self.frontend.owns_pending(context) {
            return Err(chunk::Error::Busy);
        }
        self.receiver.release_after_owner_complete()?;
        self.response.zeroize();
        self.phase = Phase::Receiving;
        self.final_credit = false;
        Ok(())
    }


    pub fn begin_abort<C>(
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
        if frame.sequence() & 0xff != 0 {
            return Err(chunk::Error::Malformed);
        }
        self.receiver.begin_cancel(frame)?;
        self.response.zeroize();
        if !self
            .frontend
            .begin_abort(context, 0, (frame.sequence() >> 8) as u8)
        {
            return Err(chunk::Error::Malformed);
        }
        self.phase = Phase::Canceling;
        Ok(())
    }
    pub fn finish_abort<C>(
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
        self.frontend.poll_cancel(context);
        if self.frontend.owns_pending(context) {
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
        self.response.zeroize();
        self.frontend.disconnect(context);
        self.phase = Phase::Stopped;
    }
    pub fn settle_disconnect<C>(&mut self, context: &mut C) -> bool
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Stopped {
            return false;
        }
        self.frontend.poll_cancel(context);
        !self.frontend.owns_pending(context)
    }

    pub fn restart_after_cleanup<C>(&mut self, context: &C) -> Result<(), chunk::Error>
    where
        A: ApduHandler<C>,
    {
        if self.phase != Phase::Stopped || self.frontend.owns_pending(context) {
            return Err(chunk::Error::Busy);
        }
        self.receiver.restart_after_cleanup()?;
        self.phase = Phase::Receiving;
        self.final_credit = false;
        Ok(())
    }



    pub fn response(&self) -> Option<&[u8]> {
        match self.phase {
            Phase::Reply(len) => Some(&self.response[..len]),
            _ => None,
        }
    }
}

impl<A> Drop for ChunkCcidIngress<'_, A> {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}

fn map_error(error: CcidError) -> chunk::Error {
    match error {
        CcidError::ResponseBufferTooSmall => chunk::Error::TooLong,
        _ => chunk::Error::Malformed,
    }
}
