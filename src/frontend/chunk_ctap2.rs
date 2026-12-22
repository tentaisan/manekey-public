

use super::{
    ingress::IngressArbiter,
    internal::{InternalCtapFrontend, InternalCtapResult},
};
use crate::ctaphid::trusted::TrustedBackend;
use manekey_interconnect::{
    InterconnectFrame,
    chunk::{self, Channel, Direction, Progress, Receiver},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Receiving,
    Ready,
    Pending,
    Reply,
    Canceling,
    Stopped,
}




























































































































































































pub struct ChunkCtap2Ingress<'a> {
    receiver: Receiver<'a>,
    frontend: InternalCtapFrontend,
    phase: Phase,
    final_credit: bool,
    channel: Channel,
    inactive_channel: Channel,
    inactive_next_id: Option<u32>,
}

impl<'a> ChunkCtap2Ingress<'a> {
    pub fn new(request: &'a mut [u8], instance: u8) -> Self {
        Self {
            receiver: Receiver::new(request, Channel::Ctap2, Direction::Request),
            frontend: InternalCtapFrontend::new(instance),
            phase: Phase::Receiving,
            final_credit: false,
            channel: Channel::Ctap2,
            inactive_channel: Channel::Echo,
            inactive_next_id: Some(0),
        }
    }


    pub fn accept(&mut self, frame: InterconnectFrame<'_>) -> Result<Progress, chunk::Error> {
        if self.phase != Phase::Receiving {
            return Err(chunk::Error::Busy);
        }
        if frame.channel() != self.channel as u8 {
            if frame.channel() != self.inactive_channel as u8 {
                return Err(chunk::Error::WrongChannel);
            }
            let selected = self.inactive_channel;
            self.receiver
                .swap_idle_profile(&mut self.inactive_channel, &mut self.inactive_next_id)?;
            self.channel = selected;
        }
        match self.receiver.accept(frame) {
            Ok(progress) => {
                self.final_credit = progress.complete;
                Ok(progress)
            }
            Err(error) => {
                self.phase = Phase::Stopped;
                Err(error)
            }
        }
    }

    pub fn channel(&self) -> Channel {
        self.channel
    }



    pub fn echo_response(&mut self) -> Result<&[u8], chunk::Error> {
        if self.channel != Channel::Echo || self.phase != Phase::Ready {
            return Err(chunk::Error::Busy);
        }
        self.phase = Phase::Reply;
        self.receiver.message().ok_or(chunk::Error::Busy)
    }



    pub fn encode_credit(&mut self, output: &mut [u8]) -> Result<usize, chunk::Error> {
        let len = self.receiver.encode_credit(output)?;
        if self.final_credit {
            self.phase = Phase::Ready;
        }
        Ok(len)
    }

    pub fn dispatch<'b, T: TrustedBackend>(
        &mut self,
        arbiter: &'b mut IngressArbiter<T>,
    ) -> Result<InternalCtapResult<'b>, chunk::Error> {
        if self.phase != Phase::Ready {
            return Err(chunk::Error::Busy);
        }
        if self.channel != Channel::Ctap2 {
            return Err(chunk::Error::WrongChannel);
        }
        // Mark before execution so another dispatch can never repeat side effects.
        self.phase = Phase::Pending;
        let result = self
            .frontend
            .submit_cbor(arbiter, self.receiver.message().ok_or(chunk::Error::Busy)?);
        self.phase = if matches!(result, InternalCtapResult::UserPresencePending) {
            Phase::Pending
        } else {
            Phase::Reply
        };
        Ok(result)
    }

    pub fn poll<'b, T: TrustedBackend>(
        &mut self,
        arbiter: &'b mut IngressArbiter<T>,
    ) -> Option<InternalCtapResult<'b>> {
        if self.phase != Phase::Pending {
            return None;
        }
        let result = self.frontend.poll(arbiter)?;
        if matches!(
            result,
            InternalCtapResult::Response(_) | InternalCtapResult::InvalidRequest
        ) {
            self.phase = Phase::Reply;
        }
        Some(result)
    }



    pub fn release_after_reply_delivery<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<T>,
    ) -> Result<(), chunk::Error> {
        if self.phase != Phase::Reply || self.frontend.owns_pending(arbiter) {
            return Err(chunk::Error::Busy);
        }
        self.receiver.release_after_owner_complete()?;
        self.final_credit = false;
        self.phase = Phase::Receiving;
        Ok(())
    }

    pub fn begin_cancel<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        frame: InterconnectFrame<'_>,
    ) -> Result<(), chunk::Error> {
        if matches!(self.phase, Phase::Stopped | Phase::Canceling) {
            return Err(chunk::Error::Stopped);
        }
        // Malformed cancel must not release or change an unrelated owner.
        self.receiver.begin_cancel(frame)?;
        self.phase = Phase::Canceling;
        self.frontend.cancel(arbiter);
        Ok(())
    }

    pub fn finish_cancel<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        output: &mut [u8],
    ) -> Result<usize, chunk::Error> {
        if self.phase != Phase::Canceling {
            return Err(chunk::Error::Busy);
        }
        if self.frontend.owns_pending(arbiter) {
            let _ = self.frontend.poll(arbiter);
            self.frontend.finish_cancel(arbiter);
        }
        if self.frontend.owns_pending(arbiter) {
            return Err(chunk::Error::Busy);
        }
        let len = self.receiver.finish_cancel_after_owner_release(output)?;
        self.phase = Phase::Receiving;
        self.final_credit = false;
        Ok(len)
    }

    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) {
        self.receiver.disconnect();
        self.frontend.cancel(arbiter);
        self.phase = Phase::Stopped;
    }



    pub fn settle_disconnect<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
    ) -> bool {
        if self.phase != Phase::Stopped {
            return false;
        }
        if self.frontend.owns_pending(arbiter) {
            let _ = self.frontend.poll(arbiter);
            self.frontend.finish_cancel(arbiter);
        }
        !self.frontend.owns_pending(arbiter)
    }

    pub fn restart_after_cleanup<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<T>,
    ) -> Result<(), chunk::Error> {
        if self.phase != Phase::Stopped || self.frontend.owns_pending(arbiter) {
            return Err(chunk::Error::Busy);
        }
        self.receiver.restart_after_cleanup()?;
        self.inactive_next_id = Some(0);
        self.final_credit = false;
        self.phase = Phase::Receiving;
        Ok(())
    }
}
