

use super::{chunk_ctap2_bridge::ChunkCtap2Bridge, ingress::IngressArbiter};
use crate::{
    ctaphid::trusted::TrustedBackend,
    transport::interconnect::{
        InterconnectDecoder, InterconnectFrame, InterconnectFrameKind,
        chunk::{Error, FRAME_MAX},
        chunk_status::CHANNEL,
    },
};

pub struct ChunkCtap2Link<'a> {
    decoder: InterconnectDecoder<FRAME_MAX>,
    bridge: ChunkCtap2Bridge<'a>,
    limits: [u8; 5],
    epoch: Option<u16>,
    ready: bool,
    resetting: bool,
    drained: bool,
    reset_in_flight: bool,
    stopped: bool,
}

impl<'a> ChunkCtap2Link<'a> {
    pub fn needs_poll(&self) -> bool {
        self.stopped || self.resetting || (self.ready && self.bridge.needs_poll())
    }

    pub fn init_in_place<'d>(
        destination: &'d mut core::mem::MaybeUninit<Self>,
        request: &'a mut [u8],
        response: &'a mut [u8],
        instance: u8,
    ) -> &'d mut Self {
        assert!(!request.is_empty() && request.len() <= u16::MAX as usize);
        assert!(!response.is_empty() && response.len() <= u16::MAX as usize);
        let a = (request.len() as u16).to_be_bytes();
        let b = (response.len() as u16).to_be_bytes();
        let pointer = destination.as_mut_ptr();
        unsafe {
            let decoder = &mut *core::ptr::addr_of_mut!((*pointer).decoder)
                .cast::<core::mem::MaybeUninit<InterconnectDecoder<FRAME_MAX>>>();
            InterconnectDecoder::init_in_place(decoder);
            core::ptr::addr_of_mut!((*pointer).bridge)
                .write(ChunkCtap2Bridge::new(request, response, instance));
            core::ptr::addr_of_mut!((*pointer).limits).write([1, a[0], a[1], b[0], b[1]]);
            core::ptr::addr_of_mut!((*pointer).epoch).write(None);
            core::ptr::addr_of_mut!((*pointer).ready).write(false);
            core::ptr::addr_of_mut!((*pointer).resetting).write(false);
            core::ptr::addr_of_mut!((*pointer).drained).write(false);
            core::ptr::addr_of_mut!((*pointer).reset_in_flight).write(false);
            core::ptr::addr_of_mut!((*pointer).stopped).write(false);
            destination.assume_init_mut()
        }
    }
    pub fn new(request: &'a mut [u8], response: &'a mut [u8], instance: u8) -> Self {
        assert!(!request.is_empty() && request.len() <= u16::MAX as usize);
        assert!(!response.is_empty() && response.len() <= u16::MAX as usize);
        let a = (request.len() as u16).to_be_bytes();
        let b = (response.len() as u16).to_be_bytes();
        Self {
            decoder: InterconnectDecoder::new(),
            bridge: ChunkCtap2Bridge::new(request, response, instance),
            limits: [1, a[0], a[1], b[0], b[1]],
            epoch: None,
            ready: false,
            resetting: false,
            drained: false,
            reset_in_flight: false,
            stopped: false,
        }
    }
    pub fn receive_byte<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        byte: u8,
    ) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let Some(frame) = self.decoder.push(byte).map_err(Error::Frame)? else {
            return Ok(());
        };
        let mut payload = zeroize::Zeroizing::new([0; 64]);
        let len = frame.payload().len();
        payload[..len].copy_from_slice(frame.payload());
        let (kind, channel, sequence) = (frame.kind(), frame.channel(), frame.sequence());
        self.receive_frame(
            arbiter,
            InterconnectFrame::new(kind, channel, sequence, &payload[..len]),
        )
    }


    pub fn receive_frame<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        frame: InterconnectFrame<'_>,
    ) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if frame.kind() == InterconnectFrameKind::Reset {
            // Peer proposes an epoch; Main publishes capacities only in its ACK.
            if frame.channel() != CHANNEL || frame.payload() != [1] || self.reset_in_flight {
                return Err(Error::Malformed);
            }
            if self.resetting {
                return if self.epoch == Some(frame.sequence()) {
                    Ok(())
                } else {
                    Err(Error::WrongTransfer)
                };
            }
            if self.epoch == Some(frame.sequence()) {
                return Err(Error::WrongTransfer);
            }
            self.bridge.disconnect(arbiter);
            self.ready = false;
            self.resetting = true;
            self.drained = false;
            self.epoch = Some(frame.sequence());
            return Ok(());
        }
        if !self.ready || self.resetting {
            return Err(Error::Busy);
        }
        self.bridge.receive(arbiter, frame)
    }
    pub fn needs_queue_drain(&self) -> bool {
        self.resetting && !self.drained
    }

    pub fn queues_drained(&mut self) {
        if self.resetting && !self.reset_in_flight {
            self.decoder.wipe();
            self.drained = true;
        }
    }
    pub fn poll<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if self.stopped {
            self.bridge.settle_disconnect(arbiter);
            return Err(Error::Stopped);
        }
        if self.resetting {
            if !self.drained || self.reset_in_flight || !self.bridge.settle_disconnect(arbiter) {
                return Ok(0);
            }
            let len = InterconnectFrame::new(
                InterconnectFrameKind::Reset,
                CHANNEL,
                self.epoch.ok_or(Error::Stopped)?,
                &self.limits,
            )
            .encode_into(output)
            .map_err(Error::Frame)?;
            self.bridge.restart_after_cleanup(arbiter)?;
            self.reset_in_flight = true;
            return Ok(len);
        }
        if !self.ready {
            return Ok(0);
        }
        self.bridge.poll(arbiter, output)
    }
    pub fn sent(&mut self) -> Result<(), Error> {
        if self.reset_in_flight {
            self.reset_in_flight = false;
            self.resetting = false;
            self.ready = true;
            Ok(())
        } else {
            self.bridge.sent()
        }
    }


    pub fn restart_after_cleanup<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<T>,
    ) -> Result<(), Error> {
        if !self.stopped {
            return Err(Error::Busy);
        }
        self.bridge.restart_after_cleanup(arbiter)?;
        self.decoder.wipe();
        self.ready = false;
        self.resetting = false;
        self.drained = false;
        self.reset_in_flight = false;
        self.stopped = false;
        Ok(())
    }
    pub fn settle_disconnect<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
    ) -> bool {
        self.stopped && self.bridge.settle_disconnect(arbiter)
    }
    pub fn waiting_for_link(&self) -> bool {
        self.decoder.is_receiving() || self.resetting || self.bridge.waiting_for_link()
    }
    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) {
        self.bridge.disconnect(arbiter);
        self.decoder.wipe();
        self.ready = false;
        self.resetting = false;
        self.reset_in_flight = false;
        self.stopped = true;
    }
}
