

use super::{
    apdu::ApduHandler, chunk_ccid_bridge::ChunkCcidBridge, chunk_ctap2_link::ChunkCtap2Link,
    ingress::IngressArbiter,
};
use crate::{
    ctaphid::trusted::TrustedBackend,
    transport::interconnect::{
        InterconnectDecoder, InterconnectFrame, InterconnectFrameKind,
        chunk::{Channel, Error, FRAME_MAX},
        chunk_status,
    },
};

#[derive(Clone, Copy)]
enum Flight {
    Hid,
    Ccid,
    Reset,
}
pub struct ChunkUsbLink<'a, A> {
    decoder: InterconnectDecoder<FRAME_MAX>,
    hid: ChunkCtap2Link<'a>,
    ccid: ChunkCcidBridge<'a, A>,
    capacities: [u8; 4],
    ccid_enabled: bool,
    resetting: bool,
    ready: bool,
    stopped: bool,
    flight: Option<Flight>,
    ccid_first: bool,
}
impl<'a, A> ChunkUsbLink<'a, A> {

    pub fn needs_poll(&self) -> bool {
        self.stopped || self.resetting || self.flight.is_some()
            || (self.ready && (self.hid.needs_poll()
                || (self.ccid_enabled && self.ccid.needs_poll())))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn init_in_place<'d>(destination: &'d mut core::mem::MaybeUninit<Self>, hid_request: &'a mut [u8], hid_response: &'a mut [u8], instance: u8, ccid_request: &'a mut [u8], ccid_response: &'a mut [u8], handler: A) -> &'d mut Self {
        Self::init_with(destination, hid_request, hid_response, instance, ccid_request, ccid_response, |slot| slot.write(handler))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn init_with<'d>(destination: &'d mut core::mem::MaybeUninit<Self>, hid_request: &'a mut [u8], hid_response: &'a mut [u8], instance: u8, ccid_request: &'a mut [u8], ccid_response: &'a mut [u8], initialize: impl for<'b> FnOnce(&'b mut core::mem::MaybeUninit<A>) -> &'b mut A) -> &'d mut Self {
        assert!(!ccid_request.is_empty() && ccid_request.len() <= u16::MAX as usize);
        assert!(!ccid_response.is_empty() && ccid_response.len() <= u16::MAX as usize);
        let r = (ccid_request.len() as u16).to_be_bytes();
        let s = (ccid_response.len() as u16).to_be_bytes();
        let pointer = destination.as_mut_ptr();
        unsafe {
            let decoder = &mut *core::ptr::addr_of_mut!((*pointer).decoder).cast::<core::mem::MaybeUninit<InterconnectDecoder<FRAME_MAX>>>();
            InterconnectDecoder::init_in_place(decoder);
            let hid = &mut *core::ptr::addr_of_mut!((*pointer).hid).cast::<core::mem::MaybeUninit<ChunkCtap2Link<'a>>>();
            ChunkCtap2Link::init_in_place(hid, hid_request, hid_response, instance);
            let ccid = &mut *core::ptr::addr_of_mut!((*pointer).ccid).cast::<core::mem::MaybeUninit<ChunkCcidBridge<'a, A>>>();
            ChunkCcidBridge::init_in_place(ccid, ccid_request, ccid_response, initialize);
            core::ptr::addr_of_mut!((*pointer).capacities).write([r[0], r[1], s[0], s[1]]);
            core::ptr::addr_of_mut!((*pointer).ccid_enabled).write(false);
            core::ptr::addr_of_mut!((*pointer).resetting).write(false);
            core::ptr::addr_of_mut!((*pointer).ready).write(false);
            core::ptr::addr_of_mut!((*pointer).stopped).write(false);
            core::ptr::addr_of_mut!((*pointer).flight).write(None);
            core::ptr::addr_of_mut!((*pointer).ccid_first).write(false);
            destination.assume_init_mut()
        }
    }
    pub fn new(
        hid_request: &'a mut [u8],
        hid_response: &'a mut [u8],
        instance: u8,
        ccid_request: &'a mut [u8],
        ccid_response: &'a mut [u8],
        handler: A,
    ) -> Self {
        assert!(!ccid_request.is_empty() && ccid_request.len() <= u16::MAX as usize);
        assert!(!ccid_response.is_empty() && ccid_response.len() <= u16::MAX as usize);
        let r = (ccid_request.len() as u16).to_be_bytes();
        let s = (ccid_response.len() as u16).to_be_bytes();
        Self {
            decoder: InterconnectDecoder::new(),
            hid: ChunkCtap2Link::new(hid_request, hid_response, instance),
            ccid: ChunkCcidBridge::new(ccid_request, ccid_response, handler),
            capacities: [r[0], r[1], s[0], s[1]],
            ccid_enabled: false,
            resetting: false,
            ready: false,
            stopped: false,
            flight: None,
            ccid_first: false,
        }
    }
    pub fn receive_byte<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        byte: u8,
    ) -> Result<(), Error>
    where
        A: ApduHandler<IngressArbiter<T>>,
    {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        let Some(frame) = self.decoder.push(byte).map_err(Error::Frame)? else {
            return Ok(());
        };
        if frame.kind() == InterconnectFrameKind::Reset {
            if frame.channel() != chunk_status::CHANNEL || !matches!(frame.payload(), [1] | [2]) {
                return Err(Error::Malformed);
            }
            let enabled = frame.payload() == [2];
            if self.resetting && enabled != self.ccid_enabled {
                return Err(Error::WrongTransfer);
            }
            self.hid.receive_frame(
                arbiter,
                InterconnectFrame::new(
                    InterconnectFrameKind::Reset,
                    chunk_status::CHANNEL,
                    frame.sequence(),
                    &[1],
                ),
            )?;
            if !self.resetting {
                self.ccid.disconnect(arbiter);
            }
            self.ccid_enabled = enabled;
            self.resetting = true;
            self.ready = false;
            return Ok(());
        }
        if !self.ready {
            return Err(Error::Busy);
        }
        let ccid = frame.channel() == Channel::Ccid as u8
            || (frame.channel() == chunk_status::CHANNEL
                && frame.payload().get(1) == Some(&(Channel::Ccid as u8)));
        if ccid {
            if !self.ccid_enabled {
                return Err(Error::WrongChannel);
            }
            self.ccid.receive(arbiter, frame)
        } else {
            self.hid.receive_frame(arbiter, frame)
        }
    }


    pub fn rejected_header_metadata(&self) -> Option<(u8, u8, u16)> {
        self.decoder.rejected_header_metadata()
    }
    pub fn needs_queue_drain(&self) -> bool {
        self.hid.needs_queue_drain()
    }

    pub const fn is_resetting(&self) -> bool {
        self.resetting
    }
    pub fn queues_drained(&mut self) {
        self.decoder.wipe();
        self.hid.queues_drained();
    }
    pub fn poll<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        output: &mut [u8],
    ) -> Result<usize, Error>
    where
        A: ApduHandler<IngressArbiter<T>>,
    {
        if self.stopped {
            self.ccid.settle_disconnect(arbiter);
            let _ = self.hid.poll(arbiter, output);
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Ok(0);
        }
        if self.resetting {
            if !self.ccid.settle_disconnect(arbiter) {
                return Ok(0);
            }
            let n = self.hid.poll(arbiter, output)?;
            if n == 0 {
                return Ok(0);
            }
            // The underlying link can only emit its Reset ACK in this phase.
            self.ccid.restart_after_cleanup(arbiter)?;
            let n = if self.ccid_enabled {
                let mut d = InterconnectDecoder::<FRAME_MAX>::new();
                let mut epoch = None;
                let mut limits = [0; 9];
                for b in &output[..n] {
                    if let Some(frame) = d.push(*b).map_err(Error::Frame)? {
                        epoch = Some(frame.sequence());
                        limits[..5].copy_from_slice(frame.payload());
                    }
                }
                limits[0] = 2;
                limits[5..].copy_from_slice(&self.capacities);
                InterconnectFrame::new(
                    InterconnectFrameKind::Reset,
                    chunk_status::CHANNEL,
                    epoch.ok_or(Error::Malformed)?,
                    &limits,
                )
                .encode_into(output)
                .map_err(Error::Frame)?
            } else {
                n
            };
            self.flight = Some(Flight::Reset);
            return Ok(n);
        }
        if !self.ready {
            return Ok(0);
        }
        // One frame per physical write, with round-robin fairness between APs.
        for ccid in [self.ccid_first, !self.ccid_first] {
            let n = if ccid {
                if !self.ccid_enabled {
                    continue;
                }
                self.ccid.poll(arbiter, output)?
            } else {
                self.hid.poll(arbiter, output)?
            };
            if n != 0 {
                self.flight = Some(if ccid { Flight::Ccid } else { Flight::Hid });
                self.ccid_first = !ccid;
                return Ok(n);
            }
        }
        Ok(0)
    }
    pub fn sent(&mut self) -> Result<(), Error> {
        match self.flight.take().ok_or(Error::OutOfOrder)? {
            Flight::Hid => self.hid.sent(),
            Flight::Ccid => self.ccid.sent(),
            Flight::Reset => {
                self.hid.sent()?;
                self.resetting = false;
                self.ready = true;
                Ok(())
            }
        }
    }



    pub fn restart_after_cleanup<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
    ) -> Result<(), Error>
    where
        A: ApduHandler<IngressArbiter<T>>,
    {
        if !self.stopped {
            return Err(Error::Busy);
        }
        let hid_done = self.hid.settle_disconnect(arbiter);
        let ccid_done = self.ccid.settle_disconnect(arbiter);
        if !hid_done || !ccid_done {
            return Err(Error::Busy);
        }
        self.hid.restart_after_cleanup(arbiter)?;
        self.ccid.restart_after_cleanup(arbiter)?;
        self.decoder.wipe();
        self.ready = false;
        self.resetting = false;
        self.flight = None;
        self.stopped = false;
        Ok(())
    }
    pub fn waiting_for_link(&self) -> bool {
        self.decoder.is_receiving()
            || self.hid.waiting_for_link()
            || self.ccid.waiting_for_link()
            || self.flight.is_some()
    }
    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>)
    where
        A: ApduHandler<IngressArbiter<T>>,
    {
        self.hid.disconnect(arbiter);
        self.ccid.disconnect(arbiter);
        self.decoder.wipe();
        self.ready = false;
        self.resetting = false;
        self.stopped = true;
        self.flight = None;
    }
}
