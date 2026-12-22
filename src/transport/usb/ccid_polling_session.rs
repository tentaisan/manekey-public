

use super::ccid_bulk::{CcidBulkAssembler, CcidBulkError};
use crate::frontend::ccid::{CcidApduHandler, CcidError, CcidFrontend};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Bulk(CcidBulkError),
    Frontend(CcidError),
    InvalidAdvance,
}

pub struct Session<A, const N: usize> {
    frontend: CcidFrontend<A>,
    assembler: CcidBulkAssembler<N>,
    control_abort: Option<(u8, u8)>,
    response: [u8; N],
    length: usize,
    sent: usize,
    zlp: bool,
    packet_size: usize,
}

impl<A, const N: usize> Session<A, N> {
    pub const fn new(handler: A) -> Self {
        Self {
            frontend: CcidFrontend::with_apdu(handler),
            assembler: CcidBulkAssembler::new(),
            control_abort: None,
            response: [0; N],
            length: 0,
            sent: 0,
            zlp: false,
            packet_size: 64,
        }
    }


    pub fn initialize_in_place<'a>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'b> FnOnce(&'b mut core::mem::MaybeUninit<A>) -> &'b mut A,
    ) -> &'a mut Self {
        let ptr = destination.as_mut_ptr();
        // Each field is written once. CcidFrontend validates that the callback
        // initializes the actual handler field before exposing the session.
        unsafe {
            CcidFrontend::init_in_place(
                &mut *core::ptr::addr_of_mut!((*ptr).frontend).cast(),
                initialize,
            );
            CcidBulkAssembler::<N>::initialize_in_place(
                &mut *core::ptr::addr_of_mut!((*ptr).assembler).cast(),
            );
            core::ptr::addr_of_mut!((*ptr).control_abort).write(None);
            core::ptr::addr_of_mut!((*ptr).response).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).length).write(0);
            core::ptr::addr_of_mut!((*ptr).sent).write(0);
            core::ptr::addr_of_mut!((*ptr).zlp).write(false);
            core::ptr::addr_of_mut!((*ptr).packet_size).write(64);
            destination.assume_init_mut()
        }
    }

    pub fn set_packet_size(&mut self, packet_size: usize) {
        assert!(matches!(packet_size, 64 | 512));
        assert!(self.pending_packet().is_none());
        self.packet_size = packet_size;
    }
    fn clear_response(&mut self) {
        self.response.zeroize();
        self.length = 0;
        self.sent = 0;
        self.zlp = false;
    }
    fn set_response(&mut self, length: Option<usize>) {
        self.length = length.unwrap_or(0);
        self.sent = 0;
        self.zlp = false;
    }


    pub fn pending_packet(&self) -> Option<&[u8]> {
        if self.sent < self.length {
            Some(&self.response[self.sent..self.length.min(self.sent + self.packet_size)])
        } else if self.zlp {
            Some(&[])
        } else {
            None
        }
    }

    pub fn advance(&mut self, accepted: usize) -> Result<(), Error> {
        let offered = self.pending_packet().ok_or(Error::InvalidAdvance)?.len();
        if accepted != offered {
            return Err(Error::InvalidAdvance);
        }
        if self.zlp {
            self.clear_response();
            return Ok(());
        }
        self.sent += accepted;
        if self.sent == self.length {
            if self.length % self.packet_size == 0 {
                self.zlp = true;
            } else {
                self.clear_response();
            }
        }
        Ok(())
    }
    pub fn receive<C>(&mut self, context: &mut C, packet: &[u8]) -> Result<(), Error>
    where
        A: CcidApduHandler<C>,
    {
        self.receive_with_completion(context, packet).map(|_| ())
    }

    pub(super) fn receive_with_completion<C>(
        &mut self,
        context: &mut C,
        packet: &[u8],
    ) -> Result<bool, Error>
    where
        A: CcidApduHandler<C>,
    {
        if self.pending_packet().is_some() {
            return Err(Error::Busy);
        }
        // The control transfer may be serviced while the older bulk packet
        // is still waiting in the USB controller. Keep the matching bulk Abort
        // independent of that interrupted request's assembly.
        if let Some((slot, sequence)) = self.control_abort {
            if CcidBulkAssembler::<N>::is_abort_packet(packet, slot, sequence) {
                self.assembler.reset();
                self.control_abort = None;
            }
        }
        let message = self.assembler.push(packet).map_err(Error::Bulk)?;
        if let Some(message) = message {
            let result =
                self.frontend
                    .handle_message_or_defer(context, message, &mut self.response);
            self.assembler.reset();
            match result {
                Ok(length) => {
                    self.set_response(length);
                    return Ok(true);
                }
                Err(error) => {
                    self.clear_response();
                    return Err(Error::Frontend(error));
                }
            }
        } else if let Some((slot, sequence)) = self.control_abort {
            self.assembler.discard_incomplete_for_abort(slot, sequence);
        }
        Ok(false)
    }

    pub fn poll<C>(&mut self, context: &mut C) -> Result<(), Error>
    where
        A: CcidApduHandler<C>,
    {
        if self.pending_packet().is_some() {
            return Err(Error::Busy);
        }
        let result = self.frontend.poll(context, &mut self.response);
        match result {
            Ok(length) => {
                self.set_response(length);
                Ok(())
            }
            Err(error) => {
                self.clear_response();
                Err(Error::Frontend(error))
            }
        }
    }
    pub fn abort<C>(&mut self, context: &mut C, slot: u8, sequence: u8) -> bool
    where
        A: CcidApduHandler<C>,
    {
        if !self.frontend.begin_abort(context, slot, sequence) {
            return false;
        }
        self.assembler.reset();
        self.control_abort = Some((slot, sequence));
        self.clear_response();
        true
    }
    pub fn disconnect<C>(&mut self, context: &mut C)
    where
        A: CcidApduHandler<C>,
    {
        self.frontend.disconnect(context);
        self.assembler.reset();
        self.control_abort = None;
        self.clear_response();
    }
}

impl<A, const N: usize> Drop for Session<A, N> {
    fn drop(&mut self) {
        self.clear_response();
    }
}
