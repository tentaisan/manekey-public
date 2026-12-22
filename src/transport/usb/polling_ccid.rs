

use super::ccid_control::CcidAbortControl;
use super::ccid_polling_session::{Error as SessionError, Session};
use crate::frontend::ccid::{
    CCID_FUNCTIONAL_DESCRIPTOR_TYPE, CcidApduHandler, functional_descriptor,
};
use usb_device::{
    class_prelude::*,
    control::{Recipient, RequestType},
};

/// CCID endpoint adapter; callers provide USB polling and message processing.
pub struct PollingCcid<'a, B: UsbBus> {
    interface: InterfaceNumber,
    input: EndpointIn<'a, B>,
    output: EndpointOut<'a, B>,
    max_message: u32,
    abort: CcidAbortControl,
    reset_pending: bool,
    configured: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceError {
    Usb(usb_device::UsbError),
    Session(SessionError),
    ShortWrite,
}

impl<'a, B: UsbBus> PollingCcid<'a, B> {
    pub fn new(bus: &'a UsbBusAllocator<B>, max_message: u32) -> Self {
        Self {
            interface: bus.interface(),
            input: bus.bulk(64),
            output: bus.bulk(64),
            max_message,
            abort: CcidAbortControl::new(),
            reset_pending: false,
            configured: false,
        }
    }
    pub fn read(&self, packet: &mut [u8]) -> usb_device::Result<usize> {
        self.output.read(packet)
    }
    pub fn write(&self, packet: &[u8]) -> usb_device::Result<usize> {
        self.input.write(packet)
    }
    pub fn take_abort(&mut self) -> Option<(u8, u8)> {
        self.abort.take()
    }
    pub fn take_reset(&mut self) -> bool {
        core::mem::take(&mut self.reset_pending)
    }





    pub fn service<A: CcidApduHandler<C>, C, const N: usize>(
        &mut self,
        session: &mut Session<A, N>,
        context: &mut C,
        configured: bool,
    ) -> Result<(), ServiceError> {
        self.service_with_receive(session, context, configured, true)
            .map(|_| ())
    }



    pub fn service_with_receive<A: CcidApduHandler<C>, C, const N: usize>(
        &mut self,
        session: &mut Session<A, N>,
        context: &mut C,
        configured: bool,
        receive: bool,
    ) -> Result<bool, ServiceError> {
        if self.take_reset() {
            session.disconnect(context);
            self.configured = false;
        }
        if !configured {
            if self.configured {
                session.disconnect(context);
                self.configured = false;
            }
            self.abort.reset();
            return Ok(false);
        }
        self.configured = true;
        if let Some((slot, sequence)) = self.take_abort() {
            session.abort(context, slot, sequence);
        }
        let mut received = false;
        if receive && session.pending_packet().is_none() {
            let mut packet = zeroize::Zeroizing::new([0u8; 64]);
            match self.read(&mut *packet) {
                Ok(length) => {
                    received = session
                        .receive_with_completion(context, &packet[..length])
                        .map_err(ServiceError::Session)?;
                }
                Err(usb_device::UsbError::WouldBlock) => {}
                Err(error) => return Err(ServiceError::Usb(error)),
            }
        }
        if let Some(packet) = session.pending_packet() {
            let length = packet.len();
            match self.write(packet) {
                Ok(written) if written == length => {
                    session.advance(written).map_err(ServiceError::Session)?
                }
                Ok(_) => {
                    session.disconnect(context);
                    return Err(ServiceError::ShortWrite);
                }
                Err(usb_device::UsbError::WouldBlock) => {}
                Err(error) => return Err(ServiceError::Usb(error)),
            }
        }
        Ok(received)
    }



    #[inline]
    pub fn service_with_deferred_poll<A: CcidApduHandler<C>, C, const N: usize>(
        &mut self,
        session: &mut Session<A, N>,
        context: &mut C,
        configured: bool,
        receive: bool,
        last_poll_ms: &mut u64,
        now_ms: u64,
    ) -> bool {
        let received = match self.service_with_receive(session, context, configured, receive) {
            Ok(received) => received,
            Err(_) => {
                session.disconnect(context);
                false
            }
        };
        if configured && now_ms.saturating_sub(*last_poll_ms) >= 5 {
            *last_poll_ms = now_ms;
            if session.pending_packet().is_none() && session.poll(context).is_err() {
                session.disconnect(context);
            }
        }
        received
    }
}

impl<B: UsbBus> UsbClass<B> for PollingCcid<'_, B> {
    fn get_configuration_descriptors(
        &self,
        writer: &mut DescriptorWriter,
    ) -> usb_device::Result<()> {
        writer.interface(self.interface, 0x0b, 0, 0)?;
        writer.write(
            CCID_FUNCTIONAL_DESCRIPTOR_TYPE,
            &functional_descriptor(self.max_message),
        )?;
        writer.endpoint(&self.output)?;
        writer.endpoint(&self.input)
    }
    fn reset(&mut self) {
        self.abort.reset();
        self.reset_pending = true;
    }
    fn control_out(&mut self, transfer: ControlOut<B>) {
        let request = transfer.request();
        if request.request_type != RequestType::Class
            || request.recipient != Recipient::Interface
            || request.index != u8::from(self.interface) as u16
        {
            return;
        }
        if self.abort.request(
            request.request,
            request.value,
            request.length,
            transfer.data(),
        ) {
            let _ = transfer.accept();
        } else {
            let _ = transfer.reject();
        }
    }
}
