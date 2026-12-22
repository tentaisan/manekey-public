

use crate::ctaphid::descriptor::{REPORT_DESCRIPTOR, REPORT_SIZE};
use crate::{
    ctaphid::trusted::TrustedBackend,
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId},
    },
};
use usb_device::{
    class_prelude::*,
    control::{Recipient, RequestType},
};

const HID_DESCRIPTOR: [u8; 9] = [
    9,
    0x21,
    0x11,
    0x01,
    0,
    1,
    0x22,
    REPORT_DESCRIPTOR.len() as u8,
    (REPORT_DESCRIPTOR.len() >> 8) as u8,
];

pub struct PollingHid<'a, B: UsbBus> {
    interface: InterfaceNumber,
    input: EndpointIn<'a, B>,
    output: EndpointOut<'a, B>,
    reset_pending: bool,
}

impl<'a, B: UsbBus> PollingHid<'a, B> {
    pub fn new(bus: &'a UsbBusAllocator<B>) -> Self {
        Self {
            interface: bus.interface(),
            input: bus.interrupt(REPORT_SIZE as u16, 5),
            output: bus.interrupt(REPORT_SIZE as u16, 5),
            reset_pending: false,
        }
    }
    pub fn read(&self, report: &mut [u8; REPORT_SIZE]) -> usb_device::Result<usize> {
        self.output.read(report)
    }
    pub fn write(&self, report: &[u8; REPORT_SIZE]) -> usb_device::Result<usize> {
        self.input.write(report)
    }
    pub fn take_reset(&mut self) -> bool {
        core::mem::take(&mut self.reset_pending)
    }



    #[inline]
    pub fn service_active<T: TrustedBackend>(
        &self,
        frontend: &mut CtaphidReportFrontend,
        arbiter: &mut IngressArbiter<T>,
        ingress: IngressId,
        last_poll_ms: &mut u64,
        now_ms: u64,
    ) {
        let mut report = [0; REPORT_SIZE];
        match self.read(&mut report) {
            Ok(REPORT_SIZE) => frontend.handle_report(arbiter, ingress, report),
            Err(usb_device::UsbError::WouldBlock) => {}
            _ => frontend.on_link_lost(arbiter, ingress),
        }
        if now_ms.saturating_sub(*last_poll_ms) >= 100 {
            *last_poll_ms = now_ms;
            frontend.poll(arbiter, ingress);
        }
        if let Some(report) = frontend.current_report() {
            match self.write(report) {
                Ok(REPORT_SIZE) => frontend.advance_report(),
                Err(usb_device::UsbError::WouldBlock) => {}
                _ => frontend.on_link_lost(arbiter, ingress),
            }
        }
    }
}

// CTAPHID has no report IDs, boot protocol, feature reports, or periodic idle reports.
fn accepts_idle(value: u16, length: u16) -> bool {
    value == 0 && length == 0
}

impl<B: UsbBus> UsbClass<B> for PollingHid<'_, B> {
    fn get_configuration_descriptors(
        &self,
        writer: &mut DescriptorWriter,
    ) -> usb_device::Result<()> {
        writer.interface(self.interface, 3, 0, 0)?;
        writer.write(0x21, &HID_DESCRIPTOR[2..])?;
        writer.endpoint(&self.input)?;
        writer.endpoint(&self.output)
    }
    fn reset(&mut self) {
        self.reset_pending = true;
    }
    fn control_in(&mut self, transfer: ControlIn<B>) {
        let request = transfer.request();
        if request.recipient != Recipient::Interface
            || request.index != u8::from(self.interface) as u16
        {
            return;
        }
        if request.request_type == RequestType::Standard
            && request.request == control::Request::GET_DESCRIPTOR
        {
            match request.value {
                0x2100 => {
                    let _ = transfer.accept_with_static(&HID_DESCRIPTOR);
                }
                0x2200 => {
                    let _ = transfer.accept_with_static(REPORT_DESCRIPTOR);
                }
                _ => {}
            }
        } else if request.request_type == RequestType::Class {
            // The control pipe is not an alternate CTAP ingress.
            let _ = transfer.reject();
        }
    }
    fn control_out(&mut self, transfer: ControlOut<B>) {
        let request = transfer.request();
        if request.request_type != RequestType::Class
            || request.recipient != Recipient::Interface
            || request.index != u8::from(self.interface) as u16
        {
            return;
        }
        if request.request == 0x0a
            && accepts_idle(request.value, request.length)
            && transfer.data().is_empty()
        {
            let _ = transfer.accept();
        } else {
            let _ = transfer.reject();
        }
    }
}
