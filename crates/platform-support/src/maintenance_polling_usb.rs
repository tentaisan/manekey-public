
use super::{composite_maintenance::ManagementFrontend, maintenance_control as wire};
use usb_device::{
    class_prelude::*,
    control::{Recipient, RequestType},
};

pub struct UsbHandler<M>(pub M);
impl<M: ManagementFrontend> UsbHandler<M> {
    pub const fn new(frontend: M) -> Self {
        Self(frontend)
    }

    pub fn disconnect(&self) {
        self.0.cancel();
    }
}
fn request(request: &usb_device::control::Request) -> wire::Request {
    wire::Request {
        code: request.request,
        value: request.value,
        index: request.index,
        length: request.length,
    }
}
impl<B: UsbBus, M: ManagementFrontend> UsbClass<B> for UsbHandler<M> {
    fn reset(&mut self) {
        self.disconnect();
    }
    fn control_out(&mut self, transfer: ControlOut<B>) {
        let req = transfer.request();
        if req.request_type != RequestType::Vendor || req.recipient != Recipient::Device {
            return;
        }
        match wire::control_out(&self.0, request(req), transfer.data()) {
            Some(true) => {
                let _ = transfer.accept();
            }
            Some(false) => {
                let _ = transfer.reject();
            }
            None => {}
        }
    }
    fn control_in(&mut self, transfer: ControlIn<B>) {
        let req = transfer.request();
        if req.request_type != RequestType::Vendor || req.recipient != Recipient::Device {
            return;
        }
        let req = request(req);
        if req.index != 0 || req.code != 0x51 {
            return;
        }
        let _ = transfer.accept(|output| {
            if wire::control_in(&self.0, req, output) == Some(true) {
                Ok(2)
            } else {
                Err(usb_device::UsbError::InvalidState)
            }
        });
    }
}
