
use super::{composite_maintenance::ManagementFrontend, maintenance_control as wire};
use embassy_usb::{
    Handler,
    control::{InResponse, OutResponse, Recipient, Request, RequestType},
};





























pub struct UsbHandler<M>(pub M);
impl<M> UsbHandler<M> {
    pub const fn new(frontend: M) -> Self {
        Self(frontend)
    }
}
impl<M: ManagementFrontend> Handler for UsbHandler<M> {
    fn reset(&mut self) {
        self.0.cancel();
    }
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            self.0.cancel();
        }
    }
    fn configured(&mut self, configured: bool) {
        if !configured {
            self.0.cancel();
        }
    }
    fn control_out(&mut self, req: Request, data: &[u8]) -> Option<OutResponse> {
        if req.request_type != RequestType::Vendor
            || req.recipient != Recipient::Device
            || req.index != 0
        {
            return None;
        }
        let accepted = wire::control_out(
            &self.0,
            wire::Request {
                code: req.request,
                value: req.value,
                index: req.index,
                length: req.length,
            },
            data,
        )?;
        Some(if accepted {
            OutResponse::Accepted
        } else {
            OutResponse::Rejected
        })
    }
    fn control_in<'a>(&'a mut self, req: Request, buffer: &'a mut [u8]) -> Option<InResponse<'a>> {
        if req.request_type != RequestType::Vendor
            || req.recipient != Recipient::Device
            || req.index != 0
            || req.request != 0x51
        {
            return None;
        }
        Some(
            if wire::control_in(
                &self.0,
                wire::Request {
                    code: req.request,
                    value: req.value,
                    index: req.index,
                    length: req.length,
                },
                buffer,
            )? {
                InResponse::Accepted(&buffer[..2])
            } else {
                InResponse::Rejected
            },
        )
    }
}
