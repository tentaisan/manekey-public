
use core::cell::RefCell;
use embassy_rp::{peripherals, usb};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_usb::driver::{
    Driver as UsbDriver, Endpoint, EndpointAddress, EndpointAllocError, EndpointType,
};

#[derive(Clone, Copy)]
struct Slot {
    endpoint: usize,
    offset: usize,
}
struct State {
    armed: bool,
    slot: Option<Slot>,
}


pub struct Capture(Mutex<CriticalSectionRawMutex, RefCell<State>>);
impl Capture {
    pub const fn new() -> Self {
        Self(Mutex::new(RefCell::new(State {
            armed: false,
            slot: None,
        })))
    }
    pub fn arm(&self) -> bool {
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            if state.armed || state.slot.is_some() {
                return false;
            }
            state.armed = true;
            true
        })
    }
    pub fn ready(&self) -> bool {
        self.0.lock(|state| {
            let state = state.borrow();
            !state.armed && state.slot.is_some()
        })
    }






    pub unsafe fn quarantine(&self, poll_limit: usize) -> bool {
        self.0.lock(|state| {
            let state = state.borrow();
            let Some(slot) = state.slot else {
                return false;
            };
            unsafe {
                super::usb_setup_policy::quarantine_out(slot.endpoint, slot.offset, poll_limit)
            }
        })
    }
}
impl Default for Capture {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Driver {
    inner: usb::Driver<'static, peripherals::USB>,
    capture: &'static Capture,
}
impl Driver {
    pub fn new(inner: usb::Driver<'static, peripherals::USB>, capture: &'static Capture) -> Self {
        Self { inner, capture }
    }
}
impl UsbDriver<'static> for Driver {
    type EndpointOut = <usb::Driver<'static, peripherals::USB> as UsbDriver<'static>>::EndpointOut;
    type EndpointIn = <usb::Driver<'static, peripherals::USB> as UsbDriver<'static>>::EndpointIn;
    type ControlPipe = <usb::Driver<'static, peripherals::USB> as UsbDriver<'static>>::ControlPipe;
    type Bus = <usb::Driver<'static, peripherals::USB> as UsbDriver<'static>>::Bus;

    fn alloc_endpoint_in(
        &mut self,
        ty: EndpointType,
        addr: Option<EndpointAddress>,
        size: u16,
        interval: u8,
    ) -> Result<Self::EndpointIn, EndpointAllocError> {
        self.inner.alloc_endpoint_in(ty, addr, size, interval)
    }
    fn alloc_endpoint_out(
        &mut self,
        ty: EndpointType,
        addr: Option<EndpointAddress>,
        size: u16,
        interval: u8,
    ) -> Result<Self::EndpointOut, EndpointAllocError> {
        let armed = self.capture.0.lock(|state| state.borrow().armed);
        if armed && (ty != EndpointType::Interrupt || size != 64) {
            return Err(EndpointAllocError);
        }
        let endpoint = self.inner.alloc_endpoint_out(ty, addr, size, interval)?;
        if armed {
            let index = endpoint.info().addr.index();
            if !(1..16).contains(&index) {
                return Err(EndpointAllocError);
            }
            let ctrl = rp_pac::USB_DPRAM.ep_out_control(index - 1).read();
            let offset = usize::from(ctrl.buffer_address());
            if ctrl.enable()
                || ctrl.double_buffered()
                || !super::usb_setup_policy::valid_single_buffer_offset(offset)
            {
                return Err(EndpointAllocError);
            }
            self.capture.0.lock(|state| {
                let mut state = state.borrow_mut();
                state.slot = Some(Slot {
                    endpoint: index,
                    offset,
                });
                state.armed = false;
            });
        }
        Ok(endpoint)
    }
    fn start(self, size: u16) -> (Self::Bus, Self::ControlPipe) {
        self.inner.start(size)
    }
}
