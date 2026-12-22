use super::{Bus, Dispatcher, stopped};
use manekey::{
    boundary::riscv_pmp::TRUSTED_CALL_ECALL_ID,
    security::{dispatch_compact_fido_call_from_shared, trusted_status},
    transport::usb::polling_hid::PollingHid,
};
use manekey_ch32x035::{clock, pmp};
use usb_device::{bus::UsbBusAllocator, prelude::*};

#[path = "../../../../wch-common/src/pmp_usb_abi.rs"]
#[allow(dead_code)]
mod abi;

pub(super) fn run(bus: Bus, dispatcher: &'static mut Dispatcher) -> ! {
    let allocator = UsbBusAllocator::new(bus);
    let hid = PollingHid::new(&allocator);
    let mut device = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, 0x4014))
        .usb_rev(usb_device::device::UsbRev::Usb200)
        .self_powered(true)
        .max_packet_size_0(64)
        .unwrap_or_else(|_| stopped())
        .build();
    device.set_self_powered(true);
    pmp::run(Services {
        device,
        hid,
        dispatcher,
        generation: 0,
        configured: false,
    });
}

struct Services<'a> {
    device: UsbDevice<'a, Bus>,
    hid: PollingHid<'a, Bus>,
    dispatcher: &'static mut Dispatcher,
    generation: u32,
    configured: bool,
}
impl pmp::Services for Services<'_> {
    fn pump(&mut self) {
        self.device.poll(&mut [&mut self.hid]);
        let current = self.device.state() == UsbDeviceState::Configured;
        if self.hid.take_reset() || current != self.configured {
            self.dispatcher.cancel();
            self.generation = self.generation.wrapping_add(1);
        }
        self.configured = current;
    }

    fn dispatch(&mut self, operation: u32, pointer: u32, parameter: u32) -> u32 {
        match operation {
            abi::GENERATION => self.generation,
            abi::NOW_MS => clock::milliseconds() as u32,
            TRUSTED_CALL_ECALL_ID if self.configured => unsafe {

                dispatch_compact_fido_call_from_shared(
                    pmp::SHARED,
                    pointer,
                    &mut *self.dispatcher,
                    |_| true,
                )
            },
            abi::HID_RX
                if self.configured && self.generation == parameter && pmp::valid(pointer, 64) =>
            {
                let mut report = [0; 64];
                if self.hid.read(&mut report) == Ok(64) {

                    unsafe { pmp::to_user(pointer, &report) }
                } else {
                    abi::NONE
                }
            }
            abi::HID_TX if self.configured && self.generation == parameter => {
                let mut report = [0; 64];
                if !unsafe { pmp::from_user(pointer, &mut report) } {
                    return trusted_status::INVALID_REQUEST;
                }
                if self.hid.write(&report) == Ok(64) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
            _ => trusted_status::INVALID_REQUEST,
        }
    }
}
