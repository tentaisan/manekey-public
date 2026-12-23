use super::*;
use manekey::{
    boundary::{
        apdu_gateway::{PrivateWorkspaceSized, dispatch_from_shared_bounded_with_admission},
        riscv_pmp::APDU_CALL_ECALL_ID,
    },
    frontend::apdu::ApduHandler,
    security::{trusted_operation, trusted_status},
};
use manekey_ch32x035::pmp;
use zeroize::Zeroizing;

#[path = "../../../../wch-common/src/pmp_usb_abi.rs"]
#[allow(dead_code)]
mod abi;

pub(super) fn run<H: ApduHandler<C>, C>(bus: Bus, parts: composition::CardParts<H, C>) -> ! {
    let allocator = UsbBusAllocator::new(bus);
    let ccid = PollingCcid::new(&allocator, MESSAGE as u32);
    let mut device = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, USB_PID))
        .usb_rev(usb_device::device::UsbRev::Usb200)
        .self_powered(true)
        .max_packet_size_0(64)
        .unwrap()
        .build();
    device.set_self_powered(true);
    pmp::run(Services {
        device,
        ccid,
        parts,
        scratch: PrivateWorkspaceSized::new(),
        generation: 0,
        configured: false,
    });
}

struct Services<'a, H, C> {
    device: UsbDevice<'a, Bus>,
    ccid: PollingCcid<'a, Bus>,
    parts: composition::CardParts<H, C>,
    scratch: PrivateWorkspaceSized<{ abi::APDU_WIRE }>,
    generation: u32,
    configured: bool,
}
impl<H: ApduHandler<C>, C> pmp::Services for Services<'_, H, C> {
    fn pump(&mut self) {
        self.device.poll(&mut [&mut self.ccid]);
        let current = self.device.state() == UsbDeviceState::Configured;
        if self.ccid.take_reset() || current != self.configured {
            if !current {
                self.ccid.take_abort();
            }
            self.parts.handler.disconnect(&mut self.parts.context);
            self.generation = self.generation.wrapping_add(1);
        }
        self.configured = current;
    }

    fn dispatch(&mut self, operation: u32, pointer: u32, parameter: u32) -> u32 {
        match operation {
            abi::GENERATION => self.generation,
            abi::NOW_MS => clock::milliseconds() as u32,
            APDU_CALL_ECALL_ID => unsafe {

                dispatch_from_shared_bounded_with_admission(
                    pmp::SHARED,
                    pointer,
                    &mut self.parts.handler,
                    &mut self.parts.context,
                    &mut self.scratch,
                    abi::APDU_WIRE as u32,
                    abi::APDU_WIRE as u32,
                    |operation| {


                        self.configured
                            || matches!(
                                operation,
                                trusted_operation::APDU_DISCONNECT
                                    | trusted_operation::APDU_CANCEL
                                    | trusted_operation::APDU_STATE
                            )
                    },
                )
            },
            abi::CCID_ABORT if self.configured && self.generation == parameter => self
                .ccid
                .take_abort()
                .map_or(abi::NONE, |(slot, sequence)| {
                    u32::from(slot) | (u32::from(sequence) << 8)
                }),
            abi::CCID_RX
                if self.configured && self.generation == parameter && pmp::valid(pointer, 64) =>
            {
                let mut report = Zeroizing::new([0; 64]);
                self.ccid
                    .read(&mut report[..])
                    .map_or(abi::NONE, |length| unsafe {
                        pmp::to_user(pointer, &report[..length])
                    })
            }


            abi::CCID_RX | abi::CCID_ABORT => abi::NONE,
            abi::CCID_TX if self.configured && parameter <= 64 => {
                let mut report = Zeroizing::new([0; 64]);
                let packet = &mut report[..parameter as usize];
                if !unsafe { pmp::from_user(pointer, packet) } {
                    return trusted_status::INVALID_REQUEST;
                }
                if self.ccid.write(packet) == Ok(packet.len()) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
            _ => trusted_status::INVALID_REQUEST,
        }
    }
}
