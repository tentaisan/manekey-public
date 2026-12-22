
#![no_std]
#![no_main]

#[cfg(not(any(feature = "pmp-user-hid", feature = "pmp-user-ccid")))]
compile_error!("select HID or CCID for the U-mode image");
#[cfg(all(feature = "pmp-user-hid", feature = "pmp-user-ccid"))]
compile_error!("USB HID and CCID use separate U-mode images");

use core::arch::asm;
use manekey::{boundary::riscv_pmp::USER_EVENT_RETURN_ECALL_ID, security::trusted_status};
use panic_halt as _;


#[path = "../../../wch-common/src/pmp_usb_abi.rs"]
#[allow(dead_code)]
mod abi;

fn call(operation: u32, value: u32, parameter: u32) -> u32 {
    let result;

    unsafe {
        asm!("ecall", inlateout("a0") operation => result, in("a1") value, in("a2") parameter)
    };
    result
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.user_entry")]
extern "C" fn ch32x035_user_entry() -> ! {
    frontend::run()
}

#[cfg(feature = "pmp-user-hid")]
mod frontend {
    use super::*;
    use manekey::{
        boundary::riscv_ecall::RiscvPmpEcallBackend,
        frontend::{
            ctaphid::CtaphidReportFrontend,
            ingress::{IngressArbiter, IngressId, IngressKind},
        },
    };

    pub(super) fn run() -> ! {
        const HID: IngressId = IngressId::new(IngressKind::UsbHid, 0);
        let mut frontend = CtaphidReportFrontend::new();
        let mut fido = IngressArbiter::new(RiscvPmpEcallBackend::manekey());
        let mut report = [0; 64];
        let mut poll_ms = 0;
        let mut previous = abi::NONE;
        loop {
            let generation = call(abi::GENERATION, 0, 0);
            if generation != previous {
                frontend.on_link_lost(&mut fido, HID);
                previous = generation;
            }
            frontend.service_turn(
                &mut fido,
                HID,
                &mut report,
                &mut poll_ms,
                |report| call(abi::HID_RX, report.as_mut_ptr() as u32, generation) == 64,
                || call(abi::NOW_MS, 0, 0),
                |report| {
                    call(abi::HID_TX, report.as_ptr() as u32, generation) == trusted_status::OK
                },
            );
            call(USER_EVENT_RETURN_ECALL_ID, 0, 0);
        }
    }
}

#[cfg(feature = "pmp-user-ccid")]
mod frontend {
    use super::*;
    use manekey::{
        boundary::{
            riscv_ecall::RiscvPmpApduGate,
            shared_apdu_gateway::{ArmApduGatewaySized, ArmApduWorkspaceSized},
        },
        transport::usb::ccid_polling_session::Session,
    };

    pub(super) fn run() -> ! {
        let mut scratch = ArmApduWorkspaceSized::<{ abi::APDU_WIRE }, { abi::APDU_WIRE }>::new();


        let gate = unsafe { ArmApduGatewaySized::with_gate(RiscvPmpApduGate, &mut scratch) };
        let mut cards = Session::<_, { abi::CCID_MESSAGE }>::new(gate);
        let mut received = [0u8; 64];
        let mut previous = abi::NONE;
        let mut poll_ms = 0u32;
        loop {
            let generation = call(abi::GENERATION, 0, 0);
            if generation != previous {
                cards.disconnect(&mut ());
                previous = generation;
            }
            let abort = call(abi::CCID_ABORT, 0, generation);
            if abort != abi::NONE {
                cards.abort(&mut (), abort as u8, (abort >> 8) as u8);
            }
            if cards.pending_packet().is_none() {
                let len = call(abi::CCID_RX, received.as_mut_ptr() as u32, generation);
                if let Some(packet) = received
                    .get_mut(..len as usize)
                    .filter(|chunk| !chunk.is_empty())
                {
                    let _ = cards.receive(&mut (), packet);
                    packet.fill(0);
                }
                let now = call(abi::NOW_MS, 0, 0);
                if cards.pending_packet().is_none() && now.wrapping_sub(poll_ms) >= 5 {
                    let _ = cards.poll(&mut ());
                    poll_ms = now;
                }
            }
            if let Some(reply) = cards.pending_packet() {
                if call(abi::CCID_TX, reply.as_ptr() as u32, reply.len() as u32)
                    == trusted_status::OK
                {
                    let len = reply.len();
                    let _ = cards.advance(len);
                }
            }
            call(USER_EVENT_RETURN_ECALL_ID, 0, 0);
        }
    }
}
