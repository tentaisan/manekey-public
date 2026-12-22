
#![no_std]
#![no_main]

#[path = "ch32v305_usb_3ap/pmp_abi.rs"]
mod abi;

use core::{arch::asm, mem::MaybeUninit};
use manekey::{
    boundary::{
        riscv_ecall::{RiscvPmpApduGate, RiscvPmpEcallBackend},
        riscv_pmp::USER_EVENT_RETURN_ECALL_ID,
        shared_apdu_gateway::{ArmApduGatewaySized, ArmApduWorkspaceSized},
    },
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    security::trusted_status,
    transport::usb::ccid_polling_session::Session,
};
use panic_halt as _;

core::arch::global_asm!(include_str!("ch32v305_usb_3ap/pmp_check.S"));

const _: () = assert!(abi::PROBE_ENTRY % 256 == 0);

const HID: IngressId = IngressId::new(IngressKind::UsbHid, 0);
type CardWorkspace = ArmApduWorkspaceSized<{ abi::APDU_WIRE }, { abi::APDU_WIRE }>;
type CardGateway =
    ArmApduGatewaySized<'static, RiscvPmpApduGate, { abi::APDU_WIRE }, { abi::APDU_WIRE }>;
type CardSession = Session<CardGateway, { abi::CCID_MESSAGE }>;

struct Frontend {
    hid: CtaphidReportFrontend,
    fido: IngressArbiter<RiscvPmpEcallBackend>,
    cards: CardSession,
    received: [u8; abi::CCID_MESSAGE],
    report: [u8; 64],
    generation: u32,
    hid_poll: u32,
    ccid_poll: u32,
}

static mut CARD_CALL: MaybeUninit<CardWorkspace> = MaybeUninit::uninit();
static mut FRONTEND: MaybeUninit<Frontend> = MaybeUninit::uninit();

fn call(operation: u32, value: u32, parameter: u32) -> u32 {
    let result;

    unsafe {
        asm!("ecall", inlateout("a0") operation => result, in("a1") value, in("a2") parameter)
    };
    result
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.user_entry")]
extern "C" fn ch32v305_user_entry() -> ! {


    let frontend = unsafe {
        let cards = (&mut *(&raw mut CARD_CALL)).write(CardWorkspace::new());
        let pointer = (&raw mut FRONTEND).cast::<Frontend>();
        (&raw mut (*pointer).hid).write(CtaphidReportFrontend::new());
        (&raw mut (*pointer).fido).write(IngressArbiter::new(RiscvPmpEcallBackend::manekey()));
        (&raw mut (*pointer).cards).write(Session::new(ArmApduGatewaySized::with_gate(
            RiscvPmpApduGate,
            cards,
        )));
        (&raw mut (*pointer).received).write_bytes(0, 1);
        (&raw mut (*pointer).report).write_bytes(0, 1);
        (&raw mut (*pointer).generation).write(abi::NONE);
        (&raw mut (*pointer).hid_poll).write(0);
        (&raw mut (*pointer).ccid_poll).write(0);
        &mut *pointer
    };
    frontend.cards.set_packet_size(abi::USB_PACKET);
    loop {
        frontend.step();
        call(USER_EVENT_RETURN_ECALL_ID, 0, 0);
    }
}

impl Frontend {
    fn step(&mut self) {
        let generation = call(abi::GENERATION, 0, 0);
        if generation != self.generation {
            self.hid.on_link_lost(&mut self.fido, HID);
            self.cards.disconnect(&mut ());
            self.generation = generation;
        }
        self.hid.service_turn(
            &mut self.fido,
            HID,
            &mut self.report,
            &mut self.hid_poll,
            |report| call(abi::HID_RX, report.as_mut_ptr() as u32, generation) == 64,
            || call(abi::NOW_MS, 0, 0),
            |report| call(abi::HID_TX, report.as_ptr() as u32, generation) == trusted_status::OK,
        );
        let abort = call(abi::CCID_ABORT, 0, generation);
        if abort != abi::NONE {
            self.cards.abort(&mut (), abort as u8, (abort >> 8) as u8);
        }
        if self.cards.pending_packet().is_none() {
            let len = call(abi::CCID_RX, self.received.as_mut_ptr() as u32, generation);
            if let Some(packet) = self.received.get_mut(..len as usize) {
                let _ = self.cards.receive(&mut (), packet);
                packet.fill(0);
            }
            let now = call(abi::NOW_MS, 0, 0);
            if self.cards.pending_packet().is_none() && now.wrapping_sub(self.ccid_poll) >= 100 {
                let _ = self.cards.poll(&mut ());
                self.ccid_poll = now;
            }
        }
        if let Some(reply) = self.cards.pending_packet() {

            if call(abi::CCID_TX, reply.as_ptr() as u32, reply.len() as u32) == trusted_status::OK {
                let len = reply.len();
                let _ = self.cards.advance(len);
            }
        }
    }
}
