
#![no_std]
#![no_main]

mod pmp_abi;

use core::{
    arch::{asm, global_asm},
    mem::MaybeUninit,
};
use manekey::{
    boundary::{
        riscv_ecall::{RiscvPmpApduGate, RiscvPmpEcallBackend},
        riscv_pmp::USER_EVENT_RETURN_ECALL_ID,
        shared_apdu_gateway::{ArmApduGatewaySized, ArmApduWorkspaceSized},
    },
    ctaphid::channel::MAX_MESSAGE_SIZE,
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    security::trusted_status,
    transport::{
        ble::{BleFidoProtocol, BleKeepaliveRate, BlePackedNotificationEgress, command},
        usb::ccid_polling_session::Session,
    },
};
use pmp_abi as abi;


global_asm!(
    ".section .text.user_probe,\"ax\",@progbits",
    ".option push",
    ".option norvc",
    "bnez a0, 1f",
    "sw a3, 0(a1)",
    "sw a3, 0(a2)",
    "lw a1, 0(a1)",
    "lw a2, 0(a2)",
    "ecall",
    "1:",
    "lw a1, 0(a1)",
    "ecall",
    ".option pop",
);

const HID: IngressId = IngressId::new(IngressKind::UsbHid, 0);
const BLE: IngressId = IngressId::new(IngressKind::Ble, 0);
const FRAGMENT: usize = abi::BLE_FRAGMENT;

const FRAGMENTS: usize = (MAX_MESSAGE_SIZE + 2).div_ceil(20 - 1);
type CardWorkspace = ArmApduWorkspaceSized<{ abi::APDU_WIRE }, { abi::APDU_WIRE }>;
type CardGateway =
    ArmApduGatewaySized<'static, RiscvPmpApduGate, { abi::APDU_WIRE }, { abi::APDU_WIRE }>;
type CardSession = Session<CardGateway, { abi::CCID_MESSAGE }>;
type Notifications =
    BlePackedNotificationEgress<{ MAX_MESSAGE_SIZE + FRAGMENTS + 2 }, FRAGMENTS, FRAGMENT>;

struct Frontend {
    hid: CtaphidReportFrontend,
    fido: IngressArbiter<RiscvPmpEcallBackend>,
    cards: CardSession,
    ble: BleFidoProtocol,
    notifications: Notifications,
    keepalive: BleKeepaliveRate,
    usb_generation: u32,
    ble_session: u32,
    hid_poll: u32,
    card_poll: u32,
    ble_poll: u32,
}

static mut CARD_CALL: MaybeUninit<CardWorkspace> = MaybeUninit::uninit();
static mut FRONTEND: MaybeUninit<Frontend> = MaybeUninit::uninit();



#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();

fn call(operation: u32, argument: u32, parameter: u32) -> u32 {
    let result;

    unsafe {
        asm!("ecall", inlateout("a0") operation => result, in("a1") argument, in("a2") parameter);
    }
    result
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.user_entry")]
extern "C" fn ch582m_user_entry() -> ! {
    let frontend = initialize();
    loop {
        frontend.ble_turn();
        frontend.usb_turn();
        call(USER_EVENT_RETURN_ECALL_ID, 0, 0);
    }
}

#[inline(never)]
fn initialize() -> &'static mut Frontend {

    unsafe {
        let workspace = (&mut *(&raw mut CARD_CALL)).write(CardWorkspace::new());
        let state = (&raw mut FRONTEND).cast::<Frontend>();
        (&raw mut (*state).hid).write(CtaphidReportFrontend::new());
        (&raw mut (*state).fido).write(IngressArbiter::new(RiscvPmpEcallBackend::manekey()));
        (&raw mut (*state).cards).write(Session::new(ArmApduGatewaySized::with_gate(
            RiscvPmpApduGate,
            workspace,
        )));
        (&raw mut (*state).ble).write(BleFidoProtocol::new(FRAGMENT));
        Notifications::init_in_place(&mut *(&raw mut (*state).notifications).cast());
        (&raw mut (*state).keepalive).write(BleKeepaliveRate::new());
        (&raw mut (*state).usb_generation).write(abi::NONE);
        (&raw mut (*state).ble_session).write(0);
        (&raw mut (*state).hid_poll).write(0);
        (&raw mut (*state).card_poll).write(0);
        (&raw mut (*state).ble_poll).write(0);
        &mut *state
    }
}

impl Frontend {
    #[inline(never)]
    fn usb_turn(&mut self) {
        let generation = call(abi::GENERATION, 0, 0);
        if generation != self.usb_generation {
            self.hid.on_link_lost(&mut self.fido, HID);
            self.cards.disconnect(&mut ());
            self.usb_generation = generation;
        }
        self.hid.service_turn(
            &mut self.fido,
            HID,
            &mut [0; abi::USB_PACKET],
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
            let mut received = [0; abi::USB_PACKET];
            let count = call(abi::CCID_RX, received.as_mut_ptr() as u32, generation) as usize;
            if let Some(packet) = received.get(..count).filter(|packet| !packet.is_empty()) {
                if self.cards.receive(&mut (), packet).is_err() {
                    self.cards.disconnect(&mut ());
                }
            }
            let now = call(abi::NOW_MS, 0, 0);
            if self.cards.pending_packet().is_none() && now.wrapping_sub(self.card_poll) >= 5 {
                self.card_poll = now;
                if self.cards.poll(&mut ()).is_err() {
                    self.cards.disconnect(&mut ());
                }
            }
        }
        if let Some(packet) = self.cards.pending_packet() {
            let length = packet.len();
            if call(
                abi::CCID_TX,
                packet.as_ptr() as u32,
                abi::transmit_parameter(generation, length),
            ) == trusted_status::OK
            {
                let _ = self.cards.advance(length);
            }
        }
    }

    #[inline(never)]
    fn ble_turn(&mut self) {
        let session = call(abi::BLE_SESSION, 0, 0);
        let mut backend = self.fido.bind(BLE);
        if session != self.ble_session {
            self.ble.disconnect_with_backend(&mut backend);
            self.notifications.clear();
            self.keepalive.reset();
            self.ble_session = session;
        }
        if session & 1 == 0 {
            self.ble.settle_disconnected_backend(&mut backend);
            return;
        }
        if call(abi::BLE_CANCEL, 0, session) == 1 {
            self.ble
                .handle_complete_cancel(&[command::CANCEL, 0, 0], &mut backend);
        }
        let now = call(abi::NOW_MS, 0, 0);
        if self
            .notifications
            .flush_one(|fragment| {
                self.keepalive
                    .forward(u64::from(now), fragment, |fragment| {
                        match call(
                            abi::BLE_TX,
                            fragment.as_ptr() as u32,
                            abi::transmit_parameter(session, fragment.len()),
                        ) {
                            0 => Ok(false),
                            1 => Ok(true),
                            _ => Err(()),
                        }
                    })
            })
            .is_err()
        {
            self.close_ble();
            return;
        }
        let Some(sink) = self.notifications.sink() else {
            return;
        };
        let mut fragment = [0; FRAGMENT];
        let count = call(abi::BLE_RX, fragment.as_mut_ptr() as u32, session) as usize;
        let poll_due = now.wrapping_sub(self.ble_poll) >= BleKeepaliveRate::INTERVAL_MS as u32;
        if count == 0 && !poll_due {
            return;
        }
        let notification_limit = call(abi::BLE_FRAGMENT_LIMIT, 0, session) as usize;
        if !(20..=FRAGMENT).contains(&notification_limit) {
            self.close_ble();
            return;
        }
        let result = match fragment.get(..count) {
            Some(fragment) if !fragment.is_empty() => {
                self.ble.handle_write_with_backend_limit::<FRAGMENT>(
                    fragment,
                    sink,
                    &mut backend,
                    notification_limit,
                )
            }
            _ if poll_due => {
                self.ble_poll = now;
                self.ble
                    .poll_with_backend_limit::<FRAGMENT>(sink, &mut backend, notification_limit)
            }
            _ => return,
        };
        if result.is_err() {
            self.close_ble();
        }
    }

    fn close_ble(&mut self) {
        self.ble.disconnect_with_backend(&mut self.fido.bind(BLE));
        self.notifications.clear();
        self.keepalive.reset();
        call(abi::BLE_CLOSE, 0, self.ble_session);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {

    unsafe { asm!("unimp", options(noreturn)) }
}
