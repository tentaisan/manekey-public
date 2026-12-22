
use alloc::boxed::Box;
use core::{
    arch::{asm, global_asm},
    mem::MaybeUninit,
};

use manekey::{
    boundary::{
        apdu_gateway::{PrivateWorkspaceSized, dispatch_from_shared_bounded_with_admission},
        riscv_pmp::{
            APDU_CALL_ECALL_ID, TRUSTED_CALL_ECALL_ID, USER_EVENT_RETURN_ECALL_ID, napot_csr_addr,
        },
    },
    ctaphid::trusted::TrustedBackend,
    frontend::apdu::ApduHandler,
    security::{SharedMemoryRegion, dispatch_compact_fido_call_using, trusted_status},
    transport::usb::{polling_ccid::PollingCcid, polling_hid::PollingHid},
};
use manekey_platform_support::{composite::init_router, object_media::applications};
use usb_device::{bus::UsbBusAllocator, prelude::*};

use super::{
    CardApplications, Cards, Entropy, FidoDispatcher, binding, boot, media, open_fido,
    pmp_abi as abi, profiles, usb,
};



global_asm!(
    include_str!("../../wch-common/src/qingke_pmp_turn.S"),
);

const CODE: usize = 0x54000;
const CODE_BYTES: usize = 16 * 1024;
const USER_ENTRY: usize = CODE + 64;
const USER_RAM: usize = 0x2000_6800;
const USER_BYTES: usize = 6144;

const CARD_RADIO_GAP_MS: u64 = 350;
const SHARED: SharedMemoryRegion = SharedMemoryRegion {
    start: USER_RAM as u32,
    end: (USER_RAM + USER_BYTES) as u32,
};

#[used]
#[unsafe(link_section = ".pmp_user")]
static USER: [u8; include_bytes!(env!("MANEKEY_CH582_PMP_USER_BIN")).len()] =
    *include_bytes!(env!("MANEKEY_CH582_PMP_USER_BIN"));

#[repr(C)]
struct UserFrame {
    registers: [u32; 32],
    pc: u32,
}
const _: () = assert!(core::mem::offset_of!(UserFrame, pc) == 128);

unsafe extern "C" {
    fn ch32v305_pmp_turn(user: &mut UserFrame) -> u32;
}

pub(super) struct Owners {
    fido: &'static mut FidoDispatcher,
    cards: &'static mut Cards,
    scratch: PrivateWorkspaceSized<{ abi::APDU_WIRE }>,
}

#[inline(never)]
pub(super) fn open(
    fido: media::Fido,
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> &'static mut Owners {
    let slot = Box::new_uninit();
    let fido = open_fido(fido, entropy);
    let piv = applications::open_piv(
        piv,
        binding(profiles::PIV),
        entropy,
        super::Clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )
    .unwrap_or_else(|_| boot::stopped(b"CH582M PIV media unavailable\r\n"));
    let pgp = applications::open_existing_openpgp_ecc(pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| boot::stopped(b"CH582M OpenPGP media unavailable\r\n"));
    let cards = initialize_cards(slot, CardApplications::new(piv, pgp));
    static OWNERS: static_cell::StaticCell<Owners> = static_cell::StaticCell::new();
    OWNERS.init_with(|| Owners {
        fido,
        cards,
        scratch: PrivateWorkspaceSized::new(),
    })
}

#[inline(never)]
fn initialize_cards(
    mut slot: Box<MaybeUninit<Cards>>,
    context: CardApplications,
) -> &'static mut Cards {
    Cards::init_handler_in_place(&mut slot, init_router, context);

    Box::leak(unsafe { slot.assume_init() })
}

struct Io<'a> {
    device: UsbDevice<'a, usb::Bus>,
    hid: PollingHid<'a, usb::Bus>,
    ccid: PollingCcid<'a, usb::Bus>,
    radio: &'static mut super::ble::Link,
    generation: u32,
    configured: bool,
    next_card_receive: u64,
}

#[inline(never)]
fn dispatch_fido(owners: &mut Owners, descriptor: u32) -> u32 {
    let blocked = owners.cards.owns_pending(&());
    let scratch = (&mut owners.scratch.as_mut_bytes()
        [..manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX])
        .try_into()
        .unwrap();

    unsafe {
        dispatch_compact_fido_call_using(
            SHARED,
            descriptor,
            owners.fido,
            |op| manekey::boundary::copied_mailbox::admit_fido_operation(op, blocked),
            scratch,
        )
    }
}

pub(super) fn run(
    bus: &UsbBusAllocator<usb::Bus>,
    owners: &mut Owners,
    entropy: &'static Entropy,
) -> ! {
    let mut user = UserFrame {
        registers: [0; 32],
        pc: USER_ENTRY as u32,
    };
    user.registers[2] = SHARED.end;
    static RADIO: static_cell::ConstStaticCell<super::ble::Link> =
        static_cell::ConstStaticCell::new(super::ble::Link::new());
    let mut io = open_io(bus, RADIO.take());
    initialize_runtime(&mut io, entropy);
    poll(&mut user, owners, &mut io, entropy)
}

#[inline(never)]
fn initialize_runtime(io: &mut Io<'_>, entropy: &'static Entropy) {
    if !configure() {
        boot::stopped(b"CH582M PMP configuration rejected\r\n");
    }

    unsafe { core::ptr::write_bytes(USER_RAM as *mut u8, 0, USER_BYTES) };
    if !usb::Bus::dma_is_private(USER_RAM) {
        boot::stopped(b"CH582M PMP USB DMA window mismatch\r\n");
    }
    io.radio.start(entropy);
    if !io.radio.initialized() {
        boot::stopped(b"CH582M PMP BLE startup failed\r\n");
    }
    if !check_public_boundaries() {
        boot::stop_ble_interrupts();
        boot::stopped(b"CH582M PMP public boundary check failed\r\n");
    }
    boot::uart(b"CH582M PMP public boundary checks passed\r\n");
    io.device.bus().attach();
}

#[inline(never)]
fn open_io<'a>(bus: &'a UsbBusAllocator<usb::Bus>, radio: &'static mut super::ble::Link) -> Io<'a> {
    let hid = PollingHid::new(bus);
    let ccid = PollingCcid::new(bus, abi::CCID_MESSAGE as u32);
    let device = super::build_runtime_usb(bus);
    Io {
        hid,
        ccid,
        device,
        radio,
        generation: 0,
        configured: false,
        next_card_receive: 0,
    }
}

#[inline(never)]
fn poll(user: &mut UserFrame, owners: &mut Owners, io: &mut Io<'_>, entropy: &Entropy) -> ! {
    let mut next_user_turn = 0;
    loop {
        io.poll();
        io.radio.pump_radio(entropy, owners.fido.is_busy());
        let now = boot::milliseconds();
        if now >= next_user_turn {


            run_user_turn(user, owners, io, entropy);
            next_user_turn = boot::milliseconds().saturating_add(1);
        }
    }
}

#[inline(never)]
fn run_user_turn(user: &mut UserFrame, owners: &mut Owners, io: &mut Io<'_>, entropy: &Entropy) {
    for _ in 0..32 {


        let cause = unsafe { ch32v305_pmp_turn(user) };
        if cause != 8 || !valid_ecall(user.pc) {
            boot::stop_ble_interrupts();
            boot::stopped(b"CH582M PMP unexpected user trap\r\n");
        }
        user.pc += 4;
        let operation = user.registers[10];
        let argument = user.registers[11];
        let parameter = user.registers[12];
        if operation == USER_EVENT_RETURN_ECALL_ID {
            user.registers[10] = trusted_status::OK;
            return;
        }
        user.registers[10] = match operation {
            TRUSTED_CALL_ECALL_ID => dispatch_fido(owners, argument),
            APDU_CALL_ECALL_ID => {
                let idle = !owners.fido.is_busy() && !owners.fido.is_processing();
                let mut submitted = false;





                let status = unsafe {
                    dispatch_from_shared_bounded_with_admission(
                        SHARED,
                        argument,
                        owners.cards,
                        &mut (),
                        &mut owners.scratch,
                        abi::APDU_LIMIT as u32,
                        abi::APDU_WIRE as u32,
                        |op| {
                            let admitted =
                                manekey::boundary::copied_mailbox::admit_apdu_operation(op, idle);
                            submitted =
                                admitted && op == manekey::security::trusted_operation::APDU_SUBMIT;
                            admitted
                        },
                    )
                };








                if submitted && io.radio.connected() {
                    io.next_card_receive = boot::milliseconds().saturating_add(CARD_RADIO_GAP_MS);


                    io.radio.pump_radio(entropy, owners.fido.is_busy());
                }




                status
            }
            _ => io.call(operation, argument, parameter),
        };
        io.poll();
    }
    boot::stop_ble_interrupts();
    boot::stopped(b"CH582M PMP frontend turn exceeded its budget\r\n");
}

impl Io<'_> {
    fn poll(&mut self) {
        self.device.poll(&mut [&mut self.hid, &mut self.ccid]);
        let configured = self.device.state() == UsbDeviceState::Configured;
        let hid_reset = self.hid.take_reset();
        let ccid_reset = self.ccid.take_reset();
        if hid_reset || ccid_reset || self.configured != configured {
            self.generation = self.generation.wrapping_add(1);
        }
        self.configured = configured;
    }

    #[inline(never)]
    fn call(&mut self, operation: u32, address: u32, parameter: u32) -> u32 {
        let mut packet = [0u8; abi::USB_PACKET];
        match operation {
            abi::GENERATION => self.generation,
            abi::NOW_MS => boot::milliseconds() as u32,
            abi::BLE_SESSION | abi::BLE_CANCEL | abi::BLE_CLOSE | abi::BLE_FRAGMENT_LIMIT => {
                self.radio.packet_call(operation, parameter, &mut [])
            }
            abi::CCID_ABORT if self.configured && parameter == self.generation => self
                .ccid
                .take_abort()
                .map_or(abi::NONE, |(slot, sequence)| {
                    u32::from(slot) | (u32::from(sequence) << 8)
                }),
            abi::HID_RX | abi::CCID_RX | abi::BLE_RX => {
                let capacity = if operation == abi::BLE_RX {
                    abi::BLE_FRAGMENT
                } else {
                    abi::USB_PACKET
                };
                if !in_shared(address, capacity) {
                    return abi::NONE;
                }
                let count = if operation == abi::BLE_RX {
                    self.radio
                        .packet_call(operation, parameter, &mut packet[..capacity])
                        as usize
                } else if self.configured
                    && parameter == self.generation
                    && (operation != abi::CCID_RX
                        || !self.radio.connected()
                        || boot::milliseconds() >= self.next_card_receive)
                {
                    let received = if operation == abi::HID_RX {
                        self.hid.read(&mut packet)
                    } else {
                        self.ccid.read(&mut packet)
                    };
                    let Ok(count) = received else {
                        return abi::NONE;
                    };
                    count
                } else {
                    return abi::NONE;
                };
                if count == 0 || count > capacity {
                    return abi::NONE;
                }

                unsafe {
                    core::ptr::copy_nonoverlapping(packet.as_ptr(), address as *mut u8, count)
                };
                count as u32
            }
            abi::HID_TX | abi::CCID_TX | abi::BLE_TX => {
                let count = if operation == abi::HID_TX {
                    if parameter != self.generation {
                        return trusted_status::BUSY;
                    }
                    abi::USB_PACKET
                } else {
                    (parameter & 0xff) as usize
                };
                if operation == abi::CCID_TX
                    && !abi::transmit_generation_matches(parameter, self.generation)
                {
                    return trusted_status::BUSY;
                }
                let maximum = if operation == abi::BLE_TX {
                    abi::BLE_FRAGMENT
                } else {
                    abi::USB_PACKET
                };
                if count > maximum || !in_shared(address, count.max(1)) {
                    return trusted_status::INVALID_REQUEST;
                }
                unsafe {
                    core::ptr::copy_nonoverlapping(address as *const u8, packet.as_mut_ptr(), count)
                };
                if operation == abi::BLE_TX {
                    return self
                        .radio
                        .packet_call(operation, parameter, &mut packet[..count]);
                }
                if !self.configured {
                    return trusted_status::BUSY;
                }
                let accepted = if operation == abi::HID_TX {
                    self.hid.write(&packet)
                } else {
                    self.ccid.write(&packet[..count])
                };
                if accepted == Ok(count) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
            abi::CCID_ABORT => abi::NONE,
            _ => trusted_status::INVALID_OPERATION,
        }
    }
}

fn in_shared(address: u32, len: usize) -> bool {
    address >= SHARED.start
        && address
            .checked_add(len as u32)
            .is_some_and(|end| end <= SHARED.end)
}

fn valid_ecall(pc: u32) -> bool {
    let pc = pc as usize;
    if pc & 1 != 0 || !(USER_ENTRY..=CODE + USER.len() - 4).contains(&pc) {
        return false;
    }

    unsafe {
        (pc as *const u16).read_volatile() == 0x0073
            && ((pc + 2) as *const u16).read_volatile() == 0
    }
}

#[inline(never)]
fn check_public_boundaries() -> bool {
    const PATTERN: u32 = 0x53da_6b1c;
    const PFIC: *const u32 = 0xe000_e000 as *const u32;
    static FLASH_WORD: u32 = PATTERN;
    static mut RAM_WORD: u32 = 0;
    let low = USER_RAM as *mut u32;
    let high = (USER_RAM + 2048) as *mut u32;
    let before = unsafe { PFIC.read_volatile() };
    let mut probe = UserFrame {
        registers: [0; 32],
        pc: CODE as u32,
    };
    probe.registers[2] = SHARED.end;
    probe.registers[11] = low as u32;
    probe.registers[12] = high as u32;
    probe.registers[13] = PATTERN;
    if unsafe { ch32v305_pmp_turn(&mut probe) } != 8
        || probe.registers[11..=12] != [PATTERN; 2]
        || unsafe { low.read_volatile() != PATTERN || high.read_volatile() != PATTERN }
    {
        return false;
    }
    unsafe {
        low.write_volatile(0);
        high.write_volatile(0);
    }
    for address in [
        (&raw const FLASH_WORD) as u32,
        (&raw const RAM_WORD) as u32,
        0x4000_8000,
    ] {
        probe.pc = CODE as u32;
        probe.registers[10] = 1;
        probe.registers[11] = address;
        if unsafe { ch32v305_pmp_turn(&mut probe) } != 5 {
            return false;
        }
    }
    unsafe { PFIC.read_volatile() == before }
}

fn configure() -> bool {
    let code = napot_csr_addr(CODE, CODE_BYTES);
    let low = napot_csr_addr(USER_RAM, 2048);
    let high = napot_csr_addr(USER_RAM + 2048, 4096);
    let deny = 0x1fff_ffff;
    let policy = 0x181b_1b1d;
    let previous: usize;
    unsafe {
        asm!("csrr {previous}, pmpcfg0", previous = out(reg) previous, options(nostack));
    }
    if previous != 0 {
        return false;
    }
    let (actual_code, actual_low, actual_high, actual_deny, actual_policy): (
        usize,
        usize,
        usize,
        usize,
        usize,
    );

    unsafe {
        asm!(
            "csrw pmpaddr0, {code}", "csrw pmpaddr1, {low}",
            "csrw pmpaddr2, {high}", "csrw pmpaddr3, {deny}",
            "csrw pmpcfg0, {policy}", "fence.i",
            "csrr {actual_code}, pmpaddr0", "csrr {actual_low}, pmpaddr1",
            "csrr {actual_high}, pmpaddr2", "csrr {actual_deny}, pmpaddr3",
            "csrr {actual_policy}, pmpcfg0",
            code = in(reg) code, low = in(reg) low,
            high = in(reg) high, deny = in(reg) deny, policy = in(reg) policy,
            actual_code = lateout(reg) actual_code, actual_low = lateout(reg) actual_low,
            actual_high = lateout(reg) actual_high,
            actual_deny = lateout(reg) actual_deny, actual_policy = lateout(reg) actual_policy,
            options(nostack),
        );
    }
    (
        actual_code,
        actual_low,
        actual_high,
        actual_deny,
        actual_policy,
    ) == (code, low, high, deny, policy)
}
