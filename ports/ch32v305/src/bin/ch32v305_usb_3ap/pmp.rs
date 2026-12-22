

use super::*;
use core::arch::{asm, global_asm};
use manekey::{
    boundary::{
        apdu_gateway::{PrivateWorkspaceSized, dispatch_from_shared_bounded_with_admission},
        riscv_pmp::{
            APDU_CALL_ECALL_ID, TRUSTED_CALL_ECALL_ID, USER_EVENT_RETURN_ECALL_ID, napot_csr_addr,
        },
    },
    frontend::apdu::ApduHandler,
    security::{
        SharedMemoryRegion, dispatch_compact_fido_call_from_shared, trusted_operation,
        trusted_status,
    },
    transport::usb::embassy::privileged_pump as usb,
};

#[path = "pmp_abi.rs"]
mod abi;

global_asm!(
    include_str!("pmp.S"),
    include_str!("../../../../wch-common/src/qingke_pmp_turn.S"),
);

#[used]
#[unsafe(link_section = ".pmp_user")]
static USER: [u8; include_bytes!(concat!(env!("OUT_DIR"), "/pmp-user.bin")).len()] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/pmp-user.bin"));

#[repr(C)]
struct UserFrame {
    registers: [u32; 32],
    pc: u32,
}
const _: () = assert!(core::mem::offset_of!(UserFrame, pc) == 128);
const SHARED: SharedMemoryRegion = SharedMemoryRegion {
    start: abi::USER_RAM as u32,
    end: (abi::USER_RAM + abi::USER_RAM_BYTES) as u32,
};

const MAX_CALLS_PER_TURN: usize = 32;

#[unsafe(link_section = ".pmp_machine_rodata")]
static STACK_LINE: [u8; 41] = *b"CH305 PMP stack untouched M=0000 U=0000\r\n";

unsafe extern "C" {
    fn ch32v305_pmp_turn(user: &mut UserFrame) -> u32;
    fn ch32v305_pmp_start(runtime: *mut ()) -> !;
    static _ebss: u8;
}

pub(super) fn run(
    usbhs: hal::Peri<'static, peripherals::USBHS>,
    dm: hal::Peri<'static, peripherals::PB6>,
    dp: hal::Peri<'static, peripherals::PB7>,
    cards: &'static mut runtime::Cards,
    dispatcher: &'static mut runtime::Dispatcher,
    mut uart: Uart,
) -> ! {
    let Some(cards) = cards.owner() else {
        stop(&mut uart, b"CH32V305 PMP card media unavailable\r\n");
    };
    let mut config = embassy_usb::Config::new(0xcafe, 0x401e);
    config.serial_number = Some("ch305-3ap-es256");
    config.manufacturer = Some("ManeKey");
    config.product = Some("CH32V305 3AP ES256");
    config.device_class = 0;
    config.device_sub_class = 0;
    config.device_protocol = 0;
    config.composite_with_iads = false;
    config.max_packet_size_0 = 64;
    #[unsafe(link_section = ".bss.usb_dma")]
    static ENDPOINTS: static_cell::StaticCell<[hal::usb::EndpointDataBuffer512; 5]> =
        static_cell::StaticCell::new();
    let endpoints = ENDPOINTS.init_with(|| core::array::from_fn(|_| Default::default()));
    let base = endpoints.as_ptr() as u32;
    let bytes = core::mem::size_of_val(endpoints) as u32;
    if base.checked_add(bytes).is_none_or(|end| end > SHARED.start) {
        stop(&mut uart, b"CH32V305 PMP USB DMA window mismatch\r\n");
    }
    let driver = hal::usbhs::Driver::new(usbhs, Irqs, dp, dm, endpoints);
    <hal::interrupt::typelevel::USBHS_WKUP as hal::interrupt::typelevel::Interrupt>::disable();
    usb::start_high_speed(Usb::wrap(driver), config, abi::CCID_MESSAGE as u32);


    let regs = unsafe { hal::pac::usbhs::Usbd::from_ptr(hal::pac::USBHS.as_ptr()) };
    let actual = [
        regs.ep_tx_dma(0).read(),
        regs.ep_rx_dma(1).read(),
        regs.ep_rx_dma(2).read(),
        regs.ep_tx_dma(3).read(),
        regs.ep0_dma().read(),
    ];
    if !actual.into_iter().enumerate().all(|(index, raw)| {
        manekey_ch32v305::usb_policy::control_dma_address(raw, base, bytes)
            == Some(base + index as u32 * abi::USB_PACKET as u32)
    }) {
        stop(&mut uart, b"CH32V305 PMP USB DMA readback mismatch\r\n");
    }
    let _ = uart.write(b"CH32V305 PMP machine USB configured\r\n");

    static RUNTIME: static_cell::StaticCell<Runtime> = static_cell::StaticCell::new();
    let runtime = RUNTIME.uninit().write(Runtime {
        cards,
        dispatcher,
        uart,
    });

    unsafe { ch32v305_pmp_start((runtime as *mut Runtime).cast()) }
}

struct Runtime {
    cards: &'static mut runtime::Paired,
    dispatcher: &'static mut runtime::Dispatcher,
    uart: Uart,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ch32v305_pmp_loop(runtime: *mut ()) -> ! {

    let Runtime {
        cards,
        dispatcher,
        uart,
    } = unsafe { &mut *runtime.cast::<Runtime>() };
    if !configure_pmp() {
        stop(uart, b"CH32V305 PMP CSR mismatch\r\n");
    }

    for address in (abi::USER_RAM..SHARED.end as usize).step_by(4) {
        unsafe { (address as *mut u32).write_volatile(0) };
    }
    if let Err(stage) = check_public_boundaries() {
        let _ = uart.write(b"CH32V305 PMP public probe stage ");
        stop(uart, &[b'0' + stage, b'\r', b'\n']);
    }
    let _ = uart.write(b"CH32V305 PMP public boundary checks passed\r\n");
    let mut stacks = StackWatermarks::prime();
    let mut user = UserFrame {
        registers: [0; 32],
        pc: abi::USER_CODE as u32,
    };
    user.registers[2] = SHARED.end;

    let mut services = Services {
        cards,
        dispatcher,
        scratch: PrivateWorkspaceSized::new(),
        generation: usb::generation(),
    };
    loop {
        usb::pump();
        services.observe_link();
        let mut yielded = false;
        for _ in 0..MAX_CALLS_PER_TURN {

            let cause = unsafe { ch32v305_pmp_turn(&mut user) };
            if cause != 8
                || user.pc & 1 != 0
                || !(abi::USER_CODE as u32..=(abi::USER_CODE + USER.len() - 4) as u32)
                    .contains(&user.pc)
            {
                stop(uart, b"CH32V305 PMP unexpected user trap\r\n");
            }
            user.pc += 4;
            let operation = user.registers[10];
            if operation == USER_EVENT_RETURN_ECALL_ID {
                user.registers[10] = trusted_status::OK;
                yielded = true;
                break;
            }
            user.registers[10] =
                services.dispatch(operation, user.registers[11], user.registers[12]);
        }
        if !yielded {
            stop(uart, b"CH32V305 PMP user turn exceeded call budget\r\n");
        }
        stacks.report_if_changed(uart);
    }
}

struct StackWatermarks {
    machine: u32,
    user: u32,
    next_report_ms: u32,
}

impl StackWatermarks {
    const PATTERN: u32 = 0x95a7_95a7;
    const USER_FLOOR: usize = SHARED.end as usize - 2048;

    fn machine_floor() -> usize {
        (&raw const _ebss).addr().next_multiple_of(4)
    }

    #[inline(never)]
    fn prime() -> Self {
        critical_section::with(|_| {
            let sp: usize;
            unsafe { asm!("mv {}, sp", out(reg) sp, options(nostack, nomem)) };
            Self::fill(Self::machine_floor(), sp.saturating_sub(256));

            Self::fill(Self::USER_FLOOR, SHARED.end as usize);
        });
        Self {
            machine: u32::MAX,
            user: u32::MAX,
            next_report_ms: 0,
        }
    }

    fn fill(start: usize, end: usize) {
        for address in (start..end).step_by(4) {
            unsafe { (address as *mut u32).write_volatile(Self::PATTERN) };
        }
    }

    fn unused(start: usize, end: usize) -> u32 {
        for address in (start..end).step_by(4) {
            if unsafe { (address as *const u32).read_volatile() } != Self::PATTERN {
                return (address - start) as u32;
            }
        }
        (end - start) as u32
    }

    #[inline(never)]
    fn report_if_changed(&mut self, uart: &mut Uart) {
        let now = embassy_time::Instant::now().as_millis() as u32;
        if (now.wrapping_sub(self.next_report_ms) as i32) < 0 {
            return;
        }
        self.next_report_ms = now.wrapping_add(1000);
        let machine = Self::unused(Self::machine_floor(), SHARED.start as usize);
        let user = Self::unused(Self::USER_FLOOR, SHARED.end as usize);
        if machine >= self.machine && user >= self.user {
            return;
        }
        self.machine = self.machine.min(machine);
        self.user = self.user.min(user);
        let mut line = unsafe { (&raw const STACK_LINE).read_volatile() };
        for (range, value) in [(28..32, self.machine), (35..39, self.user)] {
            for (index, byte) in line[range].iter_mut().enumerate() {
                *byte = b"0123456789abcdef"[((value >> (12 - 4 * index)) & 0xF) as usize];
            }
        }
        let _ = uart.write(&line);
    }
}



#[inline(never)]
fn check_public_boundaries() -> Result<(), u8> {
    static FLASH_WORD: u32 = abi::PROBE_PATTERN;
    static mut SRAM_WORD: u32 = 0;

    const LOW: usize = abi::USER_RAM;
    const HIGH: usize = abi::USER_RAM + 2048;
    let mut probe = UserFrame {
        registers: [0; 32],
        pc: abi::PROBE_ENTRY as u32,
    };
    probe.registers[2] = SHARED.end;
    probe.registers[11] = LOW as u32;
    probe.registers[12] = HIGH as u32;
    probe.registers[13] = abi::PROBE_PATTERN;
    let interrupts = enabled_irqs();


    let cause = unsafe { ch32v305_pmp_turn(&mut probe) };
    if cause != 8
        || probe.registers[11] != abi::PROBE_PATTERN
        || probe.registers[12] != abi::PROBE_PATTERN
        || unsafe { (LOW as *const u32).read_volatile() } != abi::PROBE_PATTERN
        || unsafe { (HIGH as *const u32).read_volatile() } != abi::PROBE_PATTERN
    {
        return Err(1);
    }
    unsafe {
        (LOW as *mut u32).write_volatile(0);
        (HIGH as *mut u32).write_volatile(0);
    }
    let public_targets = [
        (&raw const FLASH_WORD).addr() as u32,
        (&raw const SRAM_WORD).addr() as u32,
        hal::pac::USBHS.as_ptr() as u32,
    ];
    for (index, address) in public_targets.into_iter().enumerate() {
        probe.pc = abi::PROBE_ENTRY as u32;
        probe.registers[10] = 1;
        probe.registers[11] = address;
        if unsafe { ch32v305_pmp_turn(&mut probe) } != 5 {
            return Err(2 + index as u8);
        }
    }
    if interrupts != enabled_irqs() {
        return Err(5);
    }
    Ok(())
}

fn enabled_irqs() -> [u32; 8] {

    core::array::from_fn(|index| unsafe { (0xe000_e000 as *const u32).add(index).read_volatile() })
}

fn stop(uart: &mut Uart, message: &[u8]) -> ! {
    let _ = uart.write(message);
    loop {
        core::hint::spin_loop();
    }
}

fn configure_pmp() -> bool {
    let code = napot_csr_addr(abi::USER_CODE, abi::USER_CODE_BYTES);


    let ram_low = napot_csr_addr(abi::USER_RAM, 2048);
    let ram_high = napot_csr_addr(abi::USER_RAM + 2048, 4096);
    let deny = 0x1fff_ffffusize;
    let policy = 0x181b_1b1dusize;
    let previous: usize;
    unsafe {
        asm!(
            "csrr {previous}, pmpcfg0",
            "bnez {previous}, 2f",
            "csrw pmpaddr0, {code}",
            "csrw pmpaddr1, {ram_low}",
            "csrw pmpaddr2, {ram_high}",
            "csrw pmpaddr3, {deny}",
            "csrw pmpcfg0, {policy}",
            "fence.i",
            "2:",
            previous = out(reg) previous,
            code = in(reg) code, ram_low = in(reg) ram_low, ram_high = in(reg) ram_high,
            deny = in(reg) deny, policy = in(reg) policy,
            options(nostack),
        );
    }
    if previous != 0 {
        return false;
    }
    let (code_check, low_check, high_check, deny_check, policy_check): (
        usize,
        usize,
        usize,
        usize,
        usize,
    );
    unsafe {
        asm!(
            "csrr {code}, pmpaddr0", "csrr {low}, pmpaddr1", "csrr {high}, pmpaddr2",
            "csrr {deny}, pmpaddr3", "csrr {policy}, pmpcfg0",
            code = out(reg) code_check, low = out(reg) low_check, high = out(reg) high_check,
            deny = out(reg) deny_check, policy = out(reg) policy_check,
            options(nostack),
        );
    }
    (code, ram_low, ram_high, deny, policy)
        == (code_check, low_check, high_check, deny_check, policy_check)
}

struct Services<'a> {
    cards: &'a mut runtime::Paired,
    dispatcher: &'a mut runtime::Dispatcher,
    scratch: PrivateWorkspaceSized<{ abi::APDU_WIRE }>,
    generation: u32,
}

impl Services<'_> {
    fn observe_link(&mut self) {
        let generation = usb::generation();
        if generation != self.generation {
            self.dispatcher.cancel();
            self.cards.disconnect(&mut ());
            self.generation = generation;
        }
    }

    #[inline(never)]
    fn dispatch(&mut self, operation: u32, pointer: u32, arg: u32) -> u32 {
        match operation {
            TRUSTED_CALL_ECALL_ID => self.fido_call(pointer),
            APDU_CALL_ECALL_ID => {
                let fido_busy = self.dispatcher.is_busy();
                unsafe {
                    dispatch_from_shared_bounded_with_admission(
                        SHARED,
                        pointer,
                        self.cards,
                        &mut (),
                        &mut self.scratch,
                        abi::APDU_WIRE as u32,
                        abi::APDU_WIRE as u32,
                        |op| !fido_busy || op != trusted_operation::APDU_SUBMIT,
                    )
                }
            }
            abi::GENERATION => self.generation,
            abi::NOW_MS => embassy_time::Instant::now().as_millis() as u32,
            abi::HID_RX if self.generation == arg && valid_range(pointer, 64) => {
                usb::receive().map_or(abi::NONE, |report| copy_to_user(pointer, &report))
            }
            abi::HID_TX if self.generation == arg => {
                let mut report = [0; 64];
                if !copy_from_user(pointer, &mut report) {
                    return trusted_status::INVALID_REQUEST;
                }
                if usb::send(report) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
            abi::CCID_ABORT if self.generation == arg => usb::take_abort(),
            abi::CCID_RX if self.generation == arg => read_ccid(pointer),
            abi::CCID_TX if arg as usize <= abi::CCID_MESSAGE => send_ccid(pointer, arg),
            _ => trusted_status::INVALID_REQUEST,
        }
    }

    #[inline(never)]
    fn fido_call(&mut self, pointer: u32) -> u32 {
        let card_busy = self.cards.owns_pending(&());

        unsafe {
            dispatch_compact_fido_call_from_shared(SHARED, pointer, self.dispatcher, |op| {
                !card_busy || op != trusted_operation::SUBMIT_CBOR
            })
        }
    }
}

#[inline(never)]
fn read_ccid(pointer: u32) -> u32 {
    if !valid_range(pointer, abi::CCID_MESSAGE) {
        return abi::NONE;
    }
    usb::receive_ccid_high_speed().map_or(abi::NONE, |packet| {
        packet
            .bytes()
            .filter(|bytes| bytes.len() <= abi::CCID_MESSAGE)
            .map_or(abi::NONE, |bytes| copy_to_user(pointer, bytes))
    })
}

#[inline(never)]
fn send_ccid(pointer: u32, len: u32) -> u32 {

    let mut packet = usb::HighSpeedBulkPacket::empty();
    packet.len = len;
    if !copy_from_user(pointer, &mut packet.data[..len as usize]) {
        return trusted_status::INVALID_REQUEST;
    }
    usb::send_ccid_high_speed(packet)
}

fn valid_range(pointer: u32, len: usize) -> bool {
    pointer >= SHARED.start
        && pointer
            .checked_add(len as u32)
            .is_some_and(|end| end <= SHARED.end)
}

fn copy_to_user(pointer: u32, source: &[u8]) -> u32 {
    if !valid_range(pointer, source.len()) {
        return abi::NONE;
    }
    for (offset, &byte) in source.iter().enumerate() {
        unsafe { (pointer as *mut u8).add(offset).write_volatile(byte) };
    }
    source.len() as u32
}

fn copy_from_user(pointer: u32, destination: &mut [u8]) -> bool {
    if !valid_range(pointer, destination.len()) {
        return false;
    }
    for (offset, byte) in destination.iter_mut().enumerate() {
        *byte = unsafe { (pointer as *const u8).add(offset).read_volatile() };
    }
    true
}
