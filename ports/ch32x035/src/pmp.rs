
use core::arch::{asm, global_asm};
use manekey::{
    boundary::riscv_pmp::{USER_EVENT_RETURN_ECALL_ID, napot_csr_addr},
    security::{SharedMemoryRegion, trusted_status},
};

global_asm!(
    include_str!("../../wch-common/src/qingke_pmp_turn.S"),
);

#[used]
#[unsafe(link_section = ".pmp_user")]
static USER: [u8; include_bytes!(concat!(env!("OUT_DIR"), "/x035-pmp-user.bin")).len()] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/x035-pmp-user.bin"));
const CODE: usize = 0x0000_d000;

#[cfg(feature = "card-openpgp")]
const RAM: usize = 0x2000_4000;
#[cfg(not(feature = "card-openpgp"))]
const RAM: usize = 0x2000_3800;
const RAM_END: usize = 0x2000_5000;
pub const SHARED: SharedMemoryRegion = SharedMemoryRegion {
    start: RAM as u32,
    end: RAM_END as u32,
};

#[repr(C)]
struct UserFrame {
    registers: [u32; 32],
    pc: u32,
}
const _: () = assert!(core::mem::offset_of!(UserFrame, pc) == 128);
unsafe extern "C" {
    fn ch32v305_pmp_turn(user: &mut UserFrame) -> u32;
}

pub trait Services {
    fn pump(&mut self);
    fn dispatch(&mut self, operation: u32, pointer: u32, parameter: u32) -> u32;
}

pub fn run(mut services: impl Services) -> ! {
    if !configure() {
        halt();
    }

    unsafe { (RAM as *mut u8).write_bytes(0, RAM_END - RAM) };
    let mut user = UserFrame {
        registers: [0; 32],
        pc: CODE as u32,
    };
    user.registers[2] = RAM_END as u32;
    loop {
        services.pump();
        let mut yielded = false;
        for _ in 0..32 {

            let cause = unsafe { ch32v305_pmp_turn(&mut user) };
            if cause != 8
                || user.pc & 1 != 0
                || !(CODE as u32..=(CODE + USER.len() - 4) as u32).contains(&user.pc)
            {
                halt();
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
            halt();
        }
    }
}

fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

fn configure() -> bool {
    let split_ram = RAM_END - RAM == 6144;
    let (low, high, policy) = if split_ram {
        (
            napot_csr_addr(RAM, 2048),
            napot_csr_addr(RAM + 2048, 4096),
            0x181b_1b1d,
        )
    } else {
        (napot_csr_addr(RAM, 4096), 0, 0x1800_1b1d)
    };
    let expected = [
        napot_csr_addr(CODE, 4096),
        low,
        high,
        0x1fff_ffff,
        policy,
    ];
    let mut actual = [0usize; 5];
    let previous: usize;
    unsafe {
        asm!("csrr {value}, pmpcfg0", value = out(reg) previous, options(nostack));
        if previous != 0 {
            return false;
        }
        asm!(
            "csrw pmpaddr0, {code}", "csrw pmpaddr1, {low}",
            "csrw pmpaddr2, {high}", "csrw pmpaddr3, {deny}",
            "csrw pmpcfg0, {policy}", "fence.i",
            code = in(reg) expected[0], low = in(reg) expected[1],
            high = in(reg) expected[2], deny = in(reg) expected[3],
            policy = in(reg) expected[4], options(nostack),
        );
        asm!(
            "csrr {code}, pmpaddr0", "csrr {low}, pmpaddr1",
            "csrr {high}, pmpaddr2", "csrr {deny}, pmpaddr3", "csrr {policy}, pmpcfg0",
            code = out(reg) actual[0], low = out(reg) actual[1],
            high = out(reg) actual[2], deny = out(reg) actual[3],
            policy = out(reg) actual[4], options(nostack),
        );
    }
    actual == expected
}

pub fn valid(pointer: u32, length: usize) -> bool {
    pointer >= SHARED.start
        && u32::try_from(length)
            .ok()
            .and_then(|length| pointer.checked_add(length))
            .is_some_and(|end| end <= SHARED.end)
}





pub unsafe fn to_user(pointer: u32, bytes: &[u8]) -> u32 {
    if !valid(pointer, bytes.len()) {
        return u32::MAX;
    }
    for (offset, &byte) in bytes.iter().enumerate() {
        unsafe { (pointer as *mut u8).add(offset).write_volatile(byte) };
    }
    bytes.len() as u32
}





pub unsafe fn from_user(pointer: u32, bytes: &mut [u8]) -> bool {
    if !valid(pointer, bytes.len()) {
        return false;
    }
    for (offset, byte) in bytes.iter_mut().enumerate() {
        *byte = unsafe { (pointer as *const u8).add(offset).read_volatile() };
    }
    true
}
