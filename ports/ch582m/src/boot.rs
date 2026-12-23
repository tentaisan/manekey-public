
use core::{
    arch::{asm, global_asm},
    ptr,
};
use manekey_platform_support::time_units::read_split_counter;

global_asm!(
    r#"
    .section .init,"ax",@progbits
    .option push
    .option norelax
    .option norvc
    .global _start
_start:
    j start
    .space 16
    .word 0xf3f9bda9
start:
    csrci mstatus, 8
    la sp, __stack_top
    la gp, __global_pointer$
    la t0, trap_stop
    csrw mtvec, t0
    la t0, __data_load
    la t1, __data_start
    la t2, __data_end
1:
    bgeu t1, t2, 2f
    lw t3, 0(t0)
    sw t3, 0(t1)
    addi t0, t0, 4
    addi t1, t1, 4
    j 1b
2:
    la t1, __bss_start
    la t2, __bss_end
3:
    bgeu t1, t2, 4f
    sw zero, 0(t1)
    addi t1, t1, 4
    j 3b
4:
    .if {ble}
    la t1, __bss_end
    la t2, __stack_top
5:
    bgeu t1, t2, 6f
    li t3, 0x6b5e2a19
    xor t3, t3, t1
    sw t3, 0(t1)
    addi t1, t1, 4
    j 5b
6:
    .endif
    fence.i
    tail boot_main
    .align 2
trap_stop:
    j trap_stop
    .global trap_stop
    .option pop
"#,
    ble = const cfg!(feature = "ble") as u8,
);

#[cfg(feature = "ble")]
global_asm!(
    r#"
    .section .highcode.ble_vectors,"ax",@progbits
    .balign 256
    .global ch582_ble_vectors
ch582_ble_vectors:
    .rept 20
    .word trap_stop
    .endr
    .word ch582_ble_bb_irq
    .word ch582_ble_lle_irq
    .rept 14
    .word trap_stop
    .endr

    # The radio IRQ cannot nest. Preserve the single foreground owner on its
    # original stack and use a separate stack for the pinned C IRQ handlers.
    .macro radio_irq name, handler, counter, measure
    .balign 4
\name:
    csrrw sp, mscratch, sp
    addi sp, sp, -128
    sw gp, 120(sp)
    sw tp, 116(sp)
    sw s0, 112(sp)
    sw s1, 108(sp)
    sw s2, 104(sp)
    sw s3, 100(sp)
    sw s4, 96(sp)
    sw s5, 92(sp)
    sw s6, 88(sp)
    sw s7, 84(sp)
    sw s8, 80(sp)
    sw s9, 76(sp)
    sw s10, 72(sp)
    sw s11, 68(sp)
    sw ra, 60(sp)
    sw t0, 56(sp)
    sw t1, 52(sp)
    sw t2, 48(sp)
    sw a0, 44(sp)
    sw a1, 40(sp)
    sw a2, 36(sp)
    sw a3, 32(sp)
    sw a4, 28(sp)
    sw a5, 24(sp)
    sw a6, 20(sp)
    sw a7, 16(sp)
    sw t3, 12(sp)
    sw t4, 8(sp)
    sw t5, 4(sp)
    sw t6, 0(sp)
    .if \measure
    la t0, \counter
    lw t1, 0(t0)
    addi t1, t1, 1
    sw t1, 0(t0)
    .endif
    call \handler
    lw ra, 60(sp)
    lw t0, 56(sp)
    lw t1, 52(sp)
    lw t2, 48(sp)
    lw a0, 44(sp)
    lw a1, 40(sp)
    lw a2, 36(sp)
    lw a3, 32(sp)
    lw a4, 28(sp)
    lw a5, 24(sp)
    lw a6, 20(sp)
    lw a7, 16(sp)
    lw t3, 12(sp)
    lw t4, 8(sp)
    lw t5, 4(sp)
    lw t6, 0(sp)
    lw gp, 120(sp)
    lw tp, 116(sp)
    lw s0, 112(sp)
    lw s1, 108(sp)
    lw s2, 104(sp)
    lw s3, 100(sp)
    lw s4, 96(sp)
    lw s5, 92(sp)
    lw s6, 88(sp)
    lw s7, 84(sp)
    lw s8, 80(sp)
    lw s9, 76(sp)
    lw s10, 72(sp)
    lw s11, 68(sp)
    addi sp, sp, 128
    csrrw sp, mscratch, sp
    mret
    .endm
    # The pinned WCH library writes these symbols into the PFIC VTF registers.
    .global BB_IRQLibFunction
    .global LLE_IRQLibFunction
    .set BB_IRQLibFunction, ch582_ble_bb_irq
    .set LLE_IRQLibFunction, ch582_ble_lle_irq
    radio_irq ch582_ble_bb_irq, BB_IRQLibHandler, CH582_BB_IRQ_COUNT, {baseband_diagnostics}
    radio_irq ch582_ble_lle_irq, LLE_IRQLibHandler, CH582_LLE_IRQ_COUNT, {diagnostics}
"#,
    diagnostics = const cfg!(feature = "ble-diagnostics") as u8,
    baseband_diagnostics = const cfg!(all(feature = "ble-diagnostics", not(feature = "pmp"))) as u8,
);

#[cfg(feature = "ble")]
#[repr(C, align(16))]
struct RadioStack {
    words: [u32; 192],
}

#[cfg(feature = "ble")]
#[unsafe(no_mangle)]
static mut CH582_RADIO_STACK: RadioStack = RadioStack { words: [0; 192] };

#[cfg(feature = "ble")]
pub fn start_ble_interrupts() {
    unsafe extern "C" {
        static ch582_ble_vectors: u8;
    }


    let vector = core::ptr::addr_of!(ch582_ble_vectors) as usize | 3;
    let stack = core::ptr::addr_of_mut!(CH582_RADIO_STACK).cast::<u32>();
    unsafe {
        for index in 0..192 {
            let word = stack.add(index);
            word.write_volatile(0x6b5e_2a19 ^ word as u32);
        }
        asm!(
            "csrw 0x804, zero",
            "csrw mscratch, {stack_top}",
            "csrw mtvec, {vector}",
            "csrsi mstatus, 8",
            vector = in(reg) vector,
            stack_top = in(reg) stack.add(192),
            options(nostack)
        );
    }
}

#[cfg(feature = "ble")]
pub fn stop_ble_interrupts() {

    unsafe { asm!("csrci mstatus, 8", options(nostack)) };
}

pub const SYS: usize = 0x4000_1000;
const STK: usize = 0xe000_f000;
const UART: usize = 0x4000_3400;
const PB22: u32 = 1 << 22;

pub fn read8(address: usize) -> u8 {

    unsafe { ptr::read_volatile(address as *const u8) }
}

pub fn write8(address: usize, value: u8) {
    unsafe { ptr::write_volatile(address as *mut u8, value) }
}

pub fn read16(address: usize) -> u16 {
    unsafe { ptr::read_volatile(address as *const u16) }
}

pub fn write16(address: usize, value: u16) {
    unsafe { ptr::write_volatile(address as *mut u16, value) }
}

pub fn read32(address: usize) -> u32 {
    unsafe { ptr::read_volatile(address as *const u32) }
}

pub fn write32(address: usize, value: u32) {
    unsafe { ptr::write_volatile(address as *mut u32, value) }
}

fn safe_access(action: impl FnOnce()) {
    write8(SYS + 0x40, 0x57);
    write8(SYS + 0x40, 0xa8);
    action();
    write8(SYS + 0x40, 0);
}


#[unsafe(link_section = ".highcode.clock")]
#[inline(never)]
pub fn initialize() {
    safe_access(|| write8(SYS + 0x4b, read8(SYS + 0x4b) & !0x20));
    safe_access(|| write8(SYS + 0x0a, read8(SYS + 0x0a) | 0x14));
    for _ in 0..3000 {
        core::hint::spin_loop();
    }
    safe_access(|| {
        write16(SYS + 8, 0x48);

        unsafe { asm!("nop", "nop", "nop", "nop", options(nomem, nostack)) };
    });
    safe_access(|| write8(0x4000_1807, 0x52));
    safe_access(|| write8(SYS + 0x4b, read8(SYS + 0x4b) | 0x80));
    safe_access(|| {
        write8(SYS + 0x0c, read8(SYS + 0x0c) & !0x20);
        write8(SYS + 0x0d, read8(SYS + 0x0d) & !0x10);
    });
    write32(STK, 0);
    write32(STK + 8, 0);
    write32(STK + 12, 0);
    write32(STK + 16, u32::MAX);
    write32(STK + 20, u32::MAX);
    write32(STK, 5);
    write16(SYS + 0x18, read16(SYS + 0x18) & !0x20);
    let tx = 1 << 9;
    write32(SYS + 0xa8, read32(SYS + 0xa8) | tx);
    write32(SYS + 0xa0, read32(SYS + 0xa0) | tx);
    write16(UART + 12, 65);
    write8(UART + 2, 0x87);
    write8(UART + 3, 3);
    write8(UART + 1, 0x40);
    write8(UART + 14, 1);
    write32(SYS + 0xc0, read32(SYS + 0xc0) & !PB22);
    write32(SYS + 0xd0, read32(SYS + 0xd0) | PB22);
}

pub fn ticks() -> u64 {
    read_split_counter(|| read32(STK + 12), || read32(STK + 8))
}

pub fn milliseconds() -> u64 {
    ticks() / 60_000
}

pub fn uart(message: &[u8]) {
    for &byte in message {
        for _ in 0..100_000 {
            if read8(UART + 11) < 8 {
                write8(UART + 8, byte);
                break;
            }
        }
    }
}

pub fn stopped(message: &[u8]) -> ! {
    uart(message);
    loop {
        core::hint::spin_loop();
    }
}

#[derive(Clone, Copy)]
pub struct Clock;

impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        milliseconds()
    }
}

pub struct Presence(manekey::presence::TimedPresenceState);

impl Presence {
    pub fn new() -> Self {
        Self(manekey::presence::TimedPresenceConfig::low_active_button("pb22", 30, 20_000).state())
    }
}

impl manekey::presence::UserPresence for Presence {
    fn is_present(&mut self) -> bool {
        button_pressed()
    }
    fn begin_wait(&mut self) {
        self.0.begin_wait(milliseconds());
    }
    fn poll(&mut self) -> manekey::presence::PresenceStatus {
        let pressed = self.is_present();
        self.0.poll(milliseconds(), pressed)
    }
    fn cancel(&mut self) {
        self.0.cancel();
    }
    fn wait_for_presence(&mut self) -> bool {
        self.0.is_confirmed()
    }
}

pub fn button_pressed() -> bool {
    read32(SYS + 0xc4) & PB22 == 0
}
