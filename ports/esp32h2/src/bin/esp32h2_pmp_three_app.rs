
#![no_std]
#![no_main]

#[cfg(feature = "ble")]
compile_error!("H2 PMP experiment does not support BLE/ESP-RTOS");



extern crate esp32h2 as manekey_esp32;
#[path = "../../../esp-common/src/three_app_owner.rs"]
mod ap_owner;
#[path = "../../../esp-common/src/pmp_three_app_uart.rs"]
mod pmp_three_app_uart;

use core::{
    arch::{asm, global_asm},
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering},
};
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::{
    Blocking,
    clock::CpuClock,
    main,
    rng::TrngSource,
    uart::{Config, Uart},
};
use esp32h2::{
    board_ui::StatusPixel,
    fido::{EspSharedTrustedDispatcher, build_boot_dispatcher_with_observer},
    pmp_boundary::{Layout, Region, install_candidate},
    storage::{SharedEspFlash, new_shared_esp_flash},
};
use manekey::boundary::{
    riscv_event_mailbox::RiscvUserEventMailbox,
    riscv_pmp::{APDU_CALL_ECALL_ID, USER_EVENT_RETURN_ECALL_ID},
};

esp_bootloader_esp_idf::esp_app_desc!();
const USER_STACK_SIZE: usize = 16 * 1024;
const TRAP_STACK_SIZE: usize = 96 * 1024;
#[repr(align(32))]
struct Stack<const N: usize>([u8; N]);

#[unsafe(link_section = ".h2_pmp_private")]
static mut FLASH: MaybeUninit<SharedEspFlash<'static>> = MaybeUninit::uninit();
#[unsafe(link_section = ".h2_pmp_private")]
#[unsafe(no_mangle)]
static mut DISPATCHER: MaybeUninit<EspSharedTrustedDispatcher<StatusPixel>> = MaybeUninit::uninit();
#[unsafe(link_section = ".h2_pmp_private")]
static mut OWNER: MaybeUninit<ap_owner::Handle> = MaybeUninit::uninit();
#[unsafe(link_section = ".h2_pmp_private")]
static mut SCRATCH: MaybeUninit<manekey::boundary::apdu_gateway::PrivateWorkspace> =
    MaybeUninit::uninit();
#[unsafe(link_section = ".h2_pmp_private")]
static mut UART: MaybeUninit<Uart<'static, Blocking>> = MaybeUninit::uninit();
#[unsafe(link_section = ".h2_pmp_private")]
#[unsafe(no_mangle)]
static H2_RETURN_SP: AtomicU32 = AtomicU32::new(0);
#[unsafe(link_section = ".h2_pmp_private")]
#[unsafe(no_mangle)]
static H2_TRAP_TOP: AtomicU32 = AtomicU32::new(0);
#[unsafe(link_section = ".h2_pmp_private")]
#[unsafe(no_mangle)]
static H2_UNEXPECTED: AtomicU32 = AtomicU32::new(0);







#[unsafe(link_section = ".h2_pmp_trap_stack")]
static mut TRAP_STACK: Stack<TRAP_STACK_SIZE> = Stack([0; TRAP_STACK_SIZE]);
#[unsafe(link_section = ".h2_pmp_user_stack")]
static mut USER_STACK: Stack<USER_STACK_SIZE> = Stack([0; USER_STACK_SIZE]);
#[unsafe(link_section = ".h2_pmp_shared")]
static USER_EVENT_MODE: AtomicU32 = AtomicU32::new(0);
#[unsafe(link_section = ".h2_pmp_shared")]
#[unsafe(no_mangle)]
static USER_MAILBOX: RiscvUserEventMailbox<4096> = RiscvUserEventMailbox::new();

global_asm!(r#"
    .section .text.h2_pmp_internal_trap, "ax"
    .balign 256
    .global h2_pmp_internal_trap
h2_pmp_internal_trap:
    csrr t0, mcause
    li t1, 8
    bne t0, t1, 4f
    csrrw sp, mscratch, sp
    li t1, 0x504dec10
    beq a0, t1, 2f
    li t1, 0x504dec22
    beq a0, t1, 3f
    li t1, {apdu_ecall}
    beq a0, t1, 6f
    j 4f
2:
    addi sp, sp, -16
    sw ra, 12(sp)
    mv a0, a1
    call h2_pmp_trusted_call
    lw ra, 12(sp)
    addi sp, sp, 16
    csrrw sp, mscratch, sp
    csrr t0, mepc
    addi t0, t0, 4
    csrw mepc, t0
    mret
6:
    addi sp, sp, -16
    sw ra, 12(sp)
    mv a0, a1
    call h2_pmp_apdu_call
    lw ra, 12(sp)
    addi sp, sp, 16
    csrrw sp, mscratch, sp
    csrr t0, mepc
    addi t0, t0, 4
    csrw mepc, t0
    mret
3:
    la t0, H2_RETURN_SP
    lw t1, 0(t0)
    la t0, H2_TRAP_TOP
    lw t2, 0(t0)
    csrw mscratch, t2
    la t0, h2_pmp_after_user
    csrw mepc, t0
    li t0, 0x1800
    csrs mstatus, t0
    mv sp, t1
    mret
4:
    csrr t2, mcause
    la t0, H2_UNEXPECTED
    sw t2, 0(t0)
    csrr t2, mstatus
    li t3, 0x1800
    and t2, t2, t3
    bnez t2, 5f
    la t0, USER_MAILBOX
    li t1, 7
    sw t1, 4(t0)
    sw zero, 8(t0)
    j 3b
5:
    csrci mstatus, 8
    wfi
    j 5b
    .global h2_pmp_after_user
h2_pmp_after_user:
    tail h2_pmp_machine_loop
"#, apdu_ecall = const APDU_CALL_ECALL_ID);

unsafe extern "C" {
    fn h2_pmp_internal_trap();
    static __h2_pmp_constants_start: u8;
    static __h2_pmp_constants_end: u8;
    static __h2_pmp_shared_start: u8;
    static __h2_pmp_shared_end: u8;
    static __h2_pmp_stack_start: u8;
    static __h2_pmp_stack_end: u8;
    static __h2_pmp_private_start: u8;
    static __h2_pmp_private_end: u8;
}
































































#[main]
fn main() -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(#[unsafe(link_section = ".h2_pmp_private")] size: 64 * 1024);
    let _entropy_source = TrngSource::new(p.RNG, p.ADC1);


    let flash = unsafe {
        (&raw mut FLASH).write(MaybeUninit::new(new_shared_esp_flash(p.FLASH)));
        (&raw const FLASH)
            .cast::<SharedEspFlash<'static>>()
            .as_ref()
            .unwrap()
    };
    let dispatcher = build_boot_dispatcher_with_observer(
        flash,
        p.GPIO9,
        p.SHA,
        p.AES,
        &[],
        StatusPixel::new(p.RMT, p.GPIO8),
    );
    let uart = Uart::new(p.UART0, Config::default().with_baudrate(115_200))
        .expect("UART0")
        .with_tx(p.GPIO24)
        .with_rx(p.GPIO23);
    unsafe {
        (&raw mut DISPATCHER).write(MaybeUninit::new(dispatcher));
        (&raw mut OWNER).write(MaybeUninit::new(ap_owner::open(flash)));
        (&raw mut SCRATCH).write(MaybeUninit::new(
            manekey::boundary::apdu_gateway::PrivateWorkspace::new(),
        ));
        (&raw mut UART).write(MaybeUninit::new(uart));
        H2_RETURN_SP.store(0, Ordering::Relaxed);
        H2_UNEXPECTED.store(0, Ordering::Relaxed);
        pmp_three_app_uart::initialize();
    }
    let stack = unsafe {
        manekey::boundary::pmp_stack::MachineTrapStack::new(
            (&raw mut TRAP_STACK.0).cast(),
            TRAP_STACK_SIZE,
            8,
        )
    };
    unsafe { stack.initialize_guard() };





    let trap_top = unsafe { (&raw const TRAP_STACK.0).cast::<u8>().addr() } + TRAP_STACK_SIZE;
    H2_TRAP_TOP.store(trap_top as u32, Ordering::Release);
    let trap = h2_pmp_internal_trap as *const () as usize;
    let mtvec: usize;
    unsafe {
        asm!("csrci mstatus, 8", "csrw mie, zero", "csrw mscratch, {top}", "csrw mtvec, {trap}", "csrr {read}, mtvec", top=in(reg) trap_top, trap=in(reg) trap, read=out(reg) mtvec, options(nostack))
    };
    assert!(mtvec & !3 == trap && mtvec & 3 <= 1, "mtvec rejected");
    let layout = Layout {
        public_constants: Some(Region {
            start: &raw const __h2_pmp_constants_start as usize,
            end: &raw const __h2_pmp_constants_end as usize,
        }),
        shared: Region {
            start: &raw const __h2_pmp_shared_start as usize,
            end: &raw const __h2_pmp_shared_end as usize,
        },
        user_stack: Region {
            start: &raw const __h2_pmp_stack_start as usize,
            end: &raw const __h2_pmp_stack_end as usize,
        },
        machine_private: Region {
            start: &raw const __h2_pmp_private_start as usize,
            end: &raw const __h2_pmp_private_end as usize,
        },
        user_text: Region {
            start: 0x42000000,
            end: 0x421c0000,
        },
    };
    assert!(
        unsafe { install_candidate(&layout) },
        "PMP candidate rejected"
    );
    let sp: u32;
    unsafe { asm!("mv {0}, sp", out(reg) sp, options(nomem, nostack)) };
    H2_RETURN_SP.store(sp, Ordering::Release);







    {
        esp_println::println!("H2 PMP experimental UART 3AP: ready; BLE/IRQ/DMA excluded");
        h2_pmp_machine_loop()
    }
}

fn shared_region() -> manekey::security::SharedMemoryRegion {
    manekey::security::SharedMemoryRegion {
        start: &raw const __h2_pmp_shared_start as u32,
        end: &raw const __h2_pmp_shared_end as u32,
    }
}

#[unsafe(no_mangle)]
extern "C" fn h2_pmp_machine_loop() -> ! {
    let uart = unsafe { (&raw mut UART).cast::<Uart<'static, Blocking>>().as_mut() }.expect("UART");
    loop {
        #[allow(unused_mut)]
        let mut cause = H2_UNEXPECTED.swap(0, Ordering::AcqRel);































        if cause != 0 {
            esp_println::println!("H2 PMP unexpected U trap={cause:#x}");
        }
        let len = USER_MAILBOX.take_response_len();
        if len != 0 {
            let stack = unsafe {
                manekey::boundary::pmp_stack::MachineTrapStack::new(
                    (&raw mut TRAP_STACK.0).cast(),
                    TRAP_STACK_SIZE,
                    8,
                )
            };
            assert!(stack.guard_ok(), "PMP trap stack guard");















            let response = unsafe { USER_MAILBOX.response() };
            let mut sent = 0;
            while sent < len {
                match uart.write(&response[sent..len]) {
                    Ok(n) if n > 0 => sent += n,
                    _ => break,
                }
            }
            USER_EVENT_MODE.store(
                if sent == len && uart.flush().is_ok() {
                    1
                } else {
                    3
                },
                Ordering::Release,
            );
            unsafe { enter_user() };
        }
        if !uart.read_ready() {
            esp_hal::delay::Delay::new().delay_millis(2);
            if !uart.read_ready() {
                USER_EVENT_MODE.store(2, Ordering::Release);
                unsafe { enter_user() };
            }
        }
        let mut input = [0u8; 1];
        if uart.read(&mut input).is_err() {
            USER_EVENT_MODE.store(3, Ordering::Release);
        } else {
            USER_MAILBOX.begin_input(input[0]);
            USER_EVENT_MODE.store(0, Ordering::Release);
        }
        unsafe { enter_user() };
    }
}

unsafe fn enter_user() -> ! {
    unsafe { enter_user_at(h2_pmp_user_event as *const () as usize) }
}

unsafe fn enter_user_at(entry: usize) -> ! {
    let top = unsafe { (&raw const USER_STACK.0).cast::<u8>().addr() } + USER_STACK_SIZE;
    unsafe {
        asm!("csrw mepc, {entry}", "csrr t0, mstatus", "li t1, -6145", "and t0, t0, t1", "csrw mstatus, t0", "mv sp, {top}", "fence.i", "mret", entry=in(reg) entry, top=in(reg) top, options(noreturn))
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn h2_pmp_user_event() -> ! {
    let (event, len) = unsafe {
        pmp_three_app_uart::process(
            USER_EVENT_MODE.load(Ordering::Acquire),
            USER_MAILBOX.input_byte(),
            USER_MAILBOX.response_mut(),
        )
    };
    USER_MAILBOX.publish(event, len);
    unsafe { asm!("li a0, {id}", "ecall", id=const USER_EVENT_RETURN_ECALL_ID, options(noreturn)) }
}

#[unsafe(no_mangle)]
extern "C" fn h2_pmp_trusted_call(descriptor_ptr: u32) -> u32 {
    use manekey::frontend::apdu::ApduHandler;
    let dispatcher = unsafe {
        (&raw mut DISPATCHER)
            .cast::<EspSharedTrustedDispatcher<StatusPixel>>()
            .as_mut()
            .unwrap()
    };
    let owner = unsafe {
        (&raw const OWNER)
            .cast::<ap_owner::Handle>()
            .as_ref()
            .unwrap()
    };
    let busy = owner.owns_pending(&());
    unsafe {
        manekey::security::dispatch_trusted_call_from_shared_with_admission(
            shared_region(),
            descriptor_ptr,
            dispatcher,
            |operation| {
                !busy
                    || !matches!(
                        operation,
                        manekey::security::trusted_operation::SUBMIT_CBOR
                            | manekey::security::trusted_operation::SUBMIT_U2F
                    )
            },
        )
    }
}

#[unsafe(no_mangle)]
extern "C" fn h2_pmp_apdu_call(descriptor_ptr: u32) -> u32 {
    let dispatcher = unsafe {
        (&raw const DISPATCHER)
            .cast::<EspSharedTrustedDispatcher<StatusPixel>>()
            .as_ref()
            .unwrap()
    };
    let owner = unsafe {
        (&raw mut OWNER)
            .cast::<ap_owner::Handle>()
            .as_mut()
            .unwrap()
    };
    let scratch = unsafe {
        (&raw mut SCRATCH)
            .cast::<manekey::boundary::apdu_gateway::PrivateWorkspace>()
            .as_mut()
            .unwrap()
    };
    unsafe {
        manekey::boundary::apdu_gateway::dispatch_from_shared_with_admission(
            shared_region(),
            descriptor_ptr,
            owner,
            &mut (),
            scratch,
            |operation| {
                !dispatcher.is_busy()
                    || operation != manekey::security::trusted_operation::APDU_SUBMIT
            },
        )
    }
}
