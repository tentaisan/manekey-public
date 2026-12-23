#![no_std]
#![no_main]


use core::{
    alloc::{GlobalAlloc, Layout},
    hint::black_box,
    panic::PanicInfo,
    sync::atomic::AtomicBool,
};
use manekey_mg24::composite_tz_frontend::{
    SharedWorkspaces, linked_clock_ms, linked_session_in_place,
};
#[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
use manekey_mg24::composite_tz_frontend::{EventStep, FrontendError, FrontendPump};
#[cfg(feature = "composite-tz-ns-local-ble-offline")]
use manekey_mg24::composite_tz_frontend::{linked_completion_candidate, run_local_candidate};
use manekey_mg24::composite_uart_pump::PumpError;
use manekey_mg24::composite_tz_uart::nonsecure::Uart;

// Placement-only startup. The Secure boot path must separately qualify the
// vector, NS exception routing, attribution, and matching image before use.
#[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
core::arch::global_asm!(r#"
    .section .ns_vectors,"a",%progbits
    .word 0x20040000
    .word manekey_mg24_tz_reset_link_only
    .rept 14
    .word manekey_mg24_tz_exception_link_only
    .endr
"#);

// Link audit only: routing, attribution and interrupt enabling are not qualified.
#[cfg(feature = "composite-tz-ns-local-ble-offline")]
core::arch::global_asm!(r#"
    .section .ns_vectors,"a",%progbits
    .word 0x20040000
    .word manekey_mg24_tz_reset_link_only
    .rept 12
    .word manekey_mg24_tz_exception_link_only
    .endr
    .word mg24_ble_pendsv
    .word manekey_mg24_tz_exception_link_only
    .rept 29
    .word manekey_mg24_tz_exception_link_only
    .endr
    .word EMUDG_IRQHandler, AGC_IRQHandler, BUFC_IRQHandler
    .word FRC_PRI_IRQHandler, FRC_IRQHandler, MODEM_IRQHandler
    .word PROTIMER_IRQHandler, RAC_RSM_IRQHandler, RAC_SEQ_IRQHandler
    .word HOSTMAILBOX_IRQHandler, SYNTH_IRQHandler
    .rept 4
    .word manekey_mg24_tz_exception_link_only
    .endr
    .word HFXO0_IRQHandler
    .rept 22
    .word manekey_mg24_tz_exception_link_only
    .endr
    .word SYSRTC_APP_IRQHandler, SYSRTC_SEQ_IRQHandler
    .word manekey_mg24_tz_exception_link_only
    .word RFECA0_IRQHandler, RFECA1_IRQHandler
    .rept 40
    .word manekey_mg24_tz_exception_link_only
    .endr
"#);

core::arch::global_asm!(r#"
    .syntax unified
    .thumb
    .section .text.manekey_mg24_tz_reset_link_only,"ax",%progbits
    .global manekey_mg24_tz_reset_link_only
    .thumb_func
manekey_mg24_tz_reset_link_only:
    cpsid i
    ldr r0, =__ns_data_load
    ldr r1, =__ns_data_start
    ldr r2, =__ns_data_end
1:  cmp r1, r2
    bhs 2f
    ldr r3, [r0], #4
    str r3, [r1], #4
    b 1b
2:  ldr r1, =__ns_bss_start
    ldr r2, =__ns_bss_end
    movs r3, #0
3:  cmp r1, r2
    bhs 4f
    str r3, [r1], #4
    b 3b
4:  movs r0, #{ns_control}
    msr control, r0
    isb
    b manekey_mg24_tz_frontend_link_only
    .section .text.manekey_mg24_tz_exception_link_only,"ax",%progbits
    .thumb_func
manekey_mg24_tz_exception_link_only:
    b manekey_mg24_tz_exception_link_only
"#, ns_control = const if cfg!(feature = "composite-tz-ns-privileged-radio-offline") { 0 } else { 1 });

#[cfg(feature = "composite-tz-ns-privileged-radio-offline")]
core::arch::global_asm!(".global __ManeKeyTzPrivilegedRadioUnqualified\n.equ __ManeKeyTzPrivilegedRadioUnqualified, 1");

static RESERVATION: AtomicBool = AtomicBool::new(false);
static mut WORKSPACES: SharedWorkspaces = SharedWorkspaces::new();
// The frontend is a single, non-returning owner. Keep its transport buffers
// in zeroed NS RAM instead of reserving them on the bounded exception stack.
// This does not establish DMA isolation or a worst-case stack bound.
static mut HID_REQUEST: [u8; 1024] = [0; 1024];
static mut HID_RESPONSE: [u8; 4096] = [0; 4096];
static mut CCID_REQUEST: [u8; manekey_mg24::composite_uart::CCID_BUFFER_BYTES] =
    [0; manekey_mg24::composite_uart::CCID_BUFFER_BYTES];
static mut CCID_RESPONSE: [u8; manekey_mg24::composite_uart::CCID_BUFFER_BYTES] =
    [0; manekey_mg24::composite_uart::CCID_BUFFER_BYTES];
#[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
static mut FRONTEND: FrontendPump = FrontendPump::new();
#[cfg(feature = "composite-tz-ns-local-ble-offline")]
unsafe extern "C" { fn manekey_mg24_ble_scope_outside_sdk() -> u32; }
#[cfg(feature = "composite-tz-ns-local-ble-offline")]
fn outside_sdk() -> bool { unsafe { manekey_mg24_ble_scope_outside_sdk() == 1 } }
#[cfg(all(feature = "composite-tz-ns-local-ble-offline", not(feature = "composite-tz-ns-irq-offline")))]
fn ticks() -> u32 { unsafe { core::ptr::read_volatile(0xe000_1004 as *const u32) } }
// Offline relocated candidate shares the Secure millisecond clock for both
// pause and storage deadlines. This alone does not qualify its progress or
// prove that the SDK's separate cycle-counter stall check can access DWT.
#[cfg(feature = "composite-tz-ns-irq-offline")]
fn ticks() -> u32 { linked_clock_ms() as u32 }
#[cfg(feature = "composite-tz-ns-irq-offline")]
const PAUSE_BUDGET: u32 = 250; // milliseconds; candidate, not a qualified limit
#[cfg(all(feature = "composite-tz-ns-local-ble-offline", not(feature = "composite-tz-ns-irq-offline")))]
const PAUSE_BUDGET: u32 = 10_000_000; // DWT cycles
#[cfg(feature = "composite-tz-ns-local-ble-offline")]
fn drain(io: &mut Uart) -> bool {
    if io.begin_drain().is_err() { return false; }
    for _ in 0..1_000_000 {
        match io.drain_step() { Ok(true) => return true, Ok(false) => {}, Err(_) => return false }
    }
    false
}


struct NoAllocation;
#[cfg(feature = "composite-tz-ns-irq-offline")]
fn candidate_irq_unmasked() -> bool {
    unsafe extern "C" { fn manekey_mg24_tz_ns_irq_unmasked() -> i32; }
    unsafe { manekey_mg24_tz_ns_irq_unmasked() == 1 }
}
#[cfg(feature = "composite-tz-ns-irq-offline")]
fn candidate_enable_ns_interrupts() -> bool {
    unsafe extern "C" {
        fn manekey_mg24_tz_ns_irq_observe() -> u32;
        fn manekey_mg24_tz_ns_irq_exit(before: u32);
    }
    // Secure handoff and the NS reset entry both require a masked start.
    // A real boot must first qualify vectors, IRQ routing and ownership.
    if unsafe { manekey_mg24_tz_ns_irq_observe() } != 1 { return false; }
    unsafe { manekey_mg24_tz_ns_irq_exit(0); }
    candidate_irq_unmasked()
}
unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
#[global_allocator]
static ALLOCATOR: NoAllocation = NoAllocation;

#[unsafe(no_mangle)]
pub extern "C" fn manekey_mg24_tz_frontend_link_only() -> ! {
    #[cfg(feature = "composite-tz-ns-irq-offline")]
    if !candidate_enable_ns_interrupts() { stop(); }
    // SAFETY: only this non-returning frontend accesses these buffers; IRQ and
    // gateway handlers must not create aliases to them.
    let hid_request = unsafe { &mut *core::ptr::addr_of_mut!(HID_REQUEST) };
    let hid_response = unsafe { &mut *core::ptr::addr_of_mut!(HID_RESPONSE) };
    let ccid_request = unsafe { &mut *core::ptr::addr_of_mut!(CCID_REQUEST) };
    let ccid_response = unsafe { &mut *core::ptr::addr_of_mut!(CCID_RESPONSE) };
    // Never executed: the Secure peer and memory attribution do not exist here.
    let workspaces = unsafe { &mut *core::ptr::addr_of_mut!(WORKSPACES) };
    #[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
    let frontend = unsafe { &mut *core::ptr::addr_of_mut!(FRONTEND) };
    let mut io = unsafe { Uart::new() };
    let mut session_slot = core::mem::MaybeUninit::uninit();
    let session = unsafe {
        linked_session_in_place(
            &mut session_slot,
            workspaces,
            &RESERVATION,
            hid_request,
            hid_response,
            ccid_request,
            ccid_response,
            linked_clock_ms,
        )
    };
    #[cfg(feature = "composite-tz-ns-local-ble-offline")]
    {
        let gate = manekey_mg24::storage_epoch::Gate::new(ticks as fn() -> u32);
        #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
        let control = unsafe { manekey_mg24::radio_pause::SdkControl::new(outside_sdk, ticks) };
        #[cfg(feature = "composite-tz-ns-irq-offline")]
        let control = unsafe { manekey_mg24::radio_pause::SdkControl::new_with_irq_observer(outside_sdk, ticks, candidate_irq_unmasked) };
        let mut pause = manekey_mg24::radio_pause::Pause::new(control);
        unsafe { run_local_candidate(session, &mut io, &gate, &mut pause, PAUSE_BUDGET,
            linked_completion_candidate as fn() -> bool, drain, stop) }
    }
    #[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
    let mut draining = false;
    #[cfg(not(feature = "composite-tz-ns-local-ble-offline"))]
    loop {
        match black_box(unsafe { frontend.step(session, &mut io) }) {
            Ok(EventStep::Idle | EventStep::Processed | EventStep::Retry) => {}
            Err(FrontendError::Uart(PumpError::DrainRequired)) => {
                if !draining {
                    match io.begin_drain() {
                        Ok(()) => draining = true,
                        Err(manekey_mg24::composite_tz_uart::nonsecure::Error::Busy) => {}
                        Err(_) => stop(),
                    }
                }
            }
            Err(_) => loop {
                core::hint::spin_loop()
            },
        }
        if draining {
            match io.drain_step() {
                Ok(false) => {}
                Ok(true) => match unsafe { frontend.resume_uart_after_drain(session) } {
                    Ok(()) => draining = false,
                    Err(manekey_mg24::composite_uart::Error::Busy) => {
                        draining = false;
                    }
                    Err(_) => stop(),
                },
                Err(manekey_mg24::composite_tz_uart::nonsecure::Error::Busy) => {}
                Err(_) => stop(),
            }
        }
    }
}

fn stop() -> ! { loop { core::hint::spin_loop() } }

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop()
    }
}
