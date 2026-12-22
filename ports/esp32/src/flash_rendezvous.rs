
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use esp_hal::{
    interrupt::{InterruptHandler, Priority, software::SoftwareInterrupt},
    system::Cpu,
};
use static_cell::StaticCell;

static SWI2: AtomicPtr<SoftwareInterrupt<'static, 2>> = AtomicPtr::new(core::ptr::null_mut());
static SWI3: AtomicPtr<SoftwareInterrupt<'static, 3>> = AtomicPtr::new(core::ptr::null_mut());

pub fn reserve_interrupts(
    swi2: SoftwareInterrupt<'static, 2>,
    swi3: SoftwareInterrupt<'static, 3>,
) {
    static SLOT2: StaticCell<SoftwareInterrupt<'static, 2>> = StaticCell::new();
    static SLOT3: StaticCell<SoftwareInterrupt<'static, 3>> = StaticCell::new();
    SWI2.store(SLOT2.init(swi2), Ordering::Release);
    SWI3.store(SLOT3.init(swi3), Ordering::Release);
}

#[inline(always)]
fn swi2() -> &'static SoftwareInterrupt<'static, 2> {
    let p = SWI2.load(Ordering::Acquire);
    assert!(!p.is_null(), "flash interrupt 2 not reserved");
    unsafe { &*p }.reset();
    unsafe { &*p }
}

#[inline(always)]
fn swi3() -> &'static SoftwareInterrupt<'static, 3> {
    let p = SWI3.load(Ordering::Acquire);
    assert!(!p.is_null(), "flash interrupt 3 not reserved");
    unsafe { &*p }.reset();
    unsafe { &*p }
}

static OWNER: AtomicBool = AtomicBool::new(false);
static READY: AtomicU32 = AtomicU32::new(0);
static STARTING: AtomicBool = AtomicBool::new(false);
static REQUEST0: AtomicBool = AtomicBool::new(false);
static REQUEST1: AtomicBool = AtomicBool::new(false);
static ACK0: AtomicBool = AtomicBool::new(false);
static ACK1: AtomicBool = AtomicBool::new(false);

#[esp_hal::ram]
extern "C" fn park_core0() {
    swi2().reset();
    let ps: u32;
    unsafe { core::arch::asm!("rsil {0}, 5", out(reg) ps) };
    if REQUEST0.load(Ordering::Acquire) {
        ACK0.store(true, Ordering::Release);
        while REQUEST0.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        ACK0.store(false, Ordering::Release);
    }
    unsafe { core::arch::asm!("wsr.ps {0}", "rsync", in(reg) ps) };
}

#[esp_hal::ram]
extern "C" fn park_core1() {
    swi3().reset();
    let ps: u32;
    unsafe { core::arch::asm!("rsil {0}, 5", out(reg) ps) };
    if REQUEST1.load(Ordering::Acquire) {
        ACK1.store(true, Ordering::Release);
        while REQUEST1.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        ACK1.store(false, Ordering::Release);
    }
    unsafe { core::arch::asm!("wsr.ps {0}", "rsync", in(reg) ps) };
}

pub fn install_core0() {
    assert!(Cpu::current() == Cpu::ProCpu);
    let p = SWI2.load(Ordering::Acquire);
    assert!(!p.is_null(), "flash interrupt 2 not reserved");
    // No references to interrupt 2 exist until this core publishes READY.
    unsafe { &mut *p }
        .set_interrupt_handler(InterruptHandler::new(park_core0, Priority::Priority3));
    READY.fetch_or(1, Ordering::Release);
}

pub fn install_core1() {
    assert!(Cpu::current() == Cpu::AppCpu);
    let p = SWI3.load(Ordering::Acquire);
    assert!(!p.is_null(), "flash interrupt 3 not reserved");
    // The other core cannot signal interrupt 3 until READY is published.
    unsafe { &mut *p }
        .set_interrupt_handler(InterruptHandler::new(park_core1, Priority::Priority3));
    READY.fetch_or(2, Ordering::Release);
}

fn cycles() -> u32 {
    let value: u32;
    unsafe { core::arch::asm!("rsr.ccount {0}", out(reg) value) };
    value
}

fn wait_for(flag: &AtomicBool, expected: bool) {
    let started = cycles();
    while flag.load(Ordering::Acquire) != expected {
        assert!(
            cycles().wrapping_sub(started) < 160_000_000,
            "flash rendezvous timeout"
        );
        core::hint::spin_loop();
    }
}

struct Guard {
    peer: Option<(&'static AtomicBool, &'static AtomicBool)>,
}

fn acquire_owner() {
    let started = cycles();
    while OWNER
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        assert!(
            cycles().wrapping_sub(started) < 160_000_000,
            "flash owner timeout"
        );
        core::hint::spin_loop();
    }
}


pub fn begin_app_core_start() {
    acquire_owner();
    STARTING.store(true, Ordering::Release);
    OWNER.store(false, Ordering::Release);
}

#[inline(never)]
fn enter() -> Option<Guard> {
    let ps: u32;
    unsafe { core::arch::asm!("rsr.ps {0}", out(reg) ps) };
    assert!(ps & 0xf < 3, "flash rendezvous in masked context");
    acquire_owner();
    if !STARTING.load(Ordering::Acquire) {
        return Some(Guard { peer: None });
    }
    let started = cycles();
    while READY.load(Ordering::Acquire) != 3 {
        assert!(
            cycles().wrapping_sub(started) < 160_000_000,
            "flash core startup timeout"
        );
        core::hint::spin_loop();
    }
    let (request, ack) = match Cpu::current() {
        Cpu::ProCpu => (&REQUEST1, &ACK1),
        Cpu::AppCpu => (&REQUEST0, &ACK0),
    };
    request.store(true, Ordering::Release);
    match Cpu::current() {
        Cpu::ProCpu => swi3().raise(),
        Cpu::AppCpu => swi2().raise(),
    }
    let started = cycles();
    while !ack.load(Ordering::Acquire) {
        if cycles().wrapping_sub(started) >= 160_000_000 {
            // Do not release OWNER after a failed rendezvous: a late interrupt may
            // still be in flight. Fail closed rather than start another operation.
            request.store(false, Ordering::Release);
            panic!("flash rendezvous timeout");
        }
        core::hint::spin_loop();
    }
    Some(Guard {
        peer: Some((request, ack)),
    })
}

#[inline(never)]
fn exit(guard: Option<Guard>) {
    let Some(guard) = guard else { return };
    if let Some((request, ack)) = guard.peer {
        request.store(false, Ordering::Release);
        wait_for(ack, false);
    }
    OWNER.store(false, Ordering::Release);
}

pub fn with<R>(f: impl FnOnce() -> R) -> R {
    let guard = enter();
    let result = f();
    exit(guard);
    result
}
