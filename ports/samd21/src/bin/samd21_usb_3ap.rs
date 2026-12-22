#![no_std]
#![no_main]

#[cfg(not(feature = "adc-3ap-setup"))]
extern crate alloc;

use bsp::{
    entry,
    hal::{clock::GenericClockController, usb::UsbBus},
    pac::Peripherals,
};
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::RefCell,
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering},
};
use manekey::{
    authorization::AuthorizationClock, crypto_service::entropy::SharedDrbg,
    storage_region::FixedPageRegion,
};
use manekey_platform_support::object_media::{binding::Binding, profiles::Profile};
use panic_halt as _;
use usb_device::{bus::UsbBusAllocator, device::StringDescriptors, prelude::*};
use xiao_m0 as bsp;

#[path = "../adc_entropy.rs"]
mod adc_entropy;
#[path = "../fido.rs"]
mod fido;
#[path = "../media.rs"]
mod media;
#[path = "../media_bounds.rs"]
mod media_bounds;
#[cfg(not(feature = "adc-3ap-setup"))]
#[path = "samd21_usb_3ap/runtime.rs"]
mod runtime;
#[cfg(feature = "adc-3ap-setup")]
#[path = "samd21_usb_3ap/setup.rs"]
mod setup;
#[cfg(feature = "adc-3ap-task")]
#[path = "samd21_usb_3ap/task.rs"]
mod task;
#[path = "../time.rs"]
mod time;

const BANK: usize = 3072;
const OBJECTS: usize = BANK - 128;
const HEAP_BYTES: usize = 12 * 1024;

#[no_mangle]
pub static SAMD21_3AP_STAGE: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static SAMD21_3AP_HEAP_HIGH: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static SAMD21_3AP_HEAP_FAILURE: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static SAMD21_3AP_STACK_USED: AtomicU32 = AtomicU32::new(0);

#[global_allocator]
static HEAP: MeasuredHeap = MeasuredHeap(embedded_alloc::LlffHeap::empty());
#[repr(align(8))]
struct Arena([MaybeUninit<u8>; HEAP_BYTES]);
static mut ARENA: Arena = Arena([MaybeUninit::uninit(); HEAP_BYTES]);

struct MeasuredHeap(embedded_alloc::LlffHeap);


unsafe impl GlobalAlloc for MeasuredHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = self.0.alloc(layout);
        if ptr.is_null() {
            let old = SAMD21_3AP_HEAP_FAILURE.load(Ordering::Relaxed);
            SAMD21_3AP_HEAP_FAILURE.store(old.max(layout.size() as u32), Ordering::Relaxed);
        } else {
            let old = SAMD21_3AP_HEAP_HIGH.load(Ordering::Relaxed);
            SAMD21_3AP_HEAP_HIGH.store(old.max(self.0.used() as u32), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.0.dealloc(ptr, layout);
    }
}

fn record_stack() {
    extern "C" {
        static _stack_start: u32;
        static _stack_end: u32;
    }
    let start = core::ptr::addr_of!(_stack_start) as usize;
    let end = core::ptr::addr_of!(_stack_end) as usize;
    let lowest_write = start - SAMD21_3AP_STACK_USED.load(Ordering::Relaxed) as usize;

    let first = (end..lowest_write)
        .step_by(4)
        .find(|&address| unsafe { (address as *const u32).read_volatile() } != 0xcccccccc)
        .unwrap_or(lowest_write);
    SAMD21_3AP_STACK_USED.store((start - first) as u32, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
struct Clock;

impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        time::now_ms()
    }
}

fn binding(profile: Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, 1024, 2),
        FixedPageRegion::new(2048, BANK, 2),
    ))
}

#[cortex_m_rt::exception]
fn SysTick() {
    time::tick();
}

fn stopped(code: u32) -> ! {
    SAMD21_3AP_STAGE.store(code, Ordering::Release);
    record_stack();
    loop {
        cortex_m::asm::wfi();
    }
}

fn usb_device<'a>(
    bus: &'a UsbBusAllocator<UsbBus>,
    pid: u16,
    product: &'a str,
) -> UsbDevice<'a, UsbBus> {
    let strings = [StringDescriptors::default()
        .manufacturer("ManeKey")
        .product(product)
        .serial_number("samd21-adc-3ap-test")];
    UsbDeviceBuilder::new(bus, UsbVidPid(0xcafe, pid))
        .strings(&strings)
        .and_then(|builder| builder.max_packet_size_0(64))
        .unwrap_or_else(|_| stopped(0xe0))
        .build()
}

#[entry]
fn main() -> ! {
    let mut p = Peripherals::take().unwrap();


    let mut clocks = GenericClockController::with_external_32kosc(
        p.gclk,
        &mut p.pm,
        &mut p.sysctrl,
        &mut p.nvmctrl,
    );
    time::start(bsp::pac::CorePeripherals::take().unwrap().SYST, true);

    unsafe {
        HEAP.0
            .init(core::ptr::addr_of_mut!(ARENA.0) as usize, HEAP_BYTES);
        cortex_m::interrupt::enable();
    }
    let pins = bsp::Pins::new(p.port);
    let no_io = RefCell::new(|| {});
    let adc = adc_entropy::Source::new(p.adc, &mut p.pm, &mut p.sysctrl, &mut clocks, &no_io)
        .unwrap_or_else(|_| stopped(0xe1));
    let entropy = SharedDrbg::new_reseeding(adc).unwrap_or_else(|_| stopped(0xe2));
    SAMD21_3AP_STAGE.store(1, Ordering::Release);
    let nvm = RefCell::new(media::Device::new(p.nvmctrl));
    let presence = fido::Presence::new(pins.a2.into(), pins.led0.into());
    let bus = bsp::usb_allocator(p.usb, &mut clocks, &mut p.pm, pins.usb_dm, pins.usb_dp);
    #[cfg(feature = "adc-3ap-setup")]
    setup::run(&bus, &nvm, &entropy, presence);
    #[cfg(not(feature = "adc-3ap-setup"))]
    runtime::run(&bus, &nvm, &entropy, presence);
}
