
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../entropy.rs"]
mod entropy;
#[path = "../fido.rs"]
mod fido;
#[path = "../media.rs"]
mod media;
#[path = "../resources.rs"]
mod resources;
#[path = "../time.rs"]
mod time;

use core::{
    arch::asm,
    cell::RefCell,
    mem::size_of,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering::Relaxed},
};
use cortex_m_rt::entry;
use manekey::{
    boundary::{
        arm_m_thread_once::{self, PRIVILEGED_MSP_RETURN, UNPRIVILEGED_PSP_RETURN},
        armv7_m_mpu::{
            SvcTrustedCallGate, checked_psp_frame, normal_region_rasr, svc_number, valid_svc_pc,
            valid_thread_xpsr,
        },
        local_trusted_call::{SharedTrustedCallBackend, SharedTrustedCallState},
    },
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    security::{SharedMemoryRegion, dispatch_compact_fido_call_from_shared, trusted_status},
    transport::usb::polling_hid::PollingHid,
};
use panic_halt as _;
use stm32f1xx_hal::{
    pac,
    prelude::*,
    rcc,
    serial::{Config, Serial},
    usb::{Peripheral, UsbBus},
};
use usb_device::{device::StringDescriptors, prelude::*};

#[cfg(any(
    feature = "piv",
    feature = "openpgp",
    feature = "setup",
    feature = "task"
))]
compile_error!("The MPU representative supports individual FIDO only");

#[global_allocator]
static HEAP: resources::Heap = resources::Heap::empty();

const FLASH_START: u32 = 0x0800_0000;
const FLASH_END: u32 = FLASH_START + 56 * 1024;
const USER_START: u32 = 0x2000_4000;
const USER_GUARD: u32 = USER_START + 2560;
const USER_STACK: u32 = USER_START + 3 * 1024;
const USER_END: u32 = USER_START + 4 * 1024;
const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);

type Dispatcher = fido::Dispatcher<media::Fido<'static>, entropy::compact::Entropy>;
type Hid = PollingHid<'static, stm32f1xx_hal::usb::UsbBusType>;
type Arbiter = IngressArbiter<SharedTrustedCallBackend<'static, SvcTrustedCallGate>>;

#[repr(C)]
struct User {
    call: SharedTrustedCallState,
    state: Frontend,
    packet: [u8; 64],
}

struct Frontend {
    arbiter: Arbiter,
    reports: CtaphidReportFrontend,
    last_poll: u32,
}

const _: () = assert!(size_of::<User>() <= (USER_GUARD - USER_START) as usize);
const USER: *mut User = USER_START as *mut User;
const CALL_START: u32 = USER_START;
const CALL_END: u32 = CALL_START + size_of::<SharedTrustedCallState>() as u32;



static OWNER: AtomicPtr<Dispatcher> = AtomicPtr::new(ptr::null_mut());
static USB: AtomicPtr<Hid> = AtomicPtr::new(ptr::null_mut());
static PROBE: AtomicU32 = AtomicU32::new(0);
static PROBE_PASSED: AtomicBool = AtomicBool::new(false);
static mut CANARY: u32 = 0;

#[entry]
fn main() -> ! {
    let peripherals = pac::Peripherals::take().unwrap();
    let mut core = cortex_m::Peripherals::take().unwrap();
    let mut flash = peripherals.FLASH.constrain();
    let mut clocks = peripherals.RCC.freeze(
        rcc::Config::hse(8.MHz()).sysclk(48.MHz()).pclk1(24.MHz()),
        &mut flash.acr,
    );
    assert!(clocks.clocks.usbclk_valid());


    unsafe {
        use cortex_m::peripheral::scb::SystemHandler;
        core.SCB.set_priority(SystemHandler::SysTick, 0x40);
        core.SCB.set_priority(SystemHandler::SVCall, 0x80);
    }
    time::start(core.SYST);
    let mut a = peripherals.GPIOA.split(&mut clocks);
    let (mut tx, rx) = Serial::new(
        peripherals.USART1,
        (a.pa9.into_alternate_push_pull(&mut a.crh), a.pa10),
        Config::default().baudrate(115_200.bps()),
        &mut clocks,
    )
    .split();
    verify_mpu();
    for byte in b"MPU: private RAM, media and peripheral reads denied\r\n" {
        while tx.write_u8(*byte).is_err() {}
    }
    let mut c = peripherals.GPIOC.split(&mut clocks);
    let presence = fido::Presence::new(
        a.pa0.into_pull_up_input(&mut a.crl),
        c.pc13.into_push_pull_output(&mut c.crh),
    );
    let adc = entropy::AdcSource::new(peripherals.ADC1.adc(&mut clocks));
    let entropy = entropy::compact::install(adc).unwrap();
    let flash = RefCell::new(flash);
    let (fido_media, _, _) = media::open(&flash);
    let mut owner = fido::open(fido_media, presence, entropy).unwrap();
    let mut dp = a.pa12.into_push_pull_output(&mut a.crh);
    dp.set_low();
    cortex_m::asm::delay(clocks.clocks.sysclk().raw() / 100);
    let bus = UsbBus::new(Peripheral {
        usb: peripherals.USB,
        pin_dm: a.pa11,
        pin_dp: dp.into_floating_input(&mut a.crh),
    });
    let mut hid = PollingHid::new(&bus);
    let mut device = UsbDeviceBuilder::new(&bus, UsbVidPid(0xcafe, 0x406c))
        .strings(&[StringDescriptors::default()
            .manufacturer("ManeKey")
            .product("STM32F103 FIDO MPU")])
        .unwrap()
        .max_packet_size_0(64)
        .unwrap()
        .build();
    init_user();


    let mut resources = unsafe { resources::Reporter::new(tx, rx).with_psp(USER_STACK..USER_END) };
    let mut configured = false;
    loop {
        resources.poll();
        device.poll(&mut [&mut hid]);
        let current = device.state() == UsbDeviceState::Configured;
        let reset = hid.take_reset() || (configured && !current);
        configured = current;


        unsafe {
            OWNER.store((&mut owner as *mut fido::Dispatcher<_, _>).cast(), Relaxed);
            USB.store(ptr::from_ref(&hid).cast_mut().cast(), Relaxed);
            arm_m_thread_once::run(
                frontend_turn,
                USER_END,
                u32::from(current),
                u32::from(reset),
            );
            USB.store(ptr::null_mut(), Relaxed);
            OWNER.store(ptr::null_mut(), Relaxed);
        }
    }
}

#[inline(never)]
fn init_user() {


    unsafe {
        ptr::write_bytes(USER_START as *mut u8, 0, (USER_GUARD - USER_START) as usize);
        for address in (USER_STACK..USER_END).step_by(4) {
            (address as *mut u32).write_volatile(cortex_m_rt::STACK_PAINT_VALUE);
        }
        let call = ptr::addr_of_mut!((*USER).call);
        call.write(SharedTrustedCallState::new());
        ptr::addr_of_mut!((*USER).state).write(Frontend {
            arbiter: IngressArbiter::new(SharedTrustedCallBackend::with_gate(
                &mut *call,
                SvcTrustedCallGate,
            )),
            reports: CtaphidReportFrontend::new(),
            last_poll: 0,
        });
    }
}

unsafe extern "C" fn frontend_turn(configured: u32, reset: u32) -> ! {

    let state = unsafe { &mut *ptr::addr_of_mut!((*USER).state) };
    if reset != 0 {
        state.reports.on_link_lost(&mut state.arbiter, INGRESS);
    }
    if configured != 0 {
        let packet = unsafe { ptr::addr_of_mut!((*USER).packet) };
        let mut report = [0; 64];
        state.reports.service_turn(
            &mut state.arbiter,
            INGRESS,
            &mut report,
            &mut state.last_poll,
            |report| {
                if svc::<1>() != 1 {
                    return false;
                }
                *report = unsafe { packet.read() };
                true
            },
            svc::<3>,
            |report| {
                unsafe { packet.write(*report) };
                svc::<2>() == 1
            },
        );
    } else {
        state.reports.poll(&mut state.arbiter, INGRESS);
    }
    svc::<4>();
    loop {
        cortex_m::asm::nop();
    }
}

fn svc<const N: u8>() -> u32 {
    let answer;
    unsafe { asm!("svc {n}", n = const N, out("r0") answer) };
    answer
}

fn checked_frame(stack: u32, exc_return: u32) -> *mut u32 {
    assert_eq!(exc_return, UNPRIVILEGED_PSP_RETURN);
    let frame = checked_psp_frame(stack, exc_return, USER_STACK, USER_END).unwrap();
    let result = frame as *mut u32;
    assert!(valid_svc_pc(
        unsafe { result.add(6).read() },
        FLASH_START,
        FLASH_END
    ));
    assert!(valid_thread_xpsr(frame, USER_END, unsafe {
        result.add(7).read()
    }));
    result
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!(
        "mrs r0, psp", "mov r1, lr", "bl {dispatch}",
        "ldr r1, =0xfffffff9", "cmp r0, r1", "bne 2f",
        "movs r1,#0", "msr control,r1", "isb",
        "2:", "bx r0", dispatch = sym dispatch
    );
}

extern "C" fn dispatch(stack: u32, exc_return: u32) -> u32 {
    let frame = checked_frame(stack, exc_return);
    let pc = unsafe { frame.add(6).read() };
    let owner = OWNER.load(Relaxed);
    let usb = USB.load(Relaxed);
    assert!(PROBE.load(Relaxed) == 0 && !owner.is_null() && !usb.is_null());
    let instruction = unsafe { ((pc - 2) as *const u16).read() };
    let packet = unsafe { ptr::addr_of_mut!((*USER).packet) };
    let result = match svc_number(instruction) {
        Some(0) => unsafe {
            dispatch_compact_fido_call_from_shared(
                SharedMemoryRegion {
                    start: CALL_START,
                    end: CALL_END,
                },
                frame.read(),
                &mut *owner,
                |_| true,
            )
        },
        Some(1) => {
            let mut input = [0; 64];
            if unsafe { (*usb).read(&mut input) } == Ok(64) {
                unsafe { packet.write_volatile(input) };
                1
            } else {
                0
            }
        }
        Some(2) => {
            let data = unsafe { packet.read_volatile() };
            u32::from(unsafe { (*usb).write(&data) } == Ok(64))
        }
        Some(3) => time::now_ms() as u32,
        Some(4) => return PRIVILEGED_MSP_RETURN,
        _ => trusted_status::INVALID_OPERATION,
    };
    unsafe { frame.write(result) };
    UNPRIVILEGED_PSP_RETURN
}

#[inline(never)]
fn verify_mpu() {
    const MPU: *mut u32 = 0xe000_ed90 as *mut u32;
    const CCR: *mut u32 = 0xe000_ed14 as *mut u32;
    const SHCSR: *mut u32 = 0xe000_ed24 as *mut u32;
    unsafe {
        let regions = (MPU.read_volatile() >> 8) & 0xff;
        assert!(regions >= 2);
        MPU.add(1).write_volatile(0);
        for region in 0..regions {
            MPU.add(2).write_volatile(region);
            MPU.add(4).write_volatile(0);
        }
        MPU.add(2).write_volatile(0);
        MPU.add(3).write_volatile(FLASH_START);

        MPU.add(4)
            .write_volatile(normal_region_rasr(FLASH_START, 16, 6, false).unwrap() | 0x8000);
        MPU.add(2).write_volatile(1);
        MPU.add(3).write_volatile(USER_START);

        MPU.add(4)
            .write_volatile(normal_region_rasr(USER_START, 12, 3, true).unwrap() | (1 << 13));

        CCR.write_volatile(CCR.read_volatile() | (1 << 9));
        SHCSR.write_volatile(SHCSR.read_volatile() | (1 << 16));
        MPU.add(1).write_volatile(5);
        cortex_m::asm::dsb();
        cortex_m::asm::isb();


        for address in [ptr::addr_of!(CANARY) as u32, 0x0801_b000, 0x4000_5c44] {
            PROBE.store(address, Relaxed);
            PROBE_PASSED.store(false, Relaxed);
            arm_m_thread_once::run(probe_read, USER_END, address, 0);
            assert!(PROBE_PASSED.load(Relaxed));
        }
        PROBE.store(0, Relaxed);
    }
}

#[unsafe(naked)]
unsafe extern "C" fn probe_read(_address: u32, _: u32) -> ! {
    core::arch::naked_asm!("ldr r2,[r0]", "udf #0");
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn MemoryManagement() {
    core::arch::naked_asm!(
        "mrs r0, psp", "mov r1, lr", "bl {fault}",
        "movs r1,#0", "msr control,r1", "isb", "bx r0",
        fault = sym fault
    );
}

extern "C" fn fault(stack: u32, exc_return: u32) -> u32 {
    const CFSR: *mut u32 = 0xe000_ed28 as *mut u32;
    const MMFAR: *const u32 = 0xe000_ed34 as *const u32;
    let frame = checked_frame(stack, exc_return);
    unsafe {
        let address = PROBE.load(Relaxed);
        assert_ne!(address, 0);
        assert_eq!(frame.add(6).read(), (probe_read as *const () as u32) & !1);
        assert_eq!(CFSR.read_volatile(), 0x82);
        assert_eq!(MMFAR.read_volatile(), address);
        CFSR.write_volatile(0x82);
        PROBE_PASSED.store(true, Relaxed);
    }
    PRIVILEGED_MSP_RETURN
}
