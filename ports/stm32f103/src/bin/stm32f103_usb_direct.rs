
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../entropy.rs"]
mod entropy;
#[cfg(feature = "fido")]
#[path = "../fido.rs"]
mod fido;
#[path = "../media.rs"]
mod media;
#[path = "../resources.rs"]
mod resources;
#[cfg(all(feature = "task", not(any()              )))]
#[path = "stm32f103_usb_direct/task.rs"]
mod task;
#[path = "../time.rs"]
mod time;



use core::{cell::RefCell, mem::MaybeUninit};
use cortex_m_rt::entry;


#[cfg(all(feature = "fido", not(feature = "task")))]
use manekey::frontend::ingress::IngressArbiter;
#[cfg(all(any(feature = "piv", feature = "openpgp"), not(feature = "task")))]
use manekey::transport::usb::ccid_polling_session::Session;
#[cfg(feature = "piv")]
use manekey::{authorization::AuthorizationClock, crypto_service::rsa::NoRsa};
#[cfg(feature = "fido")]
use manekey::{
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressId, IngressKind},
    },
    transport::usb::polling_hid::PollingHid,
};
#[cfg(any(feature = "piv", feature = "openpgp"))]
use manekey::{storage_region::FixedPageRegion, transport::usb::polling_ccid::PollingCcid};


#[cfg(any(feature = "piv", feature = "openpgp"))]
use manekey_platform_support::object_media::{applications, binding::Binding, profiles};
use panic_halt as _;
use stm32f1xx_hal::{
    pac,
    prelude::*,
    rcc,
    serial::{Config, Serial},
    usb::{Peripheral, UsbBus},
};
#[cfg(feature = "fido")]
use usb_device::UsbError;
use usb_device::{device::StringDescriptors, prelude::*};

#[cfg(not(any(feature = "fido", feature = "piv", feature = "openpgp")))]
compile_error!("Select one Direct application");
#[cfg(feature = "setup")]
compile_error!("Build the setup image with --bin stm32f103_usb_setup");


#[cfg(all(
    not(any()              ),
    any(
        all(feature = "fido", feature = "piv"),
        all(feature = "fido", feature = "openpgp"),
        all(feature = "piv", feature = "openpgp")
    )
))]
compile_error!("Select one application");

#[cfg(any(feature = "piv", feature = "openpgp"))]
const BANK: usize = 3 * 1024;
#[cfg(any(feature = "piv", feature = "openpgp"))]
const OBJECTS: usize = BANK - 128;
#[cfg(any(feature = "piv", feature = "openpgp"))]
const APDU: usize = 384;
#[cfg(any(feature = "piv", feature = "openpgp"))]
const MESSAGE: usize = APDU + 10;
#[cfg(all(feature = "fido", not(any(any()              , feature = "task"))))]

const HEAP_BYTES: usize = 4 * 1024;
#[cfg(all(feature = "task", feature = "fido"))]
const HEAP_BYTES: usize = 2 * 1024;
#[cfg(all(feature = "task", not(feature = "fido")))]
const HEAP_BYTES: usize = 7 * 1024;
#[cfg(all(not(feature = "task"), any(not(feature = "fido"), any()              )))]
const HEAP_BYTES: usize = 10 * 1024;
#[cfg(feature = "fido")]
const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);

#[global_allocator]
static HEAP: resources::Heap = resources::Heap::empty();
#[repr(align(8))]
struct Arena([MaybeUninit<u8>; HEAP_BYTES]);
static mut ARENA: Arena = Arena([MaybeUninit::uninit(); HEAP_BYTES]);

#[cfg(feature = "piv")]
#[derive(Clone, Copy)]
struct Clock;

#[cfg(feature = "piv")]
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        time::now_ms()
    }
}











#[cfg(any(feature = "piv", feature = "openpgp"))]
fn binding(profile: profiles::Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, 1024, 2),
        FixedPageRegion::new(2048, BANK, 2),
    ))
}

#[entry]
fn main() -> ! {
    let peripherals = pac::Peripherals::take().unwrap();
    let mut flash = peripherals.FLASH.constrain();
    let mut clocks = peripherals.RCC.freeze(
        rcc::Config::hse(8.MHz()).sysclk(48.MHz()).pclk1(24.MHz()),
        &mut flash.acr,
    );
    assert!(clocks.clocks.usbclk_valid());
    time::start(cortex_m::Peripherals::take().unwrap().SYST);

    unsafe { HEAP.init(core::ptr::addr_of_mut!(ARENA.0) as usize, HEAP_BYTES) };
    let mut a = peripherals.GPIOA.split(&mut clocks);
    let (tx, rx) = Serial::new(
        peripherals.USART1,
        (a.pa9.into_alternate_push_pull(&mut a.crh), a.pa10),
        Config::default().baudrate(115_200.bps()),
        &mut clocks,
    )
    .split();
    let mut resources = resources::Reporter::new(tx, rx);
    #[cfg(feature = "fido")]
    let mut c = peripherals.GPIOC.split(&mut clocks);
    #[cfg(feature = "fido")]
    let presence = fido::Presence::new(
        a.pa0.into_pull_up_input(&mut a.crl),
        c.pc13.into_push_pull_output(&mut c.crh),
    );
    let adc = peripherals.ADC1.adc(&mut clocks);
    let source = entropy::AdcSource::new(adc);
    #[cfg(not(feature = "compact-card"))]
    let entropy = manekey::crypto_service::entropy::SharedDrbg::new_reseeding(source).unwrap();
    #[cfg(not(feature = "compact-card"))]
    let entropy = &entropy;
    #[cfg(feature = "compact-card")]
    let entropy = entropy::compact::install(source).unwrap();
    let flash = RefCell::new(flash);
    let (_fido_media, _piv, _pgp) = media::open(&flash);
    #[cfg(all(feature = "fido", not(feature = "task")))]
    let fido = fido::open(_fido_media, presence, entropy).unwrap();
    #[cfg(all(feature = "fido", not(feature = "task")))]
    let mut arbiter = IngressArbiter::new(fido);
    #[cfg(all(feature = "fido", feature = "task"))]
    let mut fido_worker = fido::open(_fido_media, presence, entropy).unwrap();
    #[cfg(all(feature = "fido", feature = "task"))]
    let mut arbiter = task::fido_frontend();


    #[cfg(feature = "piv")]
    let piv = applications::open_piv(_piv, binding(profiles::PIV), entropy, Clock, NoRsa, false)
        .unwrap_or_else(|_| panic!("PIV media"));
    #[cfg(feature = "openpgp")]
    let pgp = applications::open_existing_openpgp_ecc(_pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| panic!("OpenPGP media"));







    #[cfg(all(feature = "piv", not(any()              )))]
    let parts = manekey_platform_support::composition::boxed_piv_parts::<_, APDU, APDU>(piv);
    #[cfg(all(feature = "openpgp", not(any()              )))]
    let parts = manekey_platform_support::composition::boxed_openpgp_parts::<_, APDU, APDU>(pgp);
    #[cfg(all(
        any(feature = "piv", feature = "openpgp"),
        not(any(any()              , feature = "task"))
    ))]
    let mut cards = Session::<_, MESSAGE>::new(parts.into_direct());
    #[cfg(all(feature = "task", any(feature = "piv", feature = "openpgp")))]
    let mut card_worker = task::card_worker(parts);
    #[cfg(all(feature = "task", any(feature = "piv", feature = "openpgp")))]
    let mut cards = task::card_frontend();

    let mut dp = a.pa12.into_push_pull_output(&mut a.crh);
    dp.set_low();
    cortex_m::asm::delay(clocks.clocks.sysclk().raw() / 100);
    let bus = UsbBus::new(Peripheral {
        usb: peripherals.USB,
        pin_dm: a.pa11,
        pin_dp: dp.into_floating_input(&mut a.crh),
    });
    #[cfg(feature = "fido")]
    let mut hid = PollingHid::new(&bus);
    #[cfg(any(feature = "piv", feature = "openpgp"))]
    let mut ccid = PollingCcid::new(&bus, MESSAGE as u32);
    let (pid, product) = if cfg!(all(feature = "task", feature = "fido")) {
        (0x4067, "STM32F103 FIDO Task")
    } else if cfg!(all(feature = "task", feature = "piv")) {
        (0x4068, "STM32F103 PIV Task")
    } else if cfg!(feature = "task") {
        (0x4069, "STM32F103 OpenPGP Task")
    } else if cfg!(feature = "fido") {
        (0x4062, "STM32F103 FIDO Direct")
    } else if cfg!(feature = "piv") {
        (0x4063, "STM32F103 PIV Direct")
    } else {
        (0x4064, "STM32F103 OpenPGP Direct")
    };
    let mut device = UsbDeviceBuilder::new(&bus, UsbVidPid(0xcafe, pid))
        .strings(&[StringDescriptors::default()
            .manufacturer("ManeKey")
            .product(product)])
        .unwrap()
        .max_packet_size_0(64)
        .unwrap()
        .build();
    #[cfg(feature = "fido")]
    let mut reports = CtaphidReportFrontend::new();
    #[cfg(feature = "fido")]
    let mut configured = false;
    #[cfg(feature = "fido")]
    let mut last_hid = time::now_ms();
    #[cfg(any(feature = "piv", feature = "openpgp"))]
    let mut last_card = time::now_ms();
    loop {
        resources.poll();


        #[cfg(all(feature = "fido", not(any()              )))]
        device.poll(&mut [&mut hid]);
        #[cfg(all(not(feature = "fido"), any(feature = "piv", feature = "openpgp")))]
        device.poll(&mut [&mut ccid]);
        let current = device.state() == UsbDeviceState::Configured;
        #[cfg(feature = "fido")]
        {
            if hid.take_reset() || (configured && !current) {
                reports.on_link_lost(&mut arbiter, INGRESS);
            }
            configured = current;
        }
        let now = time::now_ms();
        #[cfg(any(feature = "piv", feature = "openpgp"))]
        if ccid.service(&mut cards, &mut (), current).is_err() {
            cards.disconnect(&mut ());
        }
        #[cfg(any(feature = "piv", feature = "openpgp"))]
        if current && now.saturating_sub(last_card) >= 5 {
            last_card = now;
            if cards.pending_packet().is_none() && cards.poll(&mut ()).is_err() {
                cards.disconnect(&mut ());
            }
        }
        #[cfg(feature = "fido")]
        if current {
            let mut report = [0; 64];
            match hid.read(&mut report) {
                Ok(64) => reports.handle_report(&mut arbiter, INGRESS, report),
                Err(UsbError::WouldBlock) => {}
                _ => reports.on_link_lost(&mut arbiter, INGRESS),
            }
            if now.saturating_sub(last_hid) >= 100 {
                last_hid = now;
                reports.poll(&mut arbiter, INGRESS);
            }
            if let Some(report) = reports.current_report() {
                match hid.write(report) {
                    Ok(64) => reports.advance_report(),
                    Err(UsbError::WouldBlock) => {}
                    _ => reports.on_link_lost(&mut arbiter, INGRESS),
                }
            }
        }
        #[cfg(all(feature = "fido", feature = "task"))]
        {
            if !current {
                reports.poll(&mut arbiter, INGRESS);
            }
            task::pump_fido(&mut fido_worker);
        }
        #[cfg(all(feature = "task", any(feature = "piv", feature = "openpgp")))]
        task::pump_card(&mut card_worker);
    }
}
