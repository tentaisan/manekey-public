
#![no_std]
#![no_main]

use ch32_hal as hal;
use core::{cell::UnsafeCell, mem::MaybeUninit};
#[cfg(not(feature = "card-compact"))]
use manekey::crypto_service::entropy::HmacDrbgEntropy;
use manekey::storage_region::FixedPageRegion;
#[cfg(all(not(feature = "card-setup"), not(feature = "card-pmp")))]
use manekey::transport::usb::ccid_polling_session::Session;
#[cfg(not(feature = "card-setup"))]
use manekey::{frontend::ccid::CCID_HEADER_LEN, transport::usb::polling_ccid::PollingCcid};
use manekey_ch32x035::{
    clock, entropy::Source, media::MediaFlash, usb::Bus, usb_layout::PacketMemory,
};
#[cfg(not(feature = "card-setup"))]
use manekey_platform_support::composition;
use manekey_platform_support::object_media::{applications, binding::Binding, profiles};
use panic_halt as _;
#[cfg(feature = "card-setup")]
use usb_device::device::StringDescriptors;
use usb_device::{bus::UsbBusAllocator, prelude::*};

#[cfg(feature = "card-compact")]
#[path = "ch32x035_usb_card/compact_entropy.rs"]
mod compact_entropy;
#[cfg(feature = "card-setup")]
#[path = "ch32x035_usb_card/setup.rs"]
mod setup;
#[cfg(feature = "card-task")]
#[path = "ch32x035_usb_card/task.rs"]
mod task;
#[cfg(any(feature = "card-task", feature = "card-pmp"))]
extern crate alloc;
#[cfg(feature = "card-pmp")]
#[path = "ch32x035_usb_card/pmp.rs"]
mod pmp;

#[cfg(not(feature = "card-setup"))]
const APDU: usize = 384;
#[cfg(not(feature = "card-setup"))]
const MESSAGE: usize = APDU + 2 + CCID_HEADER_LEN;
const ROOT_PAGE: usize = manekey::application::pages::FLASH_SECTOR_SIZE;
const BANK: usize = ROOT_PAGE;
const OBJECTS: usize = if BANK == 512 { 448 } else { 896 };
const HEAP_SIZE: usize = 5 * 1024;

#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
static mut HEAP_BYTES: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];

struct Memory(UnsafeCell<PacketMemory>);

unsafe impl Sync for Memory {}
static MEMORY: Memory = Memory(UnsafeCell::new(PacketMemory::new()));

#[cfg(feature = "card-piv")]
const PROFILE: profiles::Profile = profiles::PIV;
#[cfg(feature = "card-openpgp")]
const PROFILE: profiles::Profile = profiles::OPENPGP;
#[cfg(all(feature = "card-piv", not(feature = "card-setup")))]
const USB_PID: u16 = 0x4012;
#[cfg(all(feature = "card-openpgp", not(feature = "card-setup")))]
const USB_PID: u16 = 0x401c;
#[cfg(all(feature = "card-piv", feature = "card-setup"))]
const USB_PID: u16 = 0x4016;
#[cfg(all(feature = "card-openpgp", feature = "card-setup"))]
const USB_PID: u16 = 0x401a;
#[cfg(all(feature = "card-piv", feature = "card-setup"))]
const PRODUCT: &str = "CH32X035 PIV Setup";
#[cfg(all(feature = "card-openpgp", feature = "card-setup"))]
const PRODUCT: &str = "CH32X035 OpenPGP Setup";

#[cfg(any(feature = "card-piv", feature = "card-setup"))]
#[derive(Clone, Copy)]
struct Clock;

#[cfg(any(feature = "card-piv", feature = "card-setup"))]
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        clock::milliseconds()
    }
}

#[qingke_rt::entry]
fn main() -> ! {

    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES) as usize, HEAP_SIZE) };
    let mut config = hal::Config::default();
    config.rcc = hal::rcc::Config::SYSCLK_FREQ_48MHZ_HSI;
    let p = hal::init(config);
    assert!(clock::init());
    let source = Source::new(p.PA4, p.PA5).unwrap();
    #[cfg(feature = "card-compact")]
    let entropy = compact_entropy::install(source);
    #[cfg(not(feature = "card-compact"))]
    let entropy = HmacDrbgEntropy::new(source).unwrap();
    let media = MediaFlash::new(p.FLASH);
    let binding = Binding::<BANK, OBJECTS>::new(PROFILE.layout(
        FixedPageRegion::new(0, ROOT_PAGE, 2),
        FixedPageRegion::new(2 * ROOT_PAGE, BANK, 2),
    ));

    #[cfg(feature = "card-setup")]
    let presence = manekey_ch32x035::PhysicalPresence::new(p.PA0);

    #[cfg(all(feature = "card-piv", not(feature = "card-setup")))]
    let parts = applications::open_piv(
        media,
        binding,
        entropy,
        Clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )
    .map(composition::boxed_piv_parts::<_, APDU, APDU>)
    .unwrap();
    #[cfg(all(feature = "card-openpgp", not(feature = "card-setup")))]
    let parts = applications::open_existing_openpgp_ecc(media, binding, entropy)
        .map(composition::boxed_openpgp_parts::<_, APDU, APDU>)
        .unwrap();
    let bus = Bus::new(p.USBFS, p.PC16, p.PC17, unsafe { &mut *MEMORY.0.get() }).unwrap();
    #[cfg(feature = "card-task")]
    task::run(bus, parts);
    #[cfg(feature = "card-pmp")]
    pmp::run(bus, parts);
    #[cfg(not(any(feature = "card-task", feature = "card-pmp")))]
    {
        let allocator = UsbBusAllocator::new(bus);
        #[cfg(feature = "card-setup")]
        let mut maintenance = setup::handler();
        #[cfg(not(feature = "card-setup"))]
        let mut ccid = PollingCcid::new(&allocator, MESSAGE as u32);
        let builder = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, USB_PID))
            .usb_rev(usb_device::device::UsbRev::Usb200)
            .self_powered(true);
        #[cfg(feature = "card-setup")]
        let strings = [StringDescriptors::default()
            .manufacturer("ManeKey")
            .product(PRODUCT)];
        #[cfg(feature = "card-setup")]
        let builder = builder.strings(&strings).unwrap();
        let mut usb = builder.max_packet_size_0(64).unwrap().build();
        usb.set_self_powered(true);
        #[cfg(feature = "card-setup")]
        setup::run(usb, &mut maintenance, presence, media, binding, entropy);
        #[cfg(not(feature = "card-setup"))]
        let mut session = Session::<_, MESSAGE>::new(parts.into_direct());
        #[cfg(not(feature = "card-setup"))]
        let mut last_poll = clock::ticks();
        #[cfg(not(feature = "card-setup"))]
        loop {
            usb.poll(&mut [&mut ccid]);
            let configured = usb.state() == UsbDeviceState::Configured;
            if ccid.service(&mut session, &mut (), configured).is_err() {
                session.disconnect(&mut ());
            }
            if configured
                && session.pending_packet().is_none()
                && clock::elapsed(last_poll) >= 5 * clock::TICKS_PER_MILLISECOND
            {
                last_poll = clock::ticks();
                let _ = session.poll(&mut ());
            }
        }
    }
}
