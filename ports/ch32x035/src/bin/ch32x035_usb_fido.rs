
#![no_std]
#![no_main]
use ch32_hal as hal;
use core::cell::UnsafeCell;
#[cfg(not(any(feature = "fido-task", feature = "fido-pmp")))]
use manekey::frontend::{
    ctaphid::CtaphidReportFrontend,
    ingress::{IngressArbiter, IngressId, IngressKind},
};
#[cfg(not(any(feature = "fido-task", feature = "fido-pmp")))]
use manekey::transport::usb::polling_hid::PollingHid;
use manekey_ch32x035::{
    entropy::Source, fido, media::MediaFlash, usb::Bus, usb_layout::PacketMemory,
};
use panic_halt as _;


#[cfg(not(any(feature = "fido-task", feature = "fido-pmp")))]
use usb_device::{UsbError, bus::UsbBusAllocator, prelude::*};

#[cfg(feature = "fido-pmp")]
#[path = "ch32x035_usb_fido/pmp.rs"]
mod pmp;
#[cfg(feature = "fido-task")]
#[path = "ch32x035_usb_fido/task.rs"]
mod task;

struct Memory(UnsafeCell<PacketMemory>);

unsafe impl Sync for Memory {}
static MEMORY: Memory = Memory(UnsafeCell::new(PacketMemory::new()));




fn stopped() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(any(feature = "fido-task", feature = "fido-pmp"))]
type Dispatcher = fido::Dispatcher<MediaFlash, fido::PhysicalPresence, Source>;

#[cfg(any(feature = "fido-task", feature = "fido-pmp"))]
#[inline(never)]
fn init_dispatcher(
    media: MediaFlash,
    presence: fido::PhysicalPresence,
    source: Source,
) -> &'static mut Dispatcher {
    static DISPATCHER: static_cell::StaticCell<Dispatcher> = static_cell::StaticCell::new();

    DISPATCHER
        .init_with(|| fido::open(media, presence, source, false).unwrap_or_else(|_| stopped()))
}













#[qingke_rt::entry]
fn main() -> ! {
    let mut config = hal::Config::default();
    config.rcc = hal::rcc::Config::SYSCLK_FREQ_48MHZ_HSI;
    let p = hal::init(config);
    if !manekey_ch32x035::clock::init() {
        stopped();
    }



    let source = Source::new(p.PA4, p.PA5).unwrap_or_else(|_| stopped());



    let presence = fido::PhysicalPresence::new(p.PA0);
    #[cfg(not(any(feature = "fido-task", feature = "fido-pmp")))]
    let dispatcher =
        fido::open(MediaFlash::new(p.FLASH), presence, source, false).unwrap_or_else(|_| stopped());
    #[cfg(feature = "fido-task")]
    {
        let dispatcher = init_dispatcher(MediaFlash::new(p.FLASH), presence, source);
        let bus = Bus::new(p.USBFS, p.PC16, p.PC17, unsafe { &mut *MEMORY.0.get() })
            .unwrap_or_else(|| stopped());
        task::run(bus, dispatcher);
    }
    #[cfg(feature = "fido-pmp")]
    {
        let dispatcher = init_dispatcher(MediaFlash::new(p.FLASH), presence, source);
        let bus = Bus::new(p.USBFS, p.PC16, p.PC17, unsafe { &mut *MEMORY.0.get() })
            .unwrap_or_else(|| stopped());
        pmp::run(bus, dispatcher);
    }
    #[cfg(not(any(feature = "fido-task", feature = "fido-pmp")))]
    {
        let mut arbiter = IngressArbiter::new(dispatcher);
        let mut frontend = CtaphidReportFrontend::new();
        const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);
        let bus = Bus::new(p.USBFS, p.PC16, p.PC17, unsafe { &mut *MEMORY.0.get() })
            .unwrap_or_else(|| stopped());
        let allocator = UsbBusAllocator::new(bus);
        let mut hid = PollingHid::new(&allocator);





        let builder = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, 0x4014))
            .usb_rev(usb_device::device::UsbRev::Usb200)
            .self_powered(true);


        let mut device = builder
            .max_packet_size_0(64)
            .unwrap_or_else(|_| stopped())
            .build();
        device.set_self_powered(true);




        let mut configured = false;
        let mut last_poll = manekey_ch32x035::clock::ticks();
        loop {







            device.poll(&mut [&mut hid]);
            if hid.take_reset() {
                frontend.on_link_lost(&mut arbiter, INGRESS);
            }
            let current = device.state() == UsbDeviceState::Configured;
            if !current {
                if configured {
                    frontend.on_link_lost(&mut arbiter, INGRESS);
                }
                configured = false;
                continue;
            }
            configured = true;
            let mut report = [0; 64];
            match hid.read(&mut report) {
                Ok(64) => frontend.handle_report(&mut arbiter, INGRESS, report),
                Err(UsbError::WouldBlock) => {}
                _ => frontend.on_link_lost(&mut arbiter, INGRESS),
            }
            if manekey_ch32x035::clock::elapsed(last_poll)
                >= 100 * manekey_ch32x035::clock::TICKS_PER_MILLISECOND
            {
                last_poll = manekey_ch32x035::clock::ticks();
                frontend.poll(&mut arbiter, INGRESS);
            }
            if let Some(report) = frontend.current_report() {
                match hid.write(report) {
                    Ok(64) => frontend.advance_report(),
                    Err(UsbError::WouldBlock) => {}
                    _ => frontend.on_link_lost(&mut arbiter, INGRESS),
                }
            }
        }
    }
}
