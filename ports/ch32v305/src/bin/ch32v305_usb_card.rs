#![no_std]
#![no_main]

use ch32_hal::{self as hal, bind_interrupts, peripherals};
use embassy_futures::join::join;
use manekey::{crypto_service::entropy::SharedDrbg, storage_region::FixedPageRegion};
use manekey_ch32v305::{
    fido::RngEntropy, hardware_rng::RawRng, media_layout::CARD_MEDIA_SIZE,
    uart::BufferedUart as Uart, usb_driver::Driver as Usb,
};
use manekey_platform_support::object_media::{applications, binding::Binding, profiles};
use panic_halt as _;

#[path = "ch32v305_usb_card/setup.rs"]
mod setup;

bind_interrupts!(struct Irqs {
    USBHS => hal::usbhs::InterruptHandler<peripherals::USBHS>;
    USBHS_WKUP => hal::usbhs::WakeupInterruptHandler<peripherals::USBHS>;
});

#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
const HEAP_SIZE: usize = 7 * 1024;
static mut HEAP_BYTES: [core::mem::MaybeUninit<u8>; HEAP_SIZE] =
    [core::mem::MaybeUninit::uninit(); HEAP_SIZE];

#[derive(Clone, Copy)]
struct Clock;
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
const BANK: usize = 1024;
const OBJECTS: usize = 896;
const _: () = assert!(4 * BANK == CARD_MEDIA_SIZE);
fn binding(profile: profiles::Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, 1024, 2),
        FixedPageRegion::new(2048, BANK, 2),
    ))
}

#[embassy_executor::main(entry = "qingke_rt::entry")]
async fn main(_spawner: embassy_executor::Spawner) {
    // SAFETY: The executor starts this firmware once and the arena is private.
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES) as usize, HEAP_SIZE) };
    let p = manekey_ch32v305::usb_clock::initialize();
    let mut uart = Uart::new(p.USART3, p.PB11, p.PB10).unwrap();
    let Ok(entropy) = SharedDrbg::new(RngEntropy::new(RawRng::new(p.RNG))) else {
        let _ = uart.write(b"CH32V305 card RNG unavailable\r\n");
        return;
    };
    let mut config = embassy_usb::Config::new(0xcafe, 0x4016);
    config.manufacturer = Some("ManeKey");
    config.product = Some("CH32V305 Paired Card Setup");
    config.max_packet_size_0 = 64;
    config.device_class = 0;
    config.device_sub_class = 0;
    config.device_protocol = 0;
    config.composite_with_iads = false;
    let mut endpoints =
        core::array::from_fn::<_, 4, _>(|_| hal::usb::EndpointDataBuffer512::default());
    let driver = hal::usbhs::Driver::new(p.USBHS, Irqs, p.PB7, p.PB6, &mut endpoints);
    <hal::interrupt::typelevel::USBHS_WKUP as hal::interrupt::typelevel::Interrupt>::disable();
    let mut descriptors = [0; 128];
    let mut bos = [0; 32];
    let mut control = [0; 256];
    let mut handler = setup::handler();
    let mut builder = embassy_usb::Builder::new(
        Usb::wrap(driver),
        config,
        &mut descriptors,
        &mut bos,
        &mut [],
        &mut control,
    );
    let presence = manekey_ch32v305::fido::PhysicalPresence::new(p.PB12);
    setup::add_interface(&mut builder, &mut handler);
    let mut usb = builder.build();
    let _ = uart.write(b"CH32V305 card setup ready\r\n");
    let media = setup::Media::new(p.FLASH);
    join(usb.run(), setup::run(media, &entropy, presence, &mut uart)).await;
}
