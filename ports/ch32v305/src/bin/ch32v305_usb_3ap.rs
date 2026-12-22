
#![no_std]
#![no_main]

#[cfg(any(
    feature = "fido-mldsa-native",
    any()                     ,
    any()                 ,
    any()
))]
compile_error!("the 3AP runtime requires ES256, physical UP and existing media");

extern crate alloc;
use ch32_hal::{self as hal, bind_interrupts, peripherals};
use manekey::storage_region::FixedPageRegion;
use manekey_ch32v305::{
    fido::RngEntropy, hardware_rng::RawRng, media::MediaFlash, uart::BootLog as Uart,
    usb_driver::Driver as Usb,
};
use manekey_platform_support::object_media::{applications, binding::Binding, profiles};
use panic_halt as _;

#[cfg(feature = "usb-3ap-pmp")]
#[path = "ch32v305_usb_3ap/pmp.rs"]
mod pmp;
#[path = "ch32v305_usb_3ap/runtime.rs"]
mod runtime;

#[cfg(all(feature = "usb-3ap-pmp", feature = "usb-3ap-task"))]
compile_error!("Task and PMP are separate 3AP images");

bind_interrupts!(struct Irqs {
    USBHS => hal::usbhs::InterruptHandler<peripherals::USBHS>;
    USBHS_WKUP => hal::usbhs::WakeupInterruptHandler<peripherals::USBHS>;
});

#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();


const HEAP_SIZE: usize = 6 * 1024;
static mut HEAP_BYTES: [core::mem::MaybeUninit<u8>; HEAP_SIZE] =
    [core::mem::MaybeUninit::uninit(); HEAP_SIZE];

#[derive(Clone, Copy)]
struct Clock;
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
type PivMedia = MediaFlash<{ manekey_ch32v305::media_layout::PIV_BASE }, 4096>;
type PgpMedia = MediaFlash<{ manekey_ch32v305::media_layout::OPENPGP_BASE }, 4096>;
const BANK: usize = 1024;
const OBJECTS: usize = 896;
fn binding(profile: profiles::Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, 1024, 2),
        FixedPageRegion::new(2048, BANK, 2),
    ))
}

type Shared = manekey::crypto_service::entropy::SharedDrbg<RngEntropy>;

#[qingke_rt::entry]
fn boot() -> ! {



    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES) as usize, HEAP_SIZE) };
    let p = manekey_ch32v305::usb_clock::initialize();
    let mut uart = Uart::new(p.USART3, p.PB10).unwrap();


    static ENTROPY: static_cell::StaticCell<
        Result<Shared, manekey::crypto_service::entropy::EntropyError>,
    > = static_cell::StaticCell::new();
    let entropy: &'static Shared =
        match ENTROPY.init_with(|| Shared::new(RngEntropy::new(RawRng::new(p.RNG)))) {
            Ok(value) => value,
            Err(_) => {
                let _ = uart.write(b"CH32V305 3AP RNG unavailable\r\n");
                loop {
                    core::hint::spin_loop();
                }
            }
        };
    let (fido, piv, pgp) = manekey_ch32v305::media::split_media(p.FLASH);
    let cards = runtime::open_card_handler(piv, pgp, entropy);


    let presence = manekey_ch32v305::fido::PhysicalPresence::new(p.PB12);
    let Some(dispatcher) = runtime::open_dispatcher(fido, presence, entropy) else {
        let _ = uart.write(b"CH32V305 existing FIDO unavailable\r\n");
        loop {
            core::hint::spin_loop();
        }
    };
    let _ = uart.write(b"CH32V305 existing FIDO opened before executor\r\n");


    #[cfg(feature = "usb-3ap-pmp")]
    {
        pmp::run(p.USBHS, p.PB6, p.PB7, cards, dispatcher, uart)
    }
    #[cfg(not(feature = "usb-3ap-pmp"))]
    {
        static EXEC: static_cell::StaticCell<embassy_executor::Executor> =
            static_cell::StaticCell::new();
        EXEC.init_with(embassy_executor::Executor::new)
            .run(move |spawner| {
                #[cfg(feature = "usb-3ap-task")]
                {
                    let card_ready = cards.is_ready();
                    spawner.spawn(runtime::task::worker(cards, dispatcher).unwrap());
                    spawner.spawn(run(p.USBHS, p.PB6, p.PB7, card_ready, uart).unwrap());
                }
                #[cfg(not(feature = "usb-3ap-task"))]
                spawner.spawn(run(p.USBHS, p.PB6, p.PB7, cards, dispatcher, uart).unwrap());
            })
    }
}

#[cfg(not(feature = "usb-3ap-pmp"))]
#[embassy_executor::task]
async fn run(
    usbhs: hal::Peri<'static, peripherals::USBHS>,
    dm: hal::Peri<'static, peripherals::PB6>,
    dp: hal::Peri<'static, peripherals::PB7>,
    #[cfg(feature = "usb-3ap-task")] card_ready: bool,
    #[cfg(not(feature = "usb-3ap-task"))] cards: &'static mut runtime::Cards,
    #[cfg(not(feature = "usb-3ap-task"))]
    dispatcher: &'static mut manekey_ch32v305::fido::Dispatcher<
        manekey_ch32v305::fido::PhysicalPresence,
        &'static Shared,
    >,
    mut uart: Uart,
) {
    let mut config = embassy_usb::Config::new(0xcafe, 0x401e);
    let product = "CH32V305 3AP ES256";
    config.serial_number = Some("ch305-3ap-es256");
    config.manufacturer = Some("ManeKey");
    config.product = Some(product);
    config.max_packet_size_0 = 64;
    config.device_class = 0;
    config.device_sub_class = 0;
    config.device_protocol = 0;
    config.composite_with_iads = false;

    #[unsafe(link_section = ".bss.usb_dma")]
    static ENDPOINTS: static_cell::StaticCell<[hal::usb::EndpointDataBuffer512; 5]> =
        static_cell::StaticCell::new();
    let endpoints = ENDPOINTS.init_with(|| core::array::from_fn(|_| Default::default()));
    let dma_base = endpoints.as_ptr() as usize;
    let dma_len = core::mem::size_of_val(endpoints);
    let driver = hal::usbhs::Driver::new(usbhs, Irqs, dp, dm, endpoints);
    <hal::interrupt::typelevel::USBHS_WKUP as hal::interrupt::typelevel::Interrupt>::disable();
    let mut descriptors = [0; 256];
    let mut bos = [0; 32];
    let mut control = [0; 256];
    let mut state = manekey::transport::usb::embassy::CcidUsbState::new();
    let mut fido_state = embassy_usb::class::hid::State::new();
    let mut builder = embassy_usb::Builder::new(
        Usb::wrap(driver),
        config,
        &mut descriptors,
        &mut bos,
        &mut [],
        &mut control,
    );
    let hid = embassy_usb::class::hid::HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        &mut fido_state,
        embassy_usb::class::hid::Config {
            hid_subclass: embassy_usb::class::hid::HidSubclass::No,
            hid_boot_protocol: embassy_usb::class::hid::HidBootProtocol::None,
            report_descriptor: manekey::ctaphid::descriptor::REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: 5,
            max_packet_size: 64,
        },
    );
    let ccid = runtime::add_interface(&mut builder, &mut state);
    let mut usb = builder.build();

    let regs = unsafe { hal::pac::usbhs::Usbd::from_ptr(hal::pac::USBHS.as_ptr()) };
    if manekey_ch32v305::usb_policy::control_dma_address(
        regs.ep0_dma().read(),
        dma_base as u32,
        dma_len as u32,
    ) != Some((dma_base + 4 * 512) as u32)
    {
        let _ = uart.write(b"CH32V305 EP0 DMA address mismatch\r\n");
        return;
    }
    let _ = uart.write(b"CH32V305 3AP ES256 EP0 DMA verified\r\n");
    #[cfg(feature = "usb-3ap-task")]
    runtime::run(&mut usb, ccid, hid, card_ready, &mut uart).await;
    #[cfg(not(feature = "usb-3ap-task"))]
    runtime::run(&mut usb, ccid, hid, cards, dispatcher, &mut uart).await;
}
