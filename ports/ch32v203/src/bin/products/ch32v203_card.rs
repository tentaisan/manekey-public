
#![no_std]
#![no_main]

#[cfg(any(
    all(feature = "card-piv", feature = "card-openpgp"),
    not(any(feature = "card-piv", feature = "card-openpgp"))
))]
compile_error!("select exactly one card application");
#[cfg(any(feature = "client-pin-flash", any()                                  ))]
compile_error!("card images exclude FIDO storage and deterministic entropy");
#[cfg(all(feature = "card-setup", feature = "card-task"))]
compile_error!("the existing-media Task and provisioning images are separate");

use ch32_hal::{self as hal, bind_interrupts, peripherals, rcc, usart};
use embassy_futures::join::join;
use manekey_ch32v203::{
    entropy::{self, SelectedEntropy},
    storage::card::*,
};
use manekey_platform_support::object_media::{applications, profiles};
use panic_halt as _;

#[cfg(not(feature = "card-setup"))]
#[path = "ch32v203_card/runtime.rs"]
mod runtime;
#[cfg(feature = "card-setup")]
#[path = "ch32v203_card/setup.rs"]
mod setup;

bind_interrupts!(struct Irqs { USB_LP_CAN1_RX0 => hal::usbd::InterruptHandler<peripherals::USBD>; });
type Usb<'a> = hal::usbd::Driver<'a, peripherals::USBD>;
type Uart = usart::Uart<'static, peripherals::USART1, hal::mode::Blocking>;

#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();

// The wrapped snapshot is opened through its owned-buffer path so that this
// arena leaves room for the card constructors and IRQ frames on 20 KiB SRAM.
const HEAP_SIZE: usize = 5 * 1024;
static mut HEAP_BYTES: [core::mem::MaybeUninit<u8>; HEAP_SIZE] =
    [core::mem::MaybeUninit::uninit(); HEAP_SIZE];

#[cfg(any(feature = "card-piv", feature = "card-setup"))]
#[derive(Clone, Copy)]
struct Clock;
#[cfg(any(feature = "card-piv", feature = "card-setup"))]
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}

#[cfg(feature = "card-piv")]
type Media = CardFlash<PIV_BASE>;
#[cfg(feature = "card-openpgp")]
type Media = CardFlash<OPENPGP_BASE>;
#[cfg(feature = "card-piv")]
const PROFILE: profiles::Profile = profiles::PIV;
#[cfg(feature = "card-openpgp")]
const PROFILE: profiles::Profile = profiles::OPENPGP;

#[cfg(all(feature = "card-piv", not(feature = "card-setup")))]
const PID: u16 = 0x4012;
#[cfg(all(feature = "card-openpgp", not(feature = "card-setup")))]
const PID: u16 = 0x401c;
#[cfg(all(feature = "card-piv", feature = "card-setup"))]
const PID: u16 = 0x4016;
#[cfg(all(feature = "card-openpgp", feature = "card-setup"))]
const PID: u16 = 0x401a;

#[embassy_executor::main(entry = "qingke_rt::entry")]
async fn main(_spawner: embassy_executor::Spawner) {
    // Safety: initialized once, before any use of alloc. The buffer remains private.
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES) as usize, HEAP_SIZE) };
    let mut rcc = rcc::Config::SYSCLK_FREQ_96MHZ_HSI;
    rcc.apb1_pre = rcc::APBPrescaler::DIV8;
    rcc.apb2_pre = rcc::APBPrescaler::DIV8;
    let p = hal::init(hal::Config {
        rcc,
        ..Default::default()
    });
    let mut uart = Uart::new_blocking(p.USART1, p.PA10, p.PA9, Default::default()).unwrap();
    let _ = uart.blocking_write(b"CH32V203 card boot\r\n");
    let _adc = match entropy::initialize_card(p.ADC1).await {
        Ok(adc) => adc,
        Err(_) => {
            let _ = uart.blocking_write(b"CH32V203 card ADC unavailable\r\n");
            core::future::pending::<()>().await;
            return;
        }
    };
    let _up = hal::gpio::Input::new(p.PA0, hal::gpio::Pull::Up);
    let mut config = embassy_usb::Config::new(0xcafe, PID);
    config.manufacturer = Some("ManeKey");
    config.product = Some(
        match (cfg!(feature = "card-piv"), cfg!(feature = "card-setup")) {
            (true, true) => "CH32V203 PIV Setup",
            (true, false) => "CH32V203 PIV",
            (false, true) => "CH32V203 OpenPGP Setup",
            (false, false) => "CH32V203 OpenPGP",
        },
    );
    config.max_packet_size_0 = 64;
    config.device_class = 0;
    config.device_sub_class = 0;
    config.device_protocol = 0;
    config.composite_with_iads = false;
    let mut descriptors = [0; 128];
    let mut bos = [0; 32];
    let mut control = [0; 256];
    #[cfg(feature = "card-setup")]
    let mut handler = setup::handler();
    #[cfg(not(feature = "card-setup"))]
    let mut state = manekey::transport::usb::embassy::CcidUsbState::new();
    let mut builder = embassy_usb::Builder::new(
        Usb::new(p.USBD, Irqs, p.PA12, p.PA11),
        config,
        &mut descriptors,
        &mut bos,
        &mut [],
        &mut control,
    );
    #[cfg(feature = "card-setup")]
    {
        setup::add_interface(&mut builder, &mut handler);
        let mut device = builder.build();
        let _ = uart.blocking_write(b"CH32V203 card setup ready\r\n");
        join(device.run(), setup::run(&mut uart)).await;
    }
    #[cfg(not(feature = "card-setup"))]
    {
        let ccid = runtime::add_interface(&mut builder, &mut state);
        let mut device = builder.build();
        #[cfg(feature = "card-task")]
        _spawner.spawn(runtime::card_worker().unwrap());
        join(device.run(), runtime::run(ccid, &mut uart)).await;
    }
}
