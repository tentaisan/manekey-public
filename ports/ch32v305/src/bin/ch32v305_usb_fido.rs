
#![no_std]
#![no_main]

use ch32_hal::{self as hal, bind_interrupts, peripherals};
use embassy_futures::join::join;
use embassy_usb::{
    Builder,
    class::hid::{Config as HidConfig, HidReaderWriter, State},
};
use manekey::ctaphid::descriptor::{CtaphidUsbDeviceInfo, REPORT_DESCRIPTOR};
#[cfg(feature = "usb-fido-mldsa-native")]
use manekey::transport::usb::embassy::{
    ExclusiveUsbIngress, run_exclusive_hid_ingress_loop as run_hid_ingress_loop,
};
#[cfg(not(feature = "usb-fido-mldsa-native"))]
use manekey::{
    frontend::ingress::IngressArbiter,
    transport::usb::embassy::{SharedUsbArbiter, UsbIngressFrontend, run_hid_ingress_loop},
};
use manekey_ch32v305::{fido, hardware_rng::RawRng, media::MediaFlash, uart::BufferedUart};
use panic_halt as _;
use static_cell::StaticCell;

const USB_PRODUCT: &str = "ManeKey CH32V305 USB experiment";
const CONTROL_CAPACITY: usize = 128;

const _: () = assert!(CONTROL_CAPACITY > 2 + USB_PRODUCT.len() * 2);




type Presence = fido::PhysicalPresence;

bind_interrupts!(struct Irqs {
    USBHS => hal::usbhs::InterruptHandler<peripherals::USBHS>;
    USBHS_WKUP => hal::usbhs::WakeupInterruptHandler<peripherals::USBHS>;
});


#[inline(never)]
fn initialize(
    flash: MediaFlash,
    rng: RawRng,
    presence: Presence,
) -> Result<
    &'static mut fido::Dispatcher<Presence>,
    manekey::ctaphid::managed_key_store::ManagedKeyError,
> {
    static DISPATCHER: StaticCell<
        Result<fido::Dispatcher<Presence>, manekey::ctaphid::managed_key_store::ManagedKeyError>,
    > = StaticCell::new();
    match DISPATCHER.init_with(|| fido::open_with_transports(flash, rng, presence, &[b"usb"])) {
        Ok(value) => Ok(value),
        Err(error) => Err(*error),
    }
}

#[cfg(feature = "usb-fido-mldsa-native")]
#[inline(never)]
fn initialize_app(
    dispatcher: &'static mut fido::Dispatcher<Presence>,
) -> &'static mut ExclusiveUsbIngress<&'static mut fido::Dispatcher<Presence>> {
    static APP: StaticCell<ExclusiveUsbIngress<&'static mut fido::Dispatcher<Presence>>> =
        StaticCell::new();
    APP.init_with(|| ExclusiveUsbIngress::new(dispatcher))
}

#[embassy_executor::main(entry = "qingke_rt::entry")]
async fn main(_spawner: embassy_executor::Spawner) {
    let p = manekey_ch32v305::usb_clock::initialize();
    #[cfg(feature = "fido-mldsa-native")]
    assert!(manekey_ch32v305::clock::init());
    let mut uart = BufferedUart::new(p.USART3, p.PB11, p.PB10).unwrap();
    let _ = uart.write(b"ManeKey CH32V305 experimental USB FIDO starting\r\n");



    let presence = fido::PhysicalPresence::new(p.PB12);
    let dispatcher = match initialize(MediaFlash::new(p.FLASH), RawRng::new(p.RNG), presence) {
        Ok(value) => value,
        Err(_) => {
            let _ = uart.write(b"ManeKey CH32V305 USB initialization stopped\r\n");
            loop {
                core::hint::spin_loop();
            }
        }
    };
    #[cfg(not(feature = "usb-fido-mldsa-native"))]
    let app = {
        static ARBITER: StaticCell<SharedUsbArbiter<&'static mut fido::Dispatcher<Presence>>> =
            StaticCell::new();
        let arbiter = ARBITER.init_with(|| {
            SharedUsbArbiter::new(core::cell::RefCell::new(IngressArbiter::new(dispatcher)))
        });
        static APP: StaticCell<UsbIngressFrontend<&'static mut fido::Dispatcher<Presence>>> =
            StaticCell::new();
        APP.init_with(|| UsbIngressFrontend::new(arbiter))
    };
    #[cfg(feature = "usb-fido-mldsa-native")]
    let app = initialize_app(dispatcher);
    #[cfg(not(feature = "usb-fido-mldsa-native"))]
    let mut endpoints =
        core::array::from_fn::<_, 4, _>(|_| hal::usb::EndpointDataBuffer512::default());
    #[cfg(feature = "usb-fido-mldsa-native")]
    let mut endpoints =
        core::array::from_fn::<_, 4, _>(|_| hal::usb::EndpointDataBuffer::<64>::default());
    let driver = hal::usbhs::Driver::new(p.USBHS, Irqs, p.PB7, p.PB6, &mut endpoints);

    <hal::interrupt::typelevel::USBHS_WKUP as hal::interrupt::typelevel::Interrupt>::disable();
    let driver = manekey_ch32v305::usb_driver::Driver::wrap(driver);
    let mut descriptor = [0; if cfg!(feature = "usb-fido-mldsa-native") {
        128
    } else {
        256
    }];
    let mut bos = [0; if cfg!(feature = "usb-fido-mldsa-native") {
        64
    } else {
        256
    }];
    let mut control = [0; CONTROL_CAPACITY];
    let mut state = State::new();
    let (mut usb, hid) =
        initialize_usb(driver, &mut descriptor, &mut bos, &mut control, &mut state);
    run_usb(&mut usb, hid, app, &mut uart).await;
}

#[inline(never)]
fn initialize_usb<'d>(
    driver: manekey_ch32v305::usb_driver::Driver<'d>,
    descriptor: &'d mut [u8],
    bos: &'d mut [u8],
    control: &'d mut [u8],
    state: &'d mut State<'d>,
) -> (
    embassy_usb::UsbDevice<'d, manekey_ch32v305::usb_driver::Driver<'d>>,
    HidReaderWriter<'d, manekey_ch32v305::usb_driver::Driver<'d>, 64, 64>,
) {
    let identity = CtaphidUsbDeviceInfo::new(USB_PRODUCT, "ch305-usb-test");
    let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
    config.manufacturer = Some(identity.manufacturer);
    config.product = Some(identity.product);
    config.serial_number = identity.serial_number;
    config.max_packet_size_0 = 64;
    config.max_power = 100;
    let mut builder = Builder::new(driver, config, descriptor, bos, &mut [], control);
    let hid = HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        state,
        HidConfig {
            hid_subclass: embassy_usb::class::hid::HidSubclass::No,
            hid_boot_protocol: embassy_usb::class::hid::HidBootProtocol::None,
            report_descriptor: REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: 5,
            max_packet_size: 64,
        },
    );
    (builder.build(), hid)
}

#[cfg(feature = "usb-fido-mldsa-native")]
type App = ExclusiveUsbIngress<&'static mut fido::Dispatcher<Presence>>;
#[cfg(not(feature = "usb-fido-mldsa-native"))]
type App = UsbIngressFrontend<&'static mut fido::Dispatcher<Presence>>;

async fn run_usb<'d>(
    usb: &mut embassy_usb::UsbDevice<'d, manekey_ch32v305::usb_driver::Driver<'d>>,
    hid: HidReaderWriter<'d, manekey_ch32v305::usb_driver::Driver<'d>, 64, 64>,
    app: &mut App,
    uart: &mut BufferedUart,
) {
    let _ = uart.write(b"ManeKey CH32V305 experimental USB FIDO ready\r\n");






    join(usb.run(), run_hid_ingress_loop(hid, app)).await;














































}
