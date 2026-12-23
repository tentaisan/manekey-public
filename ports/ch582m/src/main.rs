#![no_std]
#![no_main]

#[cfg(feature = "ble")]
extern crate alloc;

#[cfg(all(feature = "ble", feature = "card-setup"))]
compile_error!("Use the separate USB provisioning image before the USB/BLE runtime");
#[cfg(all(feature = "pmp", feature = "task"))]
compile_error!("Select one CH582M boundary");

#[cfg(feature = "ble")]
mod ble;
#[cfg(feature = "ble")]
mod ble_security;
mod boot;


mod entropy;
mod fido;
mod media;
#[cfg(feature = "pmp")]
mod pmp;
#[cfg(any(feature = "task", feature = "pmp"))]
mod pmp_abi;
#[cfg(feature = "card-setup")]
mod setup;
#[cfg(feature = "task")]
mod task;
mod usb;

use boot::{Clock, Presence, stopped};
use manekey::crypto_service::entropy::SharedDrbg;
use manekey::storage_region::FixedPageRegion;
use manekey_platform_support::object_media::{binding::Binding, profiles};
use qingke as _;
#[cfg(all(feature = "ble", not(feature = "pmp")))]
use static_cell::ConstStaticCell;
use static_cell::StaticCell;
use usb_device::{bus::UsbBusAllocator, prelude::*};

type Entropy = SharedDrbg<entropy::Adc>;
const BANK: usize = 1024;
const OBJECTS: usize = 896;
#[cfg(not(feature = "card-setup"))]
const APDU: usize = 384;
#[cfg(not(any(feature = "card-setup", feature = "pmp")))]
const MESSAGE: usize = APDU + 10;
#[cfg(feature = "ble")]
type Piv = manekey_platform_support::object_media::applications::Piv<
    media::Piv,
    &'static Entropy,
    Clock,
    manekey::crypto_service::rsa::NoRsa,
    BANK,
    OBJECTS,
>;
#[cfg(feature = "ble")]
type Pgp = manekey_platform_support::object_media::applications::OpenPgpEcc<
    media::OpenPgp,
    &'static Entropy,
    BANK,
    OBJECTS,
>;
#[cfg(feature = "ble")]
type CardRouter = manekey_platform_support::composite::Router<
    Piv,
    Pgp,
    manekey_platform_support::composite::NoObserver,
    APDU,
    APDU,
>;
#[cfg(feature = "ble")]
type CardApplications = manekey_platform_support::composite::Applications<Piv, Pgp>;
#[cfg(all(feature = "ble", not(feature = "task")))]
type Cards = manekey::boundary::direct_apdu::DirectApdu<CardRouter, CardApplications>;

fn binding(profile: profiles::Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, 1024, 2),
        FixedPageRegion::new(2048, BANK, 2),
    ))
}

#[cfg(not(feature = "ble"))]
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(feature = "ble")]
#[global_allocator]
static HEAP: ble::MeasuredHeap = ble::MeasuredHeap::new();
#[cfg(not(feature = "ble"))]
const HEAP_SIZE: usize = 8 * 1024;
#[cfg(all(feature = "ble", not(feature = "pmp")))]
const HEAP_SIZE: usize = 6656;
#[cfg(feature = "pmp")]


const HEAP_SIZE: usize = 5632;
static mut HEAP_BYTES: [core::mem::MaybeUninit<u8>; HEAP_SIZE] =
    [core::mem::MaybeUninit::uninit(); HEAP_SIZE];

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    stopped(b"CH582M panic\r\n")
}

#[unsafe(no_mangle)]
extern "C" fn boot_main() -> ! {
    boot::initialize();
    boot::uart(b"CH582M start\r\n");
    if boot::read16(boot::SYS + 8) & 0xff != 0x48 {
        stopped(b"CH582M PLL configuration failed\r\n");
    }

    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES) as usize, HEAP_SIZE) };
    static ENTROPY: StaticCell<Entropy> = StaticCell::new();
    let entropy: &'static Entropy = ENTROPY.init_with(|| {
        Entropy::new(entropy::Adc::initialize())
            .unwrap_or_else(|_| stopped(b"CH582M ADC health rejected\r\n"))
    });
    boot::uart(b"CH582M ADC health accepted\r\n");


    let (fido, piv, pgp) = media::applications();
    #[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
    let (dispatcher, session) = open_runtime(fido, piv, pgp, entropy);
    #[cfg(feature = "task")]
    let owners = task::open(fido, piv, pgp, entropy);
    #[cfg(feature = "pmp")]
    let owners = pmp::open(fido, piv, pgp, entropy);
    static PACKETS: StaticCell<usb::PacketMemory> = StaticCell::new();
    let bus = UsbBusAllocator::new(
        usb::Bus::new(PACKETS.init_with(usb::PacketMemory::new))
            .unwrap_or_else(|| stopped(b"CH582M USB DMA bounds\r\n")),
    );
    #[cfg(feature = "card-setup")]
    setup::run(&bus, entropy, fido, piv, pgp);
    #[cfg(feature = "pmp")]
    pmp::run(&bus, owners, entropy);
    #[cfg(not(any(feature = "card-setup", feature = "pmp")))]
    runtime(
        &bus,
        #[cfg(not(feature = "ble"))]
        entropy,
        #[cfg(not(feature = "ble"))]
        fido,
        #[cfg(not(feature = "ble"))]
        piv,
        #[cfg(not(feature = "ble"))]
        pgp,
        #[cfg(all(feature = "ble", not(feature = "task")))]
        (dispatcher, session, entropy),
        #[cfg(feature = "task")]
        (owners, entropy),
    );
}

fn usb_device<'a>(
    bus: &'a UsbBusAllocator<usb::Bus>,
    pid: u16,
    strings: &[StringDescriptors<'a>],
) -> UsbDeviceBuilder<'a, usb::Bus> {
    UsbDeviceBuilder::new(bus, UsbVidPid(0xcafe, pid))
        .strings(strings)
        .and_then(|builder| builder.max_packet_size_0(64))
        .unwrap_or_else(|_| stopped(b"CH582M USB descriptor failed\r\n"))
}

#[cfg(not(any(feature = "card-setup", feature = "pmp")))]
#[inline(never)]
fn runtime(
    bus: &UsbBusAllocator<usb::Bus>,
    #[cfg(not(feature = "ble"))] entropy: &'static Entropy,
    #[cfg(not(feature = "ble"))] fido: media::Fido,
    #[cfg(not(feature = "ble"))] piv: media::Piv,
    #[cfg(not(feature = "ble"))] pgp: media::OpenPgp,
    #[cfg(all(feature = "ble", not(feature = "task")))] (dispatcher, session, entropy): (
        &'static mut FidoDispatcher,
        &'static mut CardSession,
        &'static Entropy,
    ),
    #[cfg(feature = "task")] ((session, owners), entropy): (
        (task::CardSession, task::Owners),
        &'static Entropy,
    ),
) -> ! {
    #[cfg(not(feature = "task"))]
    use manekey::frontend::ingress::IngressArbiter;
    use manekey::transport::usb::{polling_ccid::PollingCcid, polling_hid::PollingHid};

    #[cfg(not(feature = "ble"))]
    let dispatcher = open_fido(fido, entropy);
    #[cfg(not(feature = "ble"))]
    let mut session =
        manekey::transport::usb::ccid_polling_session::Session::new(open_cards(piv, pgp, entropy));
    #[cfg(not(feature = "task"))]
    let mut arbiter = IngressArbiter::new(dispatcher);
    #[cfg(feature = "task")]
    let session = session;
    #[cfg(feature = "task")]
    let mut owners = owners;
    #[cfg(feature = "task")]
    let arbiter = task::fido_frontend();
    let mut hid = PollingHid::new(bus);
    let mut ccid = PollingCcid::new(bus, MESSAGE as u32);
    let mut device = build_runtime_usb(bus);
    boot::uart(b"CH582M runtime USB ready\r\n");
    polling_loop(
        &mut device,
        &mut hid,
        &mut ccid,
        #[cfg(not(feature = "ble"))]
        &mut session,
        #[cfg(feature = "ble")]
        session,
        #[cfg(not(feature = "task"))]
        &mut arbiter,
        #[cfg(feature = "task")]
        arbiter,
        #[cfg(feature = "ble")]
        entropy,
        #[cfg(feature = "task")]
        &mut owners,
    );
}

#[cfg(not(feature = "card-setup"))]

#[cfg_attr(feature = "ble", inline(never))]
fn build_runtime_usb(bus: &UsbBusAllocator<usb::Bus>) -> UsbDevice<'_, usb::Bus> {
    let strings = [StringDescriptors::default()
        .manufacturer("ManeKey")
        .product("CH582M 3AP ES256")
        .serial_number("ch582m-3ap-es256")];
    usb_device(bus, 0x4040, &strings).build()
}

#[cfg(not(any(feature = "card-setup", feature = "ble")))]
fn open_cards(
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> impl manekey::frontend::apdu::ApduHandler<()> {
    use manekey::crypto_service::rsa::NoRsa;
    use manekey_platform_support::{
        composite::{NoObserver, direct},
        object_media::applications,
    };
    let piv = applications::open_piv(piv, binding(profiles::PIV), entropy, Clock, NoRsa, false)
        .unwrap_or_else(|_| stopped(b"CH582M PIV media unavailable\r\n"));
    let pgp = applications::open_existing_openpgp_ecc(pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| stopped(b"CH582M OpenPGP media unavailable\r\n"));
    direct::<_, _, NoObserver, APDU, APDU>(piv, pgp)
}

#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
type CardSession = manekey::transport::usb::ccid_polling_session::Session<Cards, MESSAGE>;
#[cfg(feature = "ble")]
type FidoDispatcher = fido::Dispatcher<Presence, &'static Entropy>;

#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
#[inline(never)]
fn open_runtime(
    fido: media::Fido,
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> (&'static mut FidoDispatcher, &'static mut CardSession) {

    let card_slot = allocate_card_session();
    let dispatcher = open_fido(fido, entropy);


    let cards = open_card_session(card_slot, piv, pgp, entropy);


    (dispatcher, cards)
}
#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
type CardSessionSlot = alloc::boxed::Box<core::mem::MaybeUninit<CardSession>>;

#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
#[inline(never)]
fn allocate_card_session() -> CardSessionSlot {


    use alloc::{
        alloc::{Layout, alloc},
        boxed::Box,
    };
    let raw = unsafe { alloc(Layout::new::<CardSession>()) }
        .cast::<core::mem::MaybeUninit<CardSession>>();
    if raw.is_null() {
        stopped(b"CH582M CCID heap unavailable\r\n");
    }
    unsafe { Box::from_raw(raw) }
}

#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
#[inline(never)]
fn open_card_session(
    slot: CardSessionSlot,
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> &'static mut CardSession {
    use manekey::crypto_service::rsa::NoRsa;
    use manekey_platform_support::object_media::applications;

    let piv = applications::open_piv(piv, binding(profiles::PIV), entropy, Clock, NoRsa, false)
        .unwrap_or_else(|_| stopped(b"CH582M PIV media unavailable\r\n"));
    let pgp = applications::open_existing_openpgp_ecc(pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| stopped(b"CH582M OpenPGP media unavailable\r\n"));
    initialize_card_session(slot, piv, pgp)
}

#[cfg(all(feature = "ble", not(any(feature = "task", feature = "pmp"))))]
#[inline(never)]
fn initialize_card_session(
    mut slot: CardSessionSlot,
    piv: alloc::boxed::Box<Piv>,
    pgp: alloc::boxed::Box<Pgp>,
) -> &'static mut CardSession {
    use manekey::{
        boundary::direct_apdu::DirectApdu, transport::usb::ccid_polling_session::Session,
    };
    use manekey_platform_support::composite::{Applications, init_router};


    use alloc::boxed::Box;
    Session::initialize_in_place(&mut slot, |destination| {
        DirectApdu::init_handler_in_place(destination, init_router, Applications::new(piv, pgp))
    });
    Box::leak(unsafe { slot.assume_init() })
}

#[cfg(not(feature = "card-setup"))]
#[cfg_attr(feature = "ble", inline(never))]
fn open_fido(
    fido: media::Fido,
    entropy: &'static Entropy,
) -> &'static mut fido::Dispatcher<Presence, &'static Entropy> {
    static DISPATCHER: StaticCell<fido::Dispatcher<Presence, &'static Entropy>> = StaticCell::new();
    #[cfg(feature = "ble")]
    {
        fido::open_in_place(DISPATCHER.uninit(), fido, Presence::new(), entropy)
            .unwrap_or_else(|_| stopped(b"CH582M FIDO media unavailable\r\n"))
    }
    #[cfg(not(feature = "ble"))]
    DISPATCHER.init_with(|| {
        fido::open(fido, Presence::new(), entropy)
            .unwrap_or_else(|_| stopped(b"CH582M FIDO media unavailable\r\n"))
    })
}

#[cfg(not(any(feature = "card-setup", feature = "pmp")))]
#[cfg_attr(feature = "ble", inline(never))]
fn polling_loop<T, A>(
    device: &mut UsbDevice<'_, usb::Bus>,
    hid: &mut manekey::transport::usb::polling_hid::PollingHid<'_, usb::Bus>,
    ccid: &mut manekey::transport::usb::polling_ccid::PollingCcid<'_, usb::Bus>,
    session: &mut manekey::transport::usb::ccid_polling_session::Session<A, MESSAGE>,
    arbiter: &mut manekey::frontend::ingress::IngressArbiter<T>,
    #[cfg(feature = "ble")] entropy: &'static Entropy,
    #[cfg(feature = "task")] owners: &mut task::Owners,
) -> !
where
    T: manekey::ctaphid::trusted::TrustedBackend,
    A: manekey::frontend::apdu::ApduHandler<()>,
{
    use manekey::frontend::ctaphid::CtaphidReportFrontend;
    #[cfg(not(feature = "ble"))]
    let mut frontend = CtaphidReportFrontend::new();
    #[cfg(feature = "ble")]
    let frontend = {
        static HID: ConstStaticCell<CtaphidReportFrontend> =
            ConstStaticCell::new(CtaphidReportFrontend::new());
        HID.take()
    };
    #[cfg(feature = "ble")]
    let ble = {
        static LINK: ConstStaticCell<ble::Link> = ConstStaticCell::new(ble::Link::new());
        let link = LINK.take();
        link.start(entropy);
        #[cfg(feature = "task")]
        device.bus().attach();


        link
    };
    let mut configured = false;
    let mut last_hid = boot::milliseconds();
    let mut last_card = last_hid;
    #[cfg(feature = "ble")]
    let mut next_card_receive = 0;
    loop {
        device.poll(&mut [hid, ccid]);
        #[cfg(feature = "ble")]
        ble.service(arbiter, entropy);
        let current = device.state() == UsbDeviceState::Configured;
        let reset = hid.take_reset() || (configured && !current);
        configured = current;
        let now = boot::milliseconds();
        #[cfg(feature = "ble")]
        {
            let connected = ble.connected();
            let receive = !connected || now >= next_card_receive;


            if service_ccid(ccid, session, configured, &mut last_card, now, receive) && connected {

                next_card_receive = boot::milliseconds().saturating_add(350);
            }




        }
        #[cfg(not(feature = "ble"))]
        service_ccid(ccid, session, configured, &mut last_card, now, true);
        service_hid(
            hid,
            #[cfg(not(feature = "ble"))]
            &mut frontend,
            #[cfg(feature = "ble")]
            frontend,
            arbiter,
            (configured, reset),
            &mut last_hid,
            now,
        );
        #[cfg(feature = "task")]
        if owners.pump() && ble.connected() {


            next_card_receive = boot::milliseconds().saturating_add(350);
        }


    }
}

#[cfg(not(any(feature = "card-setup", feature = "pmp")))]
#[cfg_attr(feature = "ble", inline(never))]
fn service_ccid<A: manekey::frontend::apdu::ApduHandler<()>, const N: usize>(
    ccid: &mut manekey::transport::usb::polling_ccid::PollingCcid<'_, usb::Bus>,
    session: &mut manekey::transport::usb::ccid_polling_session::Session<A, N>,
    configured: bool,
    last: &mut u64,
    now: u64,
    receive: bool,
) -> bool {
    ccid.service_with_deferred_poll(session, &mut (), configured, receive, last, now)
}

#[cfg(not(any(feature = "card-setup", feature = "pmp")))]
#[cfg_attr(feature = "ble", inline(never))]
fn service_hid<T: manekey::ctaphid::trusted::TrustedBackend>(
    hid: &mut manekey::transport::usb::polling_hid::PollingHid<'_, usb::Bus>,
    frontend: &mut manekey::frontend::ctaphid::CtaphidReportFrontend,
    arbiter: &mut manekey::frontend::ingress::IngressArbiter<T>,
    (configured, reset): (bool, bool),
    last: &mut u64,
    now: u64,
) {
    use manekey::frontend::ingress::{IngressId, IngressKind};
    const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);

    if reset {
        frontend.on_link_lost(arbiter, INGRESS);
    }
    if configured {
        hid.service_active(frontend, arbiter, INGRESS, last, now);
    }
}
