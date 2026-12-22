
#![no_std]
#![no_main]

use core::{mem::MaybeUninit, sync::atomic::AtomicBool};
use cortex_m_rt::entry;
use manekey::{
    authorization::AuthorizationClock,
    crypto_service::entropy::SharedDrbg,
    ctaphid::{trusted::TrustedDispatcher, user_verification::UnavailableUserVerification},
    frontend::{
        apdu::BorrowedApdu,
        apdu_router::ApduRouter,
        chunk_serial::{ChunkSerial, SerialIo},
        chunk_usb_link::ChunkUsbLink,
        fido_apdu::FidoApduFrontend,
        ingress::{
            IngressArbiter,
            external_apdu::{ExternalApdu, FidoGate, ccid_three_app_router},
        },
    },
};
use manekey_nrf52832::{board, composite, entropy::Rng, managed};
use static_cell::StaticCell;

#[cfg(not(any(
    any()                            ,
    feature = "composite-uart-candidate"
)))]
compile_error!("select a trial or physical UP composite UART feature");


#[cfg(feature = "composite-uart-candidate")]
type Presence = manekey_nrf52832::presence::Physical;

#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
static mut HEAP: [u8; 16 * 1024] = [0; 16 * 1024];
static RESERVED: AtomicBool = AtomicBool::new(false);
static ENTROPY: StaticCell<SharedDrbg<Rng>> = StaticCell::new();
type Entropy = &'static SharedDrbg<Rng>;
type Backend = TrustedDispatcher<
    managed::Records,
    Presence,
    UnavailableUserVerification,
    managed::Pin,
    managed::Keys,
    Entropy,
>;
static FIDO: StaticCell<MaybeUninit<Backend>> = StaticCell::new();













static OWNER: StaticCell<MaybeUninit<composite::Owner<Entropy, Clock>>> = StaticCell::new();

type Router = ApduRouter<
    FidoApduFrontend,
    ExternalApdu<BorrowedApdu<'static, composite::Owner<Entropy, Clock>>, 1026>,
>;












static ROUTER: StaticCell<MaybeUninit<Router>> = StaticCell::new();
static HID_REQUEST: StaticCell<[u8; 1024]> = StaticCell::new();
static HID_RESPONSE: StaticCell<[u8; 1024]> = StaticCell::new();
static CCID_REQUEST: StaticCell<[u8; 1040]> = StaticCell::new();
static CCID_RESPONSE: StaticCell<[u8; 1040]> = StaticCell::new();

#[inline(never)]
fn zero_buffer<const N: usize>(cell: &'static StaticCell<[u8; N]>) -> &'static mut [u8; N] {
    let slot = cell.uninit();

    unsafe {
        slot.as_mut_ptr().write_bytes(0, 1);
        slot.assume_init_mut()
    }
}
































#[inline(never)]
fn init_fido(entropy: Entropy) -> &'static mut Backend {
    TrustedDispatcher::try_initialize_in_place_with_backends_and_observer(
        FIDO.init(MaybeUninit::uninit()),
        |slot| {
            manekey::ctaphid::storage::Storage::initialize_in_place(slot, |backend| {
                backend.write(manekey_nrf52832::media::credentials())
            })
        },
        presence(),
        UnavailableUserVerification,
        |records, entropy| {
            let (keys, pin) = managed::open_backends(records, entropy);
            Ok::<_, core::convert::Infallible>((pin, keys))
        },
        entropy,
        &[],
        manekey::presence::NoPresenceObserver,
    )
    .unwrap()
}






#[cfg(feature = "composite-uart-candidate")]
fn presence() -> Presence {
    Presence::new()
}

struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        manekey::ctaphid::pin_uv_auth::PinUvAuthTokenClock::now_ms(&managed::Clock)
    }
}

#[inline(never)]

fn make_router(owner: &'static mut composite::Owner<Entropy, Clock>) -> &'static mut Router {
    ROUTER
        .init(MaybeUninit::uninit())
        .write(ccid_three_app_router::<_, 1026>(BorrowedApdu(owner)))
}






fn read_uart(uart: &nrf52832_pac::UART0) -> Option<u8> {






    {
        board::read(uart)
    }
}

struct BoardSerial<'a>(&'a nrf52832_pac::UART0);
impl SerialIo for BoardSerial<'_> {
    fn now_ms(&mut self) -> u64 {
        Clock.now_ms()
    }
    fn read(&mut self) -> Option<u8> {
        read_uart(self.0)
    }
    fn write(&mut self, frame: &[u8]) -> bool {
        board::write(self.0, frame);
        true
    }
}

#[entry]
#[cfg_attr(feature = "composite-mpu-footprint-probe", allow(unreachable_code))]
fn main() -> ! {















    let p = board::initialize();


    unsafe {
        ALLOCATOR.init(
            (&raw mut HEAP).cast::<u8>() as usize,
            core::mem::size_of_val(&*(&raw const HEAP)),
        )
    };
    let shared = ENTROPY.init(SharedDrbg::new(Rng(p.RNG)).unwrap());
    managed::start_clock(p.TIMER2);

    let owner = composite::open_existing_in_place(
        OWNER.init(MaybeUninit::uninit()),
        &*shared,
        &*shared,
        Clock,
    )
    .unwrap();





















    let fido = init_fido(&*shared);








    let mut arbiter = IngressArbiter::new(FidoGate::new(fido, &RESERVED));

    let router = make_router(owner);







    let link = ChunkUsbLink::new(
        zero_buffer(&HID_REQUEST),
        zero_buffer(&HID_RESPONSE),
        0,
        zero_buffer(&CCID_REQUEST),
        zero_buffer(&CCID_RESPONSE),
        BorrowedApdu(router),
    );
    let mut serial = ChunkSerial::new(link);
    let mut uart = BoardSerial(&p.UART0);
    loop {





























        serial.step(&mut arbiter, &mut uart);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        cortex_m::asm::wfi();
    }
}
