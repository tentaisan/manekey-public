
#![no_std]
#![no_main]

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

use core::{cell::RefCell, mem::MaybeUninit};
use cortex_m_rt::entry;
use manekey::{
    application::ApplicationId,
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
    presence::{PresenceStatus, UserPresence},
    storage_region::FixedPageRegion,
};
use manekey_platform_support::{
    composite_maintenance::{Command, NativeRequest, Shared},
    maintenance_polling_usb::UsbHandler,
    object_media::{applications, binding::Binding, profiles},
};
use panic_halt as _;
use stm32f1xx_hal::{
    pac,
    prelude::*,
    rcc,
    serial::{Config, Serial},
    usb::{Peripheral, UsbBus, UsbBusType},
};
use usb_device::{bus::UsbBusAllocator, device::StringDescriptors, prelude::*};

const BANK: usize = 3 * 1024;
const OBJECTS: usize = BANK - 128;
const HEAP_BYTES: usize = 8 * 1024;

#[global_allocator]
static HEAP: resources::Heap = resources::Heap::empty();
#[repr(align(8))]
struct Arena([MaybeUninit<u8>; HEAP_BYTES]);
static mut ARENA: Arena = Arena([MaybeUninit::uninit(); HEAP_BYTES]);

#[derive(Clone, Copy)]
struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        time::now_ms()
    }
}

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
    let mut c = peripherals.GPIOC.split(&mut clocks);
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
    let mut dp = a.pa12.into_push_pull_output(&mut a.crh);
    dp.set_low();
    cortex_m::asm::delay(clocks.clocks.sysclk().raw() / 100);
    let bus = UsbBus::new(Peripheral {
        usb: peripherals.USB,
        pin_dm: a.pa11,
        pin_dp: dp.into_floating_input(&mut a.crh),
    });
    run(
        &bus,
        &flash,
        entropy,
        presence,
        resources::Reporter::new(tx, rx),
    );
}

static REQUESTS: Shared = Shared::new();

struct Confirmed;
impl VerificationProvider for Confirmed {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }
    fn cancel(&mut self) {}
}

#[inline(never)]
fn run<E: EntropySource + Copy>(
    bus: &UsbBusAllocator<UsbBusType>,
    nvm: &RefCell<stm32f1xx_hal::flash::Parts>,
    entropy: E,
    mut presence: fido::Presence,
    mut resources: resources::Reporter,
) -> ! {
    let (pid, product) = (0x4065, "STM32F103 ECC Setup");
    let (_, piv, pgp) = media::open(nvm);
    let mut handler = UsbHandler::new(&REQUESTS);
    let mut device = UsbDeviceBuilder::new(bus, UsbVidPid(0xcafe, pid))
        .strings(&[StringDescriptors::default()
            .manufacturer("ManeKey")
            .product(product)])
        .unwrap()
        .max_packet_size_0(64)
        .unwrap()
        .build();
    let mut configured = false;
    let mut pending: Option<NativeRequest> = None;
    let mut good = true;
    loop {
        resources.poll();
        device.poll(&mut [&mut handler]);
        let current = device.state() == UsbDeviceState::Configured;
        if configured && !current {
            handler.disconnect();
        }
        configured = current;
        if let Some(request) = pending.take() {
            if !REQUESTS.is_live(request.owner, request.ticket) {
                presence.cancel();
                continue;
            }
            let status = if cfg!(any()              ) {
                PresenceStatus::Confirmed
            } else {
                presence.poll()
            };
            match status {
                PresenceStatus::Pending => pending = Some(request),
                PresenceStatus::TimedOut => {
                    presence.cancel();
                    REQUESTS.complete(request.owner, request.ticket, Status::Denied);
                }
                PresenceStatus::Confirmed => {
                    presence.cancel();
                    let result = REQUESTS.commit_if_live(request.owner, request.ticket, || {
                        initialize(&request, entropy, piv, pgp)
                    });
                    if let Some(success) = result {

                        good = success;
                        REQUESTS.complete(
                            request.owner,
                            request.ticket,
                            if success {
                                Status::Success
                            } else {
                                Status::Failed
                            },
                        );
                    }
                }
            }
        } else if let Some(request) = REQUESTS.take() {
            if !configured
                || !good
                || !matches!(request.command, Command::Initialize { .. })
                || (cfg!(any()              ) && !is_fixture(&request))
                || (!cfg!(any()              ) && presence.is_present())
            {
                REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            } else {
                presence.begin_wait();
                pending = Some(request);
            }
        }
    }
}

fn is_fixture(request: &NativeRequest) -> bool {
    let Command::Initialize { bytes, length } = &request.command else {
        return false;
    };
    match request.owner {
        ApplicationId::Piv => {
            *length == 48
                && bytes[..16] == *b"1234567812345678"
                && bytes[16..48].iter().all(|&byte| byte == 7)
        }
        ApplicationId::OpenPgp => *length == 16 && bytes[..16] == *b"\x06\x0812345612345678",
        _ => false,
    }
}

#[inline(never)]
fn initialize(
    request: &NativeRequest,
    entropy: impl EntropySource + Copy,
    piv_media: media::Piv<'_>,
    pgp_media: media::OpenPgp<'_>,
) -> bool {
    let Command::Initialize { bytes, length } = &request.command else {
        return false;
    };
    let session = AuthorizationSession::new(request.owner, 1);
    let Ok(scope) = session.begin(Operation::Write, None) else {
        return false;
    };
    let now = Clock.now_ms();
    let mut flow = VerificationFlow::new(Confirmed);
    let Ok(Some(grant)) = flow
        .begin(scope, now, 1000)
        .and_then(|_| flow.poll(scope, now))
    else {
        return false;
    };
    match request.owner {
        ApplicationId::Piv if *length == 48 => {
            let binding = binding(profiles::PIV);
            applications::preflight_blank_piv(&piv_media, binding).is_ok()
                && applications::initialize_blank_piv(
                    piv_media,
                    binding,
                    entropy,
                    Clock,
                    NoRsa,
                    bytes[..8].try_into().unwrap(),
                    bytes[8..16].try_into().unwrap(),
                    bytes[16..48].try_into().unwrap(),
                    &session,
                    grant,
                    now,
                )
                .is_ok()
        }
        ApplicationId::OpenPgp if (2..=bytes.len()).contains(length) => {
            let split = 2 + usize::from(bytes[0]);
            split + usize::from(bytes[1]) == *length
                && applications::initialize_blank_openpgp_ecc(
                    pgp_media,
                    binding(profiles::OPENPGP),
                    entropy,
                    &bytes[2..split],
                    &bytes[split..*length],
                    &session,
                    grant,
                    now,
                )
                .is_ok()
        }
        _ => false,
    }
}
