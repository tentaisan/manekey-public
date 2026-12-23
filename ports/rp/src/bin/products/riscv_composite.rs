
#![no_std]
#![no_main]
extern crate alloc;
#[cfg(feature = "riscv-composite-cyw43-experimental")]
extern crate cyw43_riscv as cyw43;

#[cfg(all(
    feature = "riscv-composite-mixed-cooperative-experimental",
    feature = "riscv-composite-initialize"
))]
compile_error!("Mixed ECC media is existing-only and cannot initialize media");
#[cfg(all(
    feature = "riscv-composite-mixed-cooperative-experimental",
    feature = "riscv-composite-full-cooperative-experimental"
))]
compile_error!("Choose either mixed ECC-only or full cooperative RSA media");
#[cfg(all(
    feature = "riscv-composite-physical-bootstrap",
    any(
        feature = "riscv-composite-initialize",
        feature = "riscv-flash-managed-key-setup",
        feature = "rp2350-flash-managed-key-setup",
        feature = "up-always-present"
    )
))]
compile_error!("Physical bootstrap requires real user presence and excludes unconditional setup");
#[cfg(all(
    feature = "riscv-composite-cyw43-experimental",
    any(
        feature = "riscv-pico-2-w-ble-multi-transport",
        feature = "riscv-pico-2-w-ble-dual-core-bond-flash"
    )
))]
compile_error!("Composite owns USB and bond access; legacy BLE transports are excluded");
#[cfg(all(
    feature = "riscv-composite-cyw43-dual-core-experimental",
    feature = "riscv-pmp-ble-user-dma-backend"
))]
compile_error!("Guarded dual-core Composite requires the polling CYW43 transport, not DMA");

use alloc::boxed::Box;
use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
use embedded_hal::digital::OutputPin;
use manekey::{
    application::ObjectError,
    authorization::{
        AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
        VerificationStatus, request_queue::Status,
    },
    boundary::{apdu_mailbox, copied_mailbox::CopiedBackendWorker, mailbox::MailboxEndpoint},
    crypto_service::entropy::{EntropyError, EntropySource},
    ctaphid::{
        entropy::HmacDrbgEntropy,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    presence::{PresenceCondition, PresenceEvent, PresenceObserver, PresenceStatus, UserPresence},
};
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
use manekey::{
    presence::TimedPresenceConfig,
    user_interface::{ButtonInput, TimedButtonPresence, UiClock},
};
use manekey_platform_support::composite_maintenance::{self, Command, NativeRequest};
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
use manekey_rp::platform::rp::user_interface::RiscvBootselPresence;
use manekey_rp::platform::{
    rp::storage::{RiscvFlashStorage, RiscvManagedKeyFlashStorage, RiscvPinUvAuthFlashStorage},
    rp2350::{
        entropy::RiscvTrng, key_store, riscv_composite as composite, riscv_crypto,
        riscv_object_media, riscv_token_clock::Rp2350RiscvTokenClock,
    },
};
use panic_halt as _;
use rp235x_hal as hal;


use static_cell::StaticCell;

#[cfg(feature = "riscv-composite-cyw43-experimental")]
#[path = "ble/riscv_pico_2_w_ble_common.rs"]
mod radio;
#[path = "riscv_composite/usb.rs"]
mod usb;











































#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
const HEAP_SIZE: usize = 128 * 1024;
const REQUEST: usize = 4096;
const RESPONSE: usize = 4098;
static FIDO_ENDPOINT: MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX> =
    MailboxEndpoint::new();
static AP_ENDPOINT: apdu_mailbox::Shared<REQUEST, RESPONSE> = apdu_mailbox::Shared::new();
static NATIVE: composite_maintenance::Shared = composite_maintenance::Shared::new();
static FIDO_BUSY: AtomicBool = AtomicBool::new(false);
static AP_BUSY: AtomicBool = AtomicBool::new(false);
static NATIVE_ACTIVE: AtomicBool = AtomicBool::new(false);
static FIDO_LED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "riscv-composite-cyw43-experimental")]
static SERVICE_READY: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
const CORE1_STACK_WORDS: usize = 32768;
#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
#[repr(align(16))]
struct Core1Stack([usize; CORE1_STACK_WORDS]);
#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
static mut CORE1_STACK: Core1Stack = Core1Stack([0; CORE1_STACK_WORDS]);

fn now() -> u32 {
    Rp2350RiscvTokenClock.now_ms() as u32
}

#[derive(Clone, Copy)]
struct Entropy(&'static RefCell<HmacDrbgEntropy<RiscvTrng>>);
impl EntropySource for Entropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        match self.0.try_borrow_mut() {
            Ok(mut source) => source.fill_entropy(out),
            Err(_) => {
                out.fill(0);
                Err(EntropyError::Unavailable)
            }
        }
    }
}

#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
struct Button(RiscvBootselPresence);
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
impl ButtonInput for Button {
    fn is_pressed(&mut self) -> bool {
        self.0.is_present()
    }
}
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
struct Clock;
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
impl UiClock for Clock {
    fn now(&mut self) -> u64 {
        Rp2350RiscvTokenClock.now_ms()
    }
    fn ticks_per_second(&self) -> Option<u64> {
        Some(1000)
    }
}
#[cfg(all(
    not(feature = "up-always-present"),
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
type ActualPresence = TimedButtonPresence<Button, Clock>;
#[cfg(all(
    not(feature = "up-always-present"),
    feature = "riscv-composite-cyw43-dual-core-experimental"
))]
type ActualPresence = manekey_rp::platform::rp2350::riscv_dual_core::DualCoreBootselPresence;
#[cfg(feature = "up-always-present")]
type ActualPresence = manekey::presence::AlwaysPresent;
#[derive(Clone, Copy)]
struct Presence(&'static RefCell<ActualPresence>);
impl UserPresence for Presence {
    fn is_present(&mut self) -> bool {
        self.0.borrow_mut().is_present()
    }
    fn begin_wait(&mut self) {
        self.0.borrow_mut().begin_wait();
    }
    fn poll(&mut self) -> PresenceStatus {
        self.0.borrow_mut().poll()
    }
    fn cancel(&mut self) {
        self.0.borrow_mut().cancel();
    }
    fn supports_hold(&self) -> bool {
        self.0.borrow().supports_hold()
    }
    fn begin_confirmation(&mut self, condition: PresenceCondition) -> bool {
        self.0.borrow_mut().begin_confirmation(condition)
    }
    fn wait_for_confirmation(&mut self, condition: PresenceCondition) -> bool {
        self.0.borrow_mut().wait_for_confirmation(condition)
    }
}
struct Observer;
impl PresenceObserver for Observer {
    fn on_presence_event(&mut self, event: PresenceEvent) {
        FIDO_LED.store(
            matches!(event, PresenceEvent::WaitStarted { .. }),
            Ordering::Release,
        );
    }
}
#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
type FlashBackend<B> = manekey_platform_support::guarded_storage::GuardedStorage<
    B,
    manekey_rp::platform::rp2350::riscv_dual_core::Core0MutationGuard,
>;
#[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
type FlashBackend<B> = B;
#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
type Media = manekey_platform_support::guarded_storage::GuardedFlash<
    riscv_object_media::ObjectFlash,
    manekey_rp::platform::rp2350::riscv_dual_core::Core0MutationGuard,
>;
#[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
type Media = riscv_object_media::ObjectFlash;
type Pin = StoredPinUvAuthProvider<
    JournaledPinUvAuthStorage<FlashBackend<RiscvPinUvAuthFlashStorage>>,
    riscv_crypto::ClientPinCrypto,
    Rp2350RiscvTokenClock,
>;
type ClassicalKeys = key_store::ClassicalKeys<FlashBackend<RiscvManagedKeyFlashStorage>>;
#[cfg(not(feature = "riscv-composite-fido-mldsa"))]
type BaseKeys = ClassicalKeys;
#[cfg(feature = "riscv-composite-fido-mldsa")]
type BaseKeys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    ClassicalKeys,
    manekey::ctaphid::pqc_signature_fips204::Fips204MlDsa44,
>;
#[cfg(not(feature = "riscv-composite-fido-ed25519"))]
type Keys = BaseKeys;
#[cfg(feature = "riscv-composite-fido-ed25519")]
type Keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    BaseKeys,
    manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature,
>;
type Fido = TrustedDispatcher<
    FlashBackend<RiscvFlashStorage>,
    Presence,
    UnavailableUserVerification,
    Pin,
    Keys,
    Entropy,
    Observer,
>;
type Apps = apdu_mailbox::Worker<
    composite::Router<Entropy, Media>,
    composite::Applications<Entropy, Media>,
    REQUEST,
    RESPONSE,
>;

#[inline(never)]
fn open_fido(
    mut entropy: Entropy,
    presence: Presence,
    setup: bool,
) -> Box<CopiedBackendWorker<Fido>> {
    #[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
    let mut records = Storage::new(unsafe {
        manekey_rp::platform::rp2350::riscv_dual_core::core1_guarded_storage(
            RiscvFlashStorage::new(),
        )
    });
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    let mut records = Storage::new(RiscvFlashStorage::new());
    #[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
    let managed = unsafe {
        manekey_rp::platform::rp2350::riscv_dual_core::core1_guarded_storage(
            RiscvManagedKeyFlashStorage,
        )
    };
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    let managed = RiscvManagedKeyFlashStorage;
    // The worker is the only application Flash/hash owner; USB IRQ accesses neither.
    let keys = unsafe {
        manekey_rp::platform::rp::key_store::open_classical(
            managed,
            &mut records,
            &mut entropy,
            riscv_crypto::hash_backend(),
            setup
                || cfg!(any(
                    feature = "riscv-flash-managed-key-setup",
                    feature = "rp2350-flash-managed-key-setup"
                )),
        )
    }
    .expect("FIDO media refused");
    #[cfg(feature = "riscv-composite-fido-mldsa")]
    let keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        keys,
        manekey::ctaphid::pqc_signature_fips204::Fips204MlDsa44,
    );
    #[cfg(feature = "riscv-composite-fido-ed25519")]
    let keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        keys,
        manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default(),
    );
    #[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
    let pin_backend = unsafe {
        manekey_rp::platform::rp2350::riscv_dual_core::core1_guarded_storage(
            RiscvPinUvAuthFlashStorage::new(),
        )
    };
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    let pin_backend = RiscvPinUvAuthFlashStorage::new();
    let pin = Pin::new_with_crypto_and_clock(
        JournaledPinUvAuthStorage::new(pin_backend),
        unsafe { riscv_crypto::client_pin_crypto() },
        Rp2350RiscvTokenClock,
    )
    .with_pin_policy()
    .with_reset_window(0);
    Box::new(CopiedBackendWorker::new(
        TrustedDispatcher::new_with_transports_and_presence_observer(
            records,
            presence,
            UnavailableUserVerification,
            pin,
            keys,
            entropy,
            if cfg!(feature = "riscv-composite-cyw43-experimental") {
                manekey::transport::USB_BLE_TRANSPORTS
            } else {
                manekey::transport::USB_TRANSPORTS
            },
            Observer,
        ),
    ))
}

struct Approved;
impl VerificationProvider for Approved {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }
    fn cancel(&mut self) {}
}
fn execute_native(
    apps: &mut composite::Applications<Entropy, Media>,
    request: &NativeRequest,
) -> Result<(), ObjectError> {
    let session = AuthorizationSession::new(request.owner, 1);
    let operation = if matches!(request.command, Command::Reset) {
        Operation::Reset
    } else {
        Operation::Write
    };
    let scope = session
        .begin(operation, None)
        .map_err(|_| ObjectError::Denied)?;
    let time = Rp2350RiscvTokenClock.now_ms();
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, time, 1000)
        .map_err(|_| ObjectError::Denied)?;
    let grant = flow
        .poll(scope, time)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    #[cfg(not(feature = "riscv-composite-mixed-cooperative-experimental"))]
    let result =
        manekey_platform_support::composite::native::execute(apps, request, &session, grant, time);
    #[cfg(feature = "riscv-composite-mixed-cooperative-experimental")]
    let result = manekey_platform_support::composite::native::execute_mixed(
        apps, request, &session, grant, time,
    );
    result
}
struct PendingNative {
    request: NativeRequest,
    started: u32,
    supported: bool,
}

fn service_once(
    fido: &mut CopiedBackendWorker<Fido>,
    apps: &mut Apps,
    presence: &mut Presence,
    native: &mut Option<PendingNative>,
    set_led: &mut impl FnMut(bool),
) {
    fido.pump_once(&FIDO_ENDPOINT)
        .expect("FIDO transport failed");
    apps.pump(&AP_ENDPOINT, now).expect("AP transport failed");
    if native.is_none() {
        if let Some(request) = NATIVE.take() {
            NATIVE_ACTIVE.store(true, Ordering::Release);
            if FIDO_BUSY.load(Ordering::Acquire) || AP_BUSY.load(Ordering::Acquire) {
                NATIVE.complete(request.owner, request.ticket, Status::Denied);
                NATIVE_ACTIVE.store(false, Ordering::Release);
            } else {
                let condition = if matches!(request.command, Command::Reset) {
                    PresenceCondition::HoldMillis(5000)
                } else {
                    PresenceCondition::Touch
                };
                let supported = presence.begin_confirmation(condition);
                *native = Some(PendingNative {
                    request,
                    started: now(),
                    supported,
                });
            }
        }
    }
    let mut completed = None;
    if let Some(pending) = native.as_ref() {
        if !NATIVE.is_live(pending.request.owner, pending.request.ticket)
            || !pending.supported
            || now().wrapping_sub(pending.started) >= 60_000
        {
            completed = Some(Status::Denied);
        } else if presence.poll() == PresenceStatus::Confirmed {
            set_led(false);
            let result =
                NATIVE.commit_if_live(pending.request.owner, pending.request.ticket, || {
                    apps.idle_context(&AP_ENDPOINT)
                        .ok_or(ObjectError::Denied)
                        .and_then(|context| execute_native(context, &pending.request))
                });
            completed = Some(match result {
                Some(Ok(())) => Status::Success,
                None | Some(Err(ObjectError::Denied)) => Status::Denied,
                Some(Err(_)) => Status::Failed,
            });
        }
    }
    if let Some(status) = completed {
        let pending = native.take().unwrap();
        presence.cancel();
        NATIVE.complete(pending.request.owner, pending.request.ticket, status);
        NATIVE_ACTIVE.store(false, Ordering::Release);
    }
    set_led(native.is_some() || FIDO_LED.load(Ordering::Acquire));
}

#[cfg(all(
    feature = "riscv-composite-executor",
    not(feature = "riscv-composite-cyw43-experimental")
))]
type Led = hal::gpio::Pin<
    hal::gpio::bank0::Gpio25,
    hal::gpio::FunctionSio<hal::gpio::SioOutput>,
    hal::gpio::PullDown,
>;

#[cfg(all(
    feature = "riscv-composite-executor",
    not(feature = "riscv-composite-cyw43-experimental")
))]
#[embassy_executor::task]
async fn composite_service_task(
    mut fido: Box<CopiedBackendWorker<Fido>>,
    mut apps: Box<Apps>,
    mut presence: Presence,
    mut led: Led,
) -> ! {
    let mut native = None;
    loop {
        service_once(
            &mut fido,
            &mut apps,
            &mut presence,
            &mut native,
            &mut |on| {
                if on {
                    led.set_high().unwrap();
                } else {
                    led.set_low().unwrap();
                }
            },
        );
        embassy_time::Timer::after_millis(1).await;
    }
}

#[cfg(all(
    feature = "riscv-composite-cyw43-experimental",
    not(feature = "riscv-composite-physical-bootstrap")
))]
compile_error!("Pico 2 W composite requires physical bootstrap");

#[cfg(all(
    feature = "riscv-composite-cyw43-experimental",
    not(feature = "riscv-composite-cyw43-dual-core-experimental")
))]
#[embassy_executor::task]
async fn composite_cyw43_service(entropy: Entropy, mut presence: Presence) -> ! {
    use manekey::presence::PresenceUiHint;
    use manekey_rp::platform::rp2350::riscv_ui::PRESENCE_UI;
    while !radio::RADIO_READY.load(Ordering::Acquire) {
        embassy_time::Timer::after_millis(10).await;
    }
    // Radio and service share one executor/hart; no DMA or second hart owns XIP.
    let flash = unsafe { riscv_object_media::single_hart() }.expect("Flash geometry refused");
    let (setup, fido_setup) = match composite::check_blank_setup(&flash) {
        Ok(state) => {
            assert!(
                presence.begin_confirmation(PresenceCondition::Touch),
                "bootstrap presence unavailable"
            );
            PRESENCE_UI.set(PresenceUiHint::TouchRequired);
            let started = now();
            loop {
                match presence.poll() {
                    PresenceStatus::Confirmed => break,
                    PresenceStatus::Pending if now().wrapping_sub(started) < 120_000 => {
                        embassy_time::Timer::after_millis(5).await;
                    }
                    _ => panic!("bootstrap presence denied"),
                }
            }
            presence.cancel();
            PRESENCE_UI.set(PresenceUiHint::Idle);
            assert_eq!(
                composite::check_blank_setup(&flash),
                Ok(state),
                "bootstrap media changed"
            );
            (
                true,
                state == manekey::ctaphid::managed_key_open::SetupState::Blank,
            )
        }
        Err(_) => (false, false),
    };
    let apps = composite::open(flash, entropy, setup, || AP_ENDPOINT.request_is_live(now()))
        .expect("AP media refused");
    let mut apps = Box::new(Apps::new(composite::router(), apps));
    let mut fido = open_fido(entropy, presence, fido_setup);
    SERVICE_READY.store(true, Ordering::Release);
    let mut native = None;
    loop {
        service_once(
            &mut fido,
            &mut apps,
            &mut presence,
            &mut native,
            &mut |on| {
                PRESENCE_UI.set(if on {
                    PresenceUiHint::TouchRequired
                } else {
                    PresenceUiHint::Idle
                });
            },
        );
        embassy_time::Timer::after_millis(1).await;
    }
}

#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
#[embassy_executor::task]
async fn core0_park_service() -> ! {
    loop {
        manekey_rp::platform::rp2350::riscv_dual_core::core0_park_for_bootsel_if_requested();
        embassy_time::Timer::after_micros(250).await;
    }
}

#[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
extern "C" fn composite_core1_startup() -> ! {
    use manekey::presence::PresenceUiHint;
    use manekey_rp::platform::rp2350::{
        riscv_dual_core::core1_park_for_xip_if_requested, riscv_ui::PRESENCE_UI,
    };









    let peripherals = unsafe { hal::pac::Peripherals::steal() };
    let mut sio = hal::Sio::new(peripherals.SIO);
    sio.fifo.write_blocking(1);
    static RNG: StaticCell<RefCell<HmacDrbgEntropy<RiscvTrng>>> = StaticCell::new();
    let entropy = Entropy(RNG.init(RefCell::new(
        HmacDrbgEntropy::new(RiscvTrng::new(peripherals.TRNG)).expect("entropy refused"),
    )));
    static PRESENCE: StaticCell<RefCell<ActualPresence>> = StaticCell::new();
    let mut presence = Presence(PRESENCE.init(RefCell::new(ActualPresence::new())));
    while !radio::RADIO_READY.load(Ordering::Acquire) {
        core1_park_for_xip_if_requested();
        core::hint::spin_loop();
    }
    let flash = unsafe { riscv_object_media::guarded_core1() }.expect("Flash geometry refused");


    let (setup, fido_setup) = match composite::check_blank_setup(&flash) {
        Ok(state) => {
            assert!(
                presence.begin_confirmation(PresenceCondition::Touch),
                "bootstrap presence unavailable"
            );
            PRESENCE_UI.set(PresenceUiHint::TouchRequired);
            let started = now();
            loop {
                core1_park_for_xip_if_requested();
                match presence.poll() {
                    PresenceStatus::Confirmed => break,
                    PresenceStatus::Pending if now().wrapping_sub(started) < 120_000 => {}
                    _ => panic!("bootstrap presence denied"),
                }
            }
            presence.cancel();
            PRESENCE_UI.set(PresenceUiHint::Idle);
            assert_eq!(
                composite::check_blank_setup(&flash),
                Ok(state),
                "bootstrap media changed"
            );
            (
                true,
                state == manekey::ctaphid::managed_key_open::SetupState::Blank,
            )
        }
        Err(_) => (false, false),
    };






    let apps = composite::open(flash, entropy, setup, || AP_ENDPOINT.request_is_live(now()))
        .expect("AP media refused");


    let mut apps = Box::new(Apps::new(composite::router(), apps));


    let mut fido = open_fido(entropy, presence, fido_setup);


    SERVICE_READY.store(true, Ordering::Release);
    let mut native = None;
    loop {
        core1_park_for_xip_if_requested();
        service_once(
            &mut fido,
            &mut apps,
            &mut presence,
            &mut native,
            &mut |on| {
                PRESENCE_UI.set(if on {
                    PresenceUiHint::TouchRequired
                } else {
                    PresenceUiHint::Idle
                });
            },
        );


    }
}

#[unsafe(link_section = ".start_block")]
#[used]
pub static IMAGE_DEF: hal::block::ImageDef = hal::block::ImageDef::secure_exe();

#[hal::entry]
fn main() -> ! {


    unsafe {
        embedded_alloc::init!(HEAP, HEAP_SIZE);
    }
    let mut p = hal::pac::Peripherals::take().unwrap();
    #[allow(unused_mut)]
    let mut sio = hal::Sio::new(p.SIO);
    let mut watchdog = hal::Watchdog::new(p.WATCHDOG);
    let clocks = hal::clocks::init_clocks_and_plls(
        12_000_000,
        p.XOSC,
        p.CLOCKS,
        p.PLL_SYS,
        p.PLL_USB,
        &mut p.RESETS,
        &mut watchdog,
    )
    .unwrap();
    let _timer = hal::Timer::new_timer0(p.TIMER0, &mut p.RESETS, &clocks);
    let pins = hal::gpio::Pins::new(p.IO_BANK0, p.PADS_BANK0, sio.gpio_bank0, &mut p.RESETS);
















    #[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
    let mut led = pins.gpio25.into_push_pull_output();
    #[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
    led.set_low().unwrap();
    p.RESETS.reset().modify(|_, w| w.sha256().set_bit());
    p.RESETS.reset().modify(|_, w| w.sha256().clear_bit());
    while p.RESETS.reset_done().read().sha256().bit_is_clear() {}
    assert!(unsafe { riscv_crypto::sha256_known_answers() });
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    static RNG: StaticCell<RefCell<HmacDrbgEntropy<RiscvTrng>>> = StaticCell::new();
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    let entropy = Entropy(RNG.init(RefCell::new(
        HmacDrbgEntropy::new(RiscvTrng::new(p.TRNG)).expect("entropy refused"),
    )));
    #[cfg(all(
        feature = "up-always-present",
        not(feature = "riscv-composite-cyw43-dual-core-experimental")
    ))]
    let actual = manekey::presence::AlwaysPresent;
    #[cfg(all(
        not(feature = "up-always-present"),
        not(feature = "riscv-composite-cyw43-dual-core-experimental")
    ))]
    let actual = TimedButtonPresence::new(
        Button(RiscvBootselPresence::new()),
        Clock,
        TimedPresenceConfig::low_active_button("bootsel", 30, 60_000),
    );
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    static PRESENCE: StaticCell<RefCell<ActualPresence>> = StaticCell::new();
    #[allow(unused_mut)]
    #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
    let mut presence = Presence(PRESENCE.init(RefCell::new(actual)));
    #[cfg(feature = "riscv-composite-cyw43-experimental")]
    {
        use hal::gpio::{FunctionPio0, OutputDriveStrength, OutputSlewRate, PinState};
        let pwr = pins.gpio23.into_push_pull_output_in_state(PinState::Low);
        let cs = pins.gpio25.into_push_pull_output_in_state(PinState::High);
        let mut data = pins.gpio24.into_function::<FunctionPio0>();
        let mut clock = pins.gpio29.into_function::<FunctionPio0>();
        data.set_drive_strength(OutputDriveStrength::TwelveMilliAmps);
        data.set_slew_rate(OutputSlewRate::Fast);
        clock.set_drive_strength(OutputDriveStrength::TwelveMilliAmps);
        clock.set_slew_rate(OutputSlewRate::Fast);
        let spi = manekey_rp::platform::rp2350::riscv_cyw43_pio::pico2w_polling_spi(
            p.PIO0,
            &mut p.RESETS,
            cs,
        );
        unsafe {
            manekey_rp::platform::rp2350::riscv_embassy_time::init();
        }
        usb::start(p.USB, p.USB_DPRAM, clocks.usb_clock, &mut p.RESETS);
        static EXECUTOR: StaticCell<embassy_executor::Executor> = StaticCell::new();
        EXECUTOR
            .init(embassy_executor::Executor::new())
            .run(|spawner| {
                #[cfg(feature = "riscv-composite-cyw43-dual-core-experimental")]
                {
                    let stack = unsafe { core::ptr::addr_of_mut!(CORE1_STACK.0).cast::<usize>() };
                    unsafe {
                        manekey_rp::platform::rp2350::riscv_dual_core::spawn_riscv_core1(
                            &mut p.PSM,
                            &mut sio.fifo,
                            stack,
                            CORE1_STACK_WORDS,
                            composite_core1_startup,
                        )
                    }
                    .expect("core1 startup refused");
                    spawner.spawn(core0_park_service().unwrap());


                }
                spawner.spawn(radio::composite_radio(pwr, spi, data, clock).unwrap());
                #[cfg(not(feature = "riscv-composite-cyw43-dual-core-experimental"))]
                spawner.spawn(composite_cyw43_service(entropy, presence).unwrap());
            });
    }
    #[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
    {
        #[cfg(not(any(
            feature = "riscv-composite-mixed-cooperative-experimental",
            feature = "riscv-composite-full-cooperative-experimental"
        )))]
        let mut fido = open_fido(entropy, presence, false);
        // No second hart or DMA is started. Only this thread may access the NOR provider.
        let flash = unsafe { riscv_object_media::single_hart() }.expect("Flash geometry refused");
        #[cfg(not(feature = "riscv-composite-physical-bootstrap"))]
        let setup = cfg!(feature = "riscv-composite-initialize");
        #[cfg(feature = "riscv-composite-physical-bootstrap")]
        let (setup, fido_setup) = match composite::check_blank_setup(&flash) {
            Ok(state) => {
                assert!(
                    presence.begin_confirmation(PresenceCondition::Touch),
                    "bootstrap presence unavailable"
                );
                led.set_high().unwrap();
                let started = now();
                loop {
                    match presence.poll() {
                        PresenceStatus::Confirmed => break,
                        PresenceStatus::Pending if now().wrapping_sub(started) < 120_000 => {}
                        _ => panic!("bootstrap presence denied"),
                    }
                }
                presence.cancel();
                led.set_low().unwrap();
                assert_eq!(
                    composite::check_blank_setup(&flash),
                    Ok(state),
                    "bootstrap media changed"
                );
                (
                    true,
                    state == manekey::ctaphid::managed_key_open::SetupState::Blank,
                )
            }
            Err(_) => (false, false),
        };
        #[cfg(not(feature = "riscv-composite-physical-bootstrap"))]
        let fido_setup = false;
        let apps = composite::open(
            flash,
            entropy,
            setup,
            #[cfg(any(
                feature = "riscv-composite-mixed-cooperative-experimental",
                feature = "riscv-composite-full-cooperative-experimental"
            ))]
            || AP_ENDPOINT.request_is_live(now()),
        )
        .expect("AP media refused");
        #[allow(unused_mut)]
        let mut apps = Box::new(Apps::new(composite::router(), apps));
        #[cfg(any(
            feature = "riscv-composite-mixed-cooperative-experimental",
            feature = "riscv-composite-full-cooperative-experimental"
        ))]
        #[allow(unused_mut)]
        let mut fido = open_fido(entropy, presence, fido_setup);
        #[cfg(feature = "riscv-composite-executor")]
        // TIMER0 was initialized above; USB uses alarm 1 in this configuration.
        unsafe {
            manekey_rp::platform::rp2350::riscv_embassy_time::init();
        }
        usb::start(p.USB, p.USB_DPRAM, clocks.usb_clock, &mut p.RESETS);
        #[cfg(feature = "riscv-composite-executor")]
        {
            static EXECUTOR: StaticCell<embassy_executor::Executor> = StaticCell::new();
            EXECUTOR
                .init(embassy_executor::Executor::new())
                .run(|spawner| {
                    spawner.spawn(composite_service_task(fido, apps, presence, led).unwrap());
                });
        }
        #[cfg(not(feature = "riscv-composite-executor"))]
        {
            let mut native: Option<PendingNative> = None;
            loop {
                service_once(
                    &mut fido,
                    &mut apps,
                    &mut presence,
                    &mut native,
                    &mut |on| {
                        if on {
                            led.set_high().unwrap();
                        } else {
                            led.set_low().unwrap();
                        }
                    },
                );
                core::hint::spin_loop();
            }
        }
    }
}
