
#![no_std]
#![no_main]
#[cfg(all(
    feature = "rp-composite-cyw43-role",
    feature = "rp-composite-tz-ble-polling-experimental"
))]
compile_error!("Composite TrustZone and regular CYW43 owners are mutually exclusive");
#[cfg(all(
    feature = "rp2350-zero-2m-composite",
    any(
        feature = "rp-composite-cyw43-role",
        feature = "rp-composite-tz-secure"
    )
))]
compile_error!("RP2350 Zero Composite uses its own USB-only board layout");
use manekey_platform_support::composite_maintenance::{self, Command, NativeRequest};
extern crate alloc;

use alloc::boxed::Box;
use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
};
use defmt_rtt as _;
use embassy_executor::InterruptExecutor;
#[cfg(not(feature = "rp-composite-cyw43-role"))]
use embassy_rp::gpio::Level;
#[cfg(all(
    not(feature = "rp-composite-cyw43-role"),
    not(feature = "rp-composite-tz-ble-polling-experimental"),
    not(feature = "rp2350-zero-2m-composite")
))]
use embassy_rp::gpio::Output;
use embassy_rp::{bind_interrupts, peripherals, usb::InterruptHandler};
use embassy_time::{Instant, Timer};
#[cfg(not(feature = "rp-composite-direct-role"))]
use manekey::boundary::{
    apdu_mailbox, copied_mailbox::CopiedBackendWorker, mailbox::MailboxEndpoint,
};
use manekey::{
    application::ObjectError,
    authorization::{
        AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
        VerificationStatus, request_queue::Status,
    },
    ctaphid::{
        crypto::SoftwareClientPinCrypto,
        entropy::HmacDrbgEntropy,
        hash::SoftwareSha256,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    presence::{PresenceCondition, PresenceEvent, PresenceObserver, PresenceStatus, UserPresence},
};
#[cfg(feature = "chip-rp2040")]
use manekey_rp::platform::rp::entropy::RoscEntropy;
use manekey_rp::platform::rp::{
    composite::{self, Applications, Entropy},
    key_store,
    storage::SharedRpFlash,
};
#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
use manekey_rp::platform::rp::{flash_layout, flash_media::FlashRef, storage};
#[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
use manekey_rp::platform::rp::{
    managed_flash::SharedManagedKeyFlashStorage,
    storage::{SharedFlashStorage, SharedPinUvAuthFlashStorage},
};
#[cfg(feature = "chip-rp235xa")]
use manekey_rp::platform::rp2350::{arm_security, entropy::BoundedRp2350Trng};
use panic_probe as _;
use static_cell::StaticCell;

#[cfg(feature = "rp2350-zero-2m-composite")]
#[path = "composite/zero_led.rs"]
mod zero_led;

#[cfg(feature = "rp-composite-direct-role")]
#[path = "composite/direct.rs"]
mod direct;
#[path = "composite/secure.rs"]
#[cfg(feature = "rp-composite-tz-secure")]
mod tz;
#[path = "composite/usb.rs"]
#[cfg(not(feature = "rp-composite-tz-secure"))]
mod usb;

#[cfg(feature = "rp-composite-shared-arbiter-role")]
#[path = "composite/ble_ingress.rs"]
mod ble_ingress;

#[cfg(feature = "rp-composite-cyw43-role")]
#[path = "composite/ble_radio.rs"]
mod ble_radio;














#[cfg(not(any(
    feature = "rp-composite-task-role",
    feature = "rp-composite-direct-role",
    feature = "rp-composite-core-role",
    feature = "rp-composite-tz-secure"
)))]
compile_error!("select one Composite execution model");
#[cfg(all(
    feature = "rp-composite-direct-role",
    any(
        feature = "rp-composite-task-role",
        feature = "rp-composite-core-role",
        feature = "rp-composite-tz-secure"
    )
))]
compile_error!("Composite Direct excludes task/core/TZ frontends");
#[cfg(all(feature = "rp-composite-task-role", feature = "rp-composite-core-role"))]
compile_error!("Composite execution models are exclusive");
#[cfg(all(
    feature = "rp-composite-openpgp-ecc-base",
    feature = "rp-composite-initialize-role"
))]
compile_error!("Composite ECC media is existing-only and cannot initialize media");
#[cfg(all(
    feature = "rp-composite-physical-bootstrap-ecc-role",
    any(
        feature = "rp-composite-restartable-rsa-role",
        feature = "rp-composite-mixed-role"
    )
))]
compile_error!("Composite ECC-only bootstrap cannot be combined with an RSA role");
#[cfg(all(
    any(
        feature = "rp-composite-physical-bootstrap-role",
        feature = "rp-composite-physical-bootstrap-ecc-role"
    ),
    any(
        feature = "up-always-present",
        feature = "rp-composite-initialize-role"
    )
))]
compile_error!("Physical bootstrap excludes Always UP and unconditional initialize");
#[cfg(all(
    feature = "rp-composite-cooperative-rsa-role",
    not(any(feature = "rp-composite-task-role", feature = "rp-composite-core-role"))
))]
compile_error!("Cooperative RSA requires a mailbox-backed Composite worker");
#[cfg(all(
    feature = "rp-composite-restartable-rsa-role",
    any(
        feature = "rp-composite-cooperative-rsa-role",
        feature = "rp-composite-openpgp-ecc-base",
        feature = "rp-composite-rustcrypto-experimental"
    )
))]
compile_error!("Restartable RSA excludes other Composite RSA providers");
#[cfg(all(
    feature = "rp-composite-restartable-rsa-role",
    not(any(
        feature = "rp-composite-task-role",
        feature = "rp-composite-core-role",
        feature = "rp-composite-tz-secure",
        feature = "rp-composite-direct-role"
    ))
))]
compile_error!("Restartable RSA requires a supported Composite execution model");
#[cfg(all(
    feature = "rp-composite-tz-secure",
    any(feature = "rp-composite-core-role", feature = "rp-composite-task-role")
))]
compile_error!("Composite TZ excludes task/core frontends");

#[cfg(not(any(
    feature = "rp-composite-common-mbedtls",
    feature = "rp-composite-rustcrypto-experimental",
    feature = "rp-composite-openpgp-ecc-base"
)))]
compile_error!("select exactly one Composite RSA provider");
#[cfg(not(any(feature = "up-always-present", feature = "up-bootsel-experimental")))]
compile_error!("select an explicit Composite UP provider");
#[cfg(all(feature = "up-always-present", feature = "up-bootsel-experimental"))]
compile_error!("Composite UP providers are exclusive");
#[cfg(all(
    any(
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    ),
    any(
        all(
            feature = "rp2040-compose-fido-piv-existing-experimental",
            feature = "rp2040-compose-fido-openpgp-existing-experimental"
        ),
        feature = "rp-composite-compose-cards-experimental",
        feature = "rp-composite-direct-role",
        feature = "rp-composite-core-role",
        feature = "rp-composite-setup-base",
        feature = "rp-composite-initialize-role",
        any()                                    ,
        feature = "rp-composite-cyw43-role",
        feature = "rp-composite-cooperative-rsa-role"
    )
))]
compile_error!(
    "existing-media single-card composition excludes setup, diagnostics and other card/boundary modes"
);
#[cfg(all(
    feature = "rp2040-composite-96k-heap-experimental",
    not(all(feature = "chip-rp2040", feature = "rp-composite-cyw43-role"))
))]
compile_error!("The 96 KiB Composite heap is restricted to RP2040 CYW43 candidates");

#[global_allocator]

static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();



#[cfg(all(
    not(feature = "rp2040-composite-96k-heap-experimental"),
    not(all(feature = "chip-rp2040", feature = "rp-composite-cyw43-role"))
))]
const HEAP_SIZE: usize = 128 * 1024;
#[cfg(all(
    feature = "chip-rp2040",
    feature = "rp-composite-cyw43-role",
    not(feature = "rp2040-composite-96k-heap-experimental")
))]
const HEAP_SIZE: usize = 112 * 1024;
#[cfg(feature = "rp2040-composite-96k-heap-experimental")]
const HEAP_SIZE: usize = 96 * 1024;
static USB_EXECUTOR: InterruptExecutor = InterruptExecutor::new();
static NATIVE: composite_maintenance::Shared = composite_maintenance::Shared::new();
#[cfg(not(feature = "rp-composite-direct-role"))]
static AP_ENDPOINT: apdu_mailbox::Shared<{ composite::REQUEST }, { composite::RESPONSE + 2 }> =
    apdu_mailbox::Shared::new();
#[cfg(not(feature = "rp-composite-direct-role"))]
static FIDO_ENDPOINT: MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX> =
    MailboxEndpoint::new();
static AP_BUSY: AtomicBool = AtomicBool::new(false);
static FIDO_BUSY: AtomicBool = AtomicBool::new(false);
#[cfg(any(
    feature = "rp-composite-direct-role",
    feature = "rp-composite-shared-arbiter-role"
))]
static NATIVE_ACTIVE: AtomicBool = AtomicBool::new(false);
static FIDO_LED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "rp-composite-cyw43-role")]
static NATIVE_LED: AtomicBool = AtomicBool::new(false);

#[cfg(not(feature = "rp-composite-direct-role"))]
type UsbBackend = manekey::boundary::mailbox_backend::MailboxTrustedBackend<
    manekey_rp::platform::rp::mailbox::PollingMailboxTransport<
        'static,
        TRUSTED_REQUEST_MAX,
        TRUSTED_RESPONSE_MAX,
    >,
>;
#[cfg(not(feature = "rp-composite-direct-role"))]
type UsbApduBackend =
    apdu_mailbox::Frontend<'static, { composite::REQUEST }, { composite::RESPONSE + 2 }>;
#[cfg(feature = "rp-composite-direct-role")]
type UsbBackend = direct::Backend;
#[cfg(feature = "rp-composite-direct-role")]
type UsbApduBackend = direct::Apdu;
#[cfg(not(feature = "rp-composite-tz-secure"))]
type UsbManagement = &'static composite_maintenance::Shared;
#[cfg(all(feature = "rp-composite-task-role", feature = "chip-rp235xa"))]
const USB_PRODUCT: &str = "ManeKey Pico 2 Composite Task";
#[cfg(all(
    feature = "rp-composite-task-role",
    feature = "chip-rp2040",
    not(feature = "rp-composite-cyw43-role"),
    not(any(
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    ))
))]
const USB_PRODUCT: &str = "ManeKey Pico Composite Task";
#[cfg(feature = "rp2040-compose-fido-piv-existing-experimental")]
const USB_PRODUCT: &str = "ManeKey Pico FIDO PIV Test";
#[cfg(feature = "rp2040-compose-fido-openpgp-existing-experimental")]
const USB_PRODUCT: &str = "ManeKey Pico FIDO OpenPGP Test";
#[cfg(all(
    feature = "rp-composite-task-role",
    feature = "chip-rp2040",
    feature = "rp-composite-cyw43-role"
))]
const USB_PRODUCT: &str = "ManeKey Pico W Composite Task";
#[cfg(all(feature = "rp-composite-core-role", feature = "chip-rp235xa"))]
const USB_PRODUCT: &str = "ManeKey Pico 2 Composite Core";
#[cfg(all(feature = "rp-composite-core-role", feature = "chip-rp2040"))]
const USB_PRODUCT: &str = "ManeKey Pico Composite Core";
#[cfg(all(feature = "rp-composite-direct-role", feature = "chip-rp235xa"))]
const USB_PRODUCT: &str = "ManeKey Pico 2 Composite Direct";
#[cfg(all(feature = "rp-composite-direct-role", feature = "chip-rp2040"))]
const USB_PRODUCT: &str = "ManeKey Pico Composite Direct";
#[cfg(not(feature = "rp-composite-direct-role"))]
fn usb_backend() -> UsbBackend {
    UsbBackend::new(manekey_rp::platform::rp::mailbox::PollingMailboxTransport::new(&FIDO_ENDPOINT))
}
#[cfg(feature = "rp-composite-direct-role")]
fn usb_backend() -> UsbBackend {
    direct::backend()
}
#[cfg(not(feature = "rp-composite-direct-role"))]
fn usb_apdu_backend() -> UsbApduBackend {
    UsbApduBackend::new(&AP_ENDPOINT, now, 300_000)
        .unwrap()
        .with_timeout_selector(openpgp_generation_timeout)
}

#[cfg(not(feature = "rp-composite-direct-role"))]
fn openpgp_generation_timeout(raw: &[u8]) -> Option<u32> {
    #[cfg(feature = "rp-composite-restartable-rsa-role")]
    if manekey::piv::is_rsa_key_generation_apdu(raw) {
        return Some(900_000);
    }
    manekey::openpgp::is_key_generation_apdu(raw).then_some(900_000)
}
#[cfg(feature = "rp-composite-direct-role")]
fn usb_apdu_backend() -> UsbApduBackend {
    direct::apdu()
}
#[cfg(not(feature = "rp-composite-tz-secure"))]
fn usb_management() -> UsbManagement {
    &NATIVE
}
#[cfg(not(feature = "rp-composite-tz-secure"))]
fn usb_management_busy() -> bool {
    #[cfg(any(
        feature = "rp-composite-direct-role",
        feature = "rp-composite-shared-arbiter-role"
    ))]
    if NATIVE_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    NATIVE.is_busy()
}
#[cfg(not(feature = "rp-composite-tz-secure"))]
async fn usb_delay(millis: u64) {
    Timer::after_millis(millis).await;
}

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<peripherals::USB>;
    #[cfg(feature = "chip-rp235xa")]
    TRNG_IRQ => embassy_rp::trng::InterruptHandler<peripherals::TRNG>;
    #[cfg(any(feature = "rp-composite-cyw43-role", feature = "rp2350-zero-2m-composite"))]
    PIO0_IRQ_0 => embassy_rp::pio::InterruptHandler<peripherals::PIO0>;
    #[cfg(feature = "rp-composite-cyw43-role")]
    DMA_IRQ_0 => embassy_rp::dma::InterruptHandler<peripherals::DMA_CH0>, embassy_rp::dma::InterruptHandler<peripherals::DMA_CH1>;
});
#[unsafe(no_mangle)]
unsafe extern "C" fn SWI_IRQ_0() {
    #[cfg(feature = "rp-composite-core-role")]
    if rp_pac::SIO.cpuid().read() == 0 {
        // The Cortex-M pender is core-local. Forward its wake event, never poll
        // core1's executor on core0 or mix with HAL's Flash-parking FIFO.
        cortex_m::asm::sev();
        return;
    }
    unsafe {
        USB_EXECUTOR.on_interrupt();
    }
}
#[cfg(feature = "chip-rp235xa")]
#[unsafe(link_section = ".start_block")]
#[used]
static IMAGE_DEF: embassy_rp::block::Block<3> = {
    use embassy_rp::block::{
        Architecture, Block, Security, item_image_type_exe, item_vector_table,
    };
    let vector = item_vector_table(0x1000_0100);
    Block::new([
        item_image_type_exe(Security::Secure, Architecture::Arm),
        vector[0],
        vector[1],
    ])
};
fn now() -> u32 {
    Instant::now().as_millis() as u32
}

#[cfg(feature = "up-always-present")]
type ActualPresence = manekey::presence::AlwaysPresent;
#[cfg(feature = "up-bootsel-experimental")]
type ActualPresence = manekey_rp::platform::rp::user_interface::RpBootselPresence;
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
struct Clock;
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }
}
#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
type FidoPages = manekey_platform_support::object_media::JournalPages<FlashRef<'static>>;
#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
const _: () = {
    assert!(
        flash_layout::OPENPGP_ROOT.base() + flash_layout::OPENPGP_ROOT.len()
            <= flash_layout::OPENPGP_SNAPSHOTS.base()
    );
    assert!(
        flash_layout::OPENPGP_SNAPSHOTS.base() + flash_layout::OPENPGP_SNAPSHOTS.len()
            <= flash_layout::PIV_ROOT.base()
    );
    assert!(
        flash_layout::PIV_ROOT.base() + flash_layout::PIV_ROOT.len()
            <= flash_layout::PIV_SNAPSHOTS.base()
    );
    assert!(
        flash_layout::PIV_SNAPSHOTS.base() + flash_layout::PIV_SNAPSHOTS.len()
            <= flash_layout::MANAGED_KEYS.base()
    );
    assert!(
        flash_layout::MANAGED_KEYS.base() + flash_layout::MANAGED_KEYS.len()
            <= storage::PIN_STORAGE_REGION.base()
    );
    assert!(
        storage::PIN_STORAGE_REGION.base() + storage::PIN_STORAGE_REGION.len()
            <= storage::STORAGE_REGION.base()
    );
    assert!(
        storage::STORAGE_REGION.base() + storage::STORAGE_REGION.len() <= flash_layout::FLASH_SIZE
    );
};
#[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
type FidoPages = SharedFlashStorage<'static>;
#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
type PinPages = FidoPages;
#[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
type PinPages = SharedPinUvAuthFlashStorage<'static>;
#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
type KeyPages = FidoPages;
#[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
type KeyPages = SharedManagedKeyFlashStorage<'static>;
type Pin =
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<PinPages>, SoftwareClientPinCrypto, Clock>;
type ClassicalKeys = key_store::ClassicalKeys<KeyPages>;
#[cfg(not(any(
    feature = "rp2040-ml-dsa-credential-experimental",
    feature = "rp2350-ml-dsa-credential-experimental"
)))]
type BaseKeys = ClassicalKeys;
#[cfg(any(
    feature = "rp2040-ml-dsa-credential-experimental",
    feature = "rp2350-ml-dsa-credential-experimental"
))]
type BaseKeys =
    manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<ClassicalKeys, MlDsaSignature>;
#[cfg(all(
    any(
        feature = "rp2040-ml-dsa-credential-experimental",
        feature = "rp2350-ml-dsa-credential-experimental"
    ),
    not(feature = "rp2350-composite-task-seed-prf-experimental")
))]
type MlDsaSignature = manekey_rp::platform::rp::crypto::MlDsa;
#[cfg(feature = "rp2350-composite-task-seed-prf-experimental")]
type MlDsaSignature = manekey::ctaphid::credential_signature::SeedPrfSignature<
    manekey_rp::platform::rp::crypto::MlDsa,
>;
#[cfg(not(feature = "rp-composite-fido-ed25519"))]
type Keys = BaseKeys;
#[cfg(feature = "rp-composite-fido-ed25519")]
type Keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<BaseKeys, EdSignature>;
#[cfg(all(
    feature = "rp-composite-fido-ed25519",
    not(feature = "rp2350-composite-task-seed-prf-experimental")
))]
type EdSignature = manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature;
#[cfg(feature = "rp2350-composite-task-seed-prf-experimental")]
type EdSignature = manekey::ctaphid::credential_signature::SeedPrfSignature<
    manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature,
>;
type Fido = TrustedDispatcher<
    FidoPages,
    Presence,
    UnavailableUserVerification,
    Pin,
    Keys,
    Entropy,
    Observer,
>;
#[cfg(not(feature = "rp-composite-direct-role"))]
type Apps = apdu_mailbox::Worker<
    composite::Router,
    Applications,
    { composite::REQUEST },
    { composite::RESPONSE + 2 },
>;
struct Runtime {
    #[cfg(not(feature = "rp-composite-direct-role"))]
    fido: Box<SelectedFido>,
    #[cfg(not(feature = "rp-composite-direct-role"))]
    apps: Box<Apps>,
    presence: Presence,
    #[cfg(not(feature = "rp-composite-cyw43-role"))]
    led: RuntimeLed,
    #[cfg(feature = "rp-composite-cyw43-role")]
    radio: Option<ble_radio::Radio>,
    #[cfg(feature = "rp-composite-cyw43-role")]
    flash: &'static SharedRpFlash<'static>,
}
#[cfg(all(
    not(feature = "rp-composite-cyw43-role"),
    not(feature = "rp-composite-tz-ble-polling-experimental"),
    not(feature = "rp2350-zero-2m-composite")
))]
type RuntimeLed = Output<'static>;
#[cfg(feature = "rp2350-zero-2m-composite")]
type RuntimeLed = zero_led::PresenceLed;
#[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
struct RuntimeLed;
#[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
impl RuntimeLed {
    fn set_level(&mut self, level: Level) {
        let hint = if level == Level::High {
            manekey::presence::PresenceUiHint::TouchRequired
        } else {
            manekey::presence::PresenceUiHint::Idle
        };
        // This public hint is informational; it never authorizes a request.
        unsafe {
            (manekey::security::layout::PRESENCE_UI_HINT_ADDRESS as *mut u32)
                .write_volatile(hint as u32);
        }
    }
    fn set_high(&mut self) {
        self.set_level(Level::High);
    }
    fn set_low(&mut self) {
        self.set_level(Level::Low);
    }
}
#[cfg(feature = "rp-composite-direct-role")]
type SelectedFido = Fido;
#[cfg(not(feature = "rp-composite-direct-role"))]
type SelectedFido = CopiedBackendWorker<Fido>;
#[inline(always)]
fn wrap_fido(fido: Fido) -> SelectedFido {
    #[cfg(feature = "rp-composite-direct-role")]
    {
        fido
    }
    #[cfg(not(feature = "rp-composite-direct-role"))]
    {
        CopiedBackendWorker::new(fido)
    }
}

#[inline(never)]
fn open_fido(
    flash: &'static SharedRpFlash<'static>,
    mut entropy: Entropy,
    presence: Presence,
    setup: bool,
) -> Box<SelectedFido> {
    #[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
    let (records, key_pages, pin_pages) = (
        SharedFlashStorage::new(flash),
        SharedManagedKeyFlashStorage::new(flash),
        SharedPinUvAuthFlashStorage::new(flash),
    );
    #[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
    let (records, key_pages, pin_pages) = (
        FidoPages::new(FlashRef::new(flash), storage::STORAGE_REGION).expect("FIDO region refused"),
        FidoPages::new(FlashRef::new(flash), flash_layout::MANAGED_KEYS)
            .expect("key region refused"),
        FidoPages::new(FlashRef::new(flash), storage::PIN_STORAGE_REGION)
            .expect("PIN region refused"),
    );
    let mut records = Storage::new(records);
    let keys =
        key_store::open_classical(key_pages, &mut records, &mut entropy, SoftwareSha256, setup)
            .expect("FIDO media refused");
    #[cfg(any(
        feature = "rp2040-ml-dsa-credential-experimental",
        feature = "rp2350-ml-dsa-credential-experimental"
    ))]
    #[cfg(not(feature = "rp2350-composite-task-seed-prf-experimental"))]
    let extra_mldsa = manekey_rp::platform::rp::crypto::ml_dsa();
    #[cfg(feature = "rp2350-composite-task-seed-prf-experimental")]
    let extra_mldsa = manekey::ctaphid::credential_signature::SeedPrfSignature(
        manekey_rp::platform::rp::crypto::ml_dsa(),
    );
    #[cfg(any(
        feature = "rp2040-ml-dsa-credential-experimental",
        feature = "rp2350-ml-dsa-credential-experimental"
    ))]
    let keys =
        manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(keys, extra_mldsa);
    #[cfg(feature = "rp-composite-fido-ed25519")]
    #[cfg(not(feature = "rp2350-composite-task-seed-prf-experimental"))]
    let extra_ed = manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default();
    #[cfg(feature = "rp2350-composite-task-seed-prf-experimental")]
    let extra_ed = manekey::ctaphid::credential_signature::SeedPrfSignature(
        manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default(),
    );
    #[cfg(feature = "rp-composite-fido-ed25519")]
    let keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(keys, extra_ed);
    let pin = Pin::new_with_crypto_and_clock(
        JournaledPinUvAuthStorage::new(pin_pages),
        SoftwareClientPinCrypto,
        Clock,
    )
    .with_pin_policy()
    .with_reset_window(0);
    Box::new(wrap_fido(
        TrustedDispatcher::new_with_transports_and_presence_observer(
            records,
            presence,
            UnavailableUserVerification,
            pin,
            keys,
            entropy,
            if cfg!(any(
                feature = "rp-composite-cyw43-role",
                feature = "rp-composite-tz-ble-polling-experimental"
            )) {
                manekey::transport::USB_BLE_TRANSPORTS
            } else {
                &[manekey::transport::USB]
            },
            Observer,
        ),
    ))
}

#[inline(never)]
fn open_applications(
    flash: &'static SharedRpFlash<'static>,
    entropy: Entropy,
    setup: bool,
) -> Applications {
    composite::open(
        flash,
        entropy,
        setup,
        #[cfg(feature = "rp-composite-cooperative-rsa-role")]
        apdu_rsa_live,
    )
    .expect("smartcard media refused")
}

#[cfg(feature = "rp-composite-cooperative-rsa-role")]
fn apdu_rsa_live() -> bool {
    AP_ENDPOINT.request_is_live(now())
}

#[cfg(not(feature = "rp-composite-direct-role"))]
#[inline(never)]
fn make_app_worker(applications: Applications) -> Box<Apps> {
    Box::new(Apps::new(composite::router(), applications))
}

#[inline(never)]
async fn initialize(p: embassy_rp::Peripherals, _spawner: embassy_executor::Spawner) -> Runtime {


    unsafe {
        embedded_alloc::init!(HEAP, HEAP_SIZE);
    }
    static FLASH: StaticCell<SharedRpFlash<'static>> = StaticCell::new();
    let flash = FLASH.init(SharedRpFlash::new(RefCell::new(
        embassy_rp::flash::Flash::new_blocking(p.FLASH),
    )));
    #[cfg(feature = "chip-rp235xa")]
    static RNG: StaticCell<
        RefCell<HmacDrbgEntropy<BoundedRp2350Trng<'static, peripherals::TRNG>>>,
    > = StaticCell::new();
    #[cfg(feature = "chip-rp235xa")]
    let rng = RNG.init(RefCell::new(
        HmacDrbgEntropy::new(BoundedRp2350Trng::new(embassy_rp::trng::Trng::new(
            p.TRNG,
            Irqs,
            Default::default(),
        )))
        .expect("entropy refused"),
    ));
    #[cfg(feature = "chip-rp2040")]
    static RNG: StaticCell<RefCell<HmacDrbgEntropy<RoscEntropy>>> = StaticCell::new();
    #[cfg(feature = "chip-rp2040")]
    let rng = RNG.init(RefCell::new(
        HmacDrbgEntropy::new(RoscEntropy).expect("entropy refused"),
    ));
    let entropy = Entropy::new(rng);
    static PRESENCE: StaticCell<RefCell<ActualPresence>> = StaticCell::new();
    #[cfg(feature = "up-always-present")]
    let actual = manekey::presence::AlwaysPresent;
    #[cfg(feature = "up-bootsel-experimental")]
    let actual = manekey_rp::platform::rp::user_interface::rp_bootsel_presence(p.BOOTSEL);
    #[allow(unused_mut)]
    let mut presence = Presence(PRESENCE.init(RefCell::new(actual)));
    #[cfg(all(
        not(feature = "rp-composite-cyw43-role"),
        not(feature = "rp-composite-tz-ble-polling-experimental"),
        not(feature = "rp2350-zero-2m-composite")
    ))]
    #[allow(unused_mut)]
    let mut led = Output::new(p.PIN_25, Level::Low);
    #[cfg(feature = "rp2350-zero-2m-composite")]
    let mut led = zero_led::PresenceLed::new(p.PIO0, p.PIN_16, Irqs);
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    let mut led = RuntimeLed;
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    tz::start(p.CORE1, flash);
    #[cfg(all(
        feature = "rp-composite-cyw43-role",
        any(
            feature = "rp-composite-physical-bootstrap-role",
            feature = "rp-composite-physical-bootstrap-ecc-role"
        )
    ))]
    let mut radio = ble_radio::prepare(
        &_spawner,
        ble_radio::Hardware::new(
            p.PIN_23, p.PIN_25, p.PIO0, p.PIN_24, p.PIN_29, p.DMA_CH0, p.DMA_CH1,
        ),
    )
    .await;
    #[cfg(all(
        feature = "rp-composite-cyw43-role",
        any(
            feature = "rp-composite-physical-bootstrap-role",
            feature = "rp-composite-physical-bootstrap-ecc-role"
        )
    ))]
    radio.set_led(false).await;
    #[cfg(not(any(
        feature = "rp-composite-physical-bootstrap-role",
        feature = "rp-composite-physical-bootstrap-ecc-role"
    )))]
    let setup = cfg!(feature = "rp-composite-initialize-role");
    #[cfg(any(
        feature = "rp-composite-physical-bootstrap-role",
        feature = "rp-composite-physical-bootstrap-ecc-role"
    ))]
    let setup = if let Ok(fido_state) = composite::check_blank_smartcard_setup(flash) {
        if !presence.begin_confirmation(PresenceCondition::Touch) {
            panic!("bootstrap presence unavailable");
        }
        #[cfg(not(feature = "rp-composite-cyw43-role"))]
        led.set_high();
        #[cfg(feature = "rp-composite-cyw43-role")]
        radio.set_led(true).await;
        let started = Instant::now();
        loop {
            match presence.poll() {
                PresenceStatus::Confirmed => break,
                PresenceStatus::Pending if started.elapsed().as_millis() < 120_000 => {
                    embassy_time::Timer::after_millis(5).await;
                }
                _ => panic!("bootstrap presence denied"),
            }
        }
        presence.cancel();
        #[cfg(not(feature = "rp-composite-cyw43-role"))]
        led.set_low();
        #[cfg(feature = "rp-composite-cyw43-role")]
        radio.set_led(false).await;
        assert!(
            matches!(
                composite::check_blank_smartcard_setup(flash),
                Ok(state) if state == fido_state
            ),
            "bootstrap media changed"
        );
        true
    } else {
        false
    };
    // Reject incompatible smartcard media before FIDO reconciliation can reclaim keys.
    #[cfg(all(
        not(feature = "rp-composite-direct-role"),
        any(
            feature = "rp-composite-cooperative-rsa-role",
            feature = "rp-composite-physical-bootstrap-role",
            feature = "rp-composite-physical-bootstrap-ecc-role",
            feature = "rp2040-compose-fido-piv-existing-experimental",
            feature = "rp2040-compose-fido-openpgp-existing-experimental"
        )
    ))]
    let apps = make_app_worker(open_applications(flash, entropy, setup));
    #[cfg(feature = "rp-composite-direct-role")]
    let apps = open_applications(flash, entropy, setup);
    let fido = open_fido(flash, entropy, presence, setup);
    #[cfg(all(
        not(feature = "rp-composite-direct-role"),
        not(any(
            feature = "rp-composite-cooperative-rsa-role",
            feature = "rp-composite-physical-bootstrap-role",
            feature = "rp-composite-physical-bootstrap-ecc-role",
            feature = "rp2040-compose-fido-piv-existing-experimental",
            feature = "rp2040-compose-fido-openpgp-existing-experimental"
        ))
    ))]
    let apps = make_app_worker(open_applications(flash, entropy, setup));
    #[cfg(feature = "rp-composite-direct-role")]
    {
        direct::initialize(fido, Box::new(apps));
        _spawner.spawn(
            usb::start(
                p.USB,


            )
            .unwrap(),
        );
    }
    #[cfg(all(
        feature = "rp-composite-tz-secure",
        not(feature = "rp-composite-tz-ble-polling-experimental")
    ))]
    tz::start(
        p.CORE1,
        #[cfg(feature = "rp-composite-tz-ble-bond-experimental")]
        flash,
    );
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    tz::mark_applications_ready();
    #[cfg(feature = "rp-composite-task-role")]
    start_usb(
        p.USB,


    );
    #[cfg(feature = "rp-composite-core-role")]
    {
        use embassy_rp::interrupt::{InterruptExt, Priority};
        use embassy_rp::multicore::{Stack, spawn_core1};
        static STACK: StaticCell<Stack<16384>> = StaticCell::new();
        embassy_rp::interrupt::SWI_IRQ_0.set_priority(Priority::P2);
        unsafe { embassy_rp::interrupt::SWI_IRQ_0.enable() };
        let stack = STACK.init(Stack::new());

        // embassy-rp protects the first 32 bytes of the RP2040 core1 stack with its MPU.




        spawn_core1(p.CORE1, stack, move || {

            // Core 1 owns this dedicated stack and its separate watermark state.







            start_usb(
                p.USB,


            );
            loop {
                cortex_m::asm::wfe();
                cortex_m::peripheral::NVIC::pend(rp_pac::Interrupt::SWI_IRQ_0);


            }
        });
    }
    Runtime {
        #[cfg(not(feature = "rp-composite-direct-role"))]
        fido,
        #[cfg(not(feature = "rp-composite-direct-role"))]
        apps,
        presence,
        #[cfg(not(feature = "rp-composite-cyw43-role"))]
        led,
        #[cfg(feature = "rp-composite-cyw43-role")]
        radio: Some({
            #[cfg(any(
                feature = "rp-composite-physical-bootstrap-role",
                feature = "rp-composite-physical-bootstrap-ecc-role"
            ))]
            {
                ble_radio::Radio::Prepared(radio)
            }
            #[cfg(not(any(
                feature = "rp-composite-physical-bootstrap-role",
                feature = "rp-composite-physical-bootstrap-ecc-role"
            )))]
            {
                ble_radio::Radio::Pending(ble_radio::Hardware::new(
                    p.PIN_23, p.PIN_25, p.PIO0, p.PIN_24, p.PIN_29, p.DMA_CH0, p.DMA_CH1,
                ))
            }
        }),
        #[cfg(feature = "rp-composite-cyw43-role")]
        flash,
    }
}

#[cfg(any(feature = "rp-composite-task-role", feature = "rp-composite-core-role"))]
fn start_usb(
    peripheral: embassy_rp::Peri<'static, peripherals::USB>,

) {
    #[cfg(feature = "rp-composite-core-role")]
    assert_eq!(rp_pac::SIO.cpuid().read(), 1);
    #[cfg(feature = "rp-composite-task-role")]
    assert_eq!(rp_pac::SIO.cpuid().read(), 0);
    use embassy_rp::interrupt::{InterruptExt, Priority};
    // Keep the FIFO pause IRQ above the USB executor for Flash's core1 parking.
    embassy_rp::interrupt::SWI_IRQ_0.set_priority(Priority::P2);
    USB_EXECUTOR.start(rp_pac::Interrupt::SWI_IRQ_0).spawn(
        usb::start(
            peripheral,


        )
        .unwrap(),
    );
    #[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
    manekey_rp::platform::rp::flash_media::mark_usb_executor_started();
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
struct PendingNative {
    request: NativeRequest,
    started: u32,
    supported: bool,
}
fn native_owner_selected(owner: manekey::application::ApplicationId) -> bool {
    use manekey::application::ApplicationId;
    match owner {
        ApplicationId::Piv => !cfg!(feature = "rp2040-compose-fido-openpgp-existing-experimental"),
        ApplicationId::OpenPgp => !cfg!(feature = "rp2040-compose-fido-piv-existing-experimental"),
        _ => false,
    }
}
fn execute_native(apps: &mut Applications, request: &NativeRequest) -> Result<(), ObjectError> {
    let session = AuthorizationSession::new(request.owner, 1);
    let reset = matches!(request.command, Command::Reset);
    let scope = session
        .begin(
            if reset {
                Operation::Reset
            } else {
                Operation::Write
            },
            None,
        )
        .map_err(|_| ObjectError::Denied)?;
    let time = Instant::now().as_millis();
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, time, 1000)
        .map_err(|_| ObjectError::Denied)?;
    let grant = flow
        .poll(scope, time)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    #[cfg(not(any(
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental"
    )))]
    let result = manekey_platform_support::composite::native::execute_mixed(
        apps, request, &session, grant, time,
    );
    #[cfg(feature = "rp2040-compose-fido-piv-existing-experimental")]
    let result = manekey_platform_support::native_maintenance::piv(
        &mut apps.piv,
        request,
        &session,
        grant,
        time,
    );
    #[cfg(feature = "rp2040-compose-fido-openpgp-existing-experimental")]
    let result = manekey_platform_support::native_maintenance::openpgp(
        &mut apps.openpgp,
        request,
        &session,
        grant,
        time,
    );


    result
}

#[embassy_executor::main]
async fn main(_spawner: embassy_executor::Spawner) {
    // This combination exceeds the qualified static RAM budget; never start it on hardware.
    #[cfg(feature = "rp2040-composite-mixed-cooperative-cyw43-experimental")]
    if core::hint::black_box(true) {
        loop {
            cortex_m::asm::wfi();
        }
    }


    #[cfg(all(feature = "chip-rp235xa", not(feature = "rp-composite-tz-secure")))]
    arm_security::configure_rp2350_normal_access();
    let mut runtime = initialize(embassy_rp::init(Default::default()), _spawner).await;
    #[cfg(feature = "rp-composite-cyw43-role")]
    _spawner.spawn(ble_radio::radio_task(runtime.radio.take().unwrap(), runtime.flash).unwrap());
    let mut native: Option<PendingNative> = None;


    defmt::info!("Composite runtime ready");
    loop {
        #[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
        tz::pump_bond_update();





        #[cfg(not(feature = "rp-composite-direct-role"))]
        runtime
            .fido
            .pump_once(&FIDO_ENDPOINT)
            .expect("FIDO mailbox stopped");
        #[cfg(not(feature = "rp-composite-direct-role"))]
        runtime
            .apps
            .pump(&AP_ENDPOINT, now)
            .expect("APDU mailbox stopped");
        if native.is_none() {
            #[cfg(feature = "rp-composite-shared-arbiter-role")]
            let next_native = usb::take_native_reserved();
            #[cfg(not(feature = "rp-composite-shared-arbiter-role"))]
            let next_native = NATIVE.take().map(|request| (request, false));
            if let Some((request, ingress_busy)) = next_native {
                // A USB cancel may clear the queue before the thread releases
                // its presence borrow. Keep Direct HID excluded through cleanup.
                #[cfg(feature = "rp-composite-direct-role")]
                NATIVE_ACTIVE.store(true, Ordering::Release);
                if !native_owner_selected(request.owner)
                    || ingress_busy
                    || AP_BUSY.load(Ordering::Acquire)
                    || FIDO_BUSY.load(Ordering::Acquire)
                {
                    let (owner, ticket) = (request.owner, request.ticket);
                    drop(request);
                    NATIVE.complete(owner, ticket, Status::Denied);
                    #[cfg(any(
                        feature = "rp-composite-direct-role",
                        feature = "rp-composite-shared-arbiter-role"
                    ))]
                    NATIVE_ACTIVE.store(false, Ordering::Release);
                } else {
                    let condition = if matches!(request.command, Command::Reset) {
                        PresenceCondition::HoldMillis(5000)
                    } else {
                        PresenceCondition::Touch
                    };
                    #[cfg(feature = "up-always-present")]
                    let supported = true;
                    #[cfg(feature = "up-bootsel-experimental")]
                    let supported = runtime.presence.begin_confirmation(condition);
                    #[cfg(feature = "up-always-present")]
                    let _ = condition;
                    native = Some(PendingNative {
                        request,
                        started: now(),
                        supported,
                    });
                }
            }
        }
        let mut completed = None;
        if let Some(pending) = &native {
            let live = NATIVE.is_live(pending.request.owner, pending.request.ticket);
            #[cfg(feature = "up-always-present")]
            let confirmed = true;
            #[cfg(feature = "up-bootsel-experimental")]
            let confirmed = runtime.presence.poll() == PresenceStatus::Confirmed;
            if !live || !pending.supported || now().wrapping_sub(pending.started) >= 60_000 {
                completed = Some(Status::Denied);
            } else if confirmed {
                #[cfg(not(feature = "rp-composite-cyw43-role"))]
                runtime.led.set_low();
                #[cfg(feature = "rp-composite-cyw43-role")]
                NATIVE_LED.store(false, Ordering::Release);
                let result =
                    NATIVE.commit_if_live(pending.request.owner, pending.request.ticket, || {
                        #[cfg(feature = "rp-composite-direct-role")]
                        {
                            direct::with_idle_apps(|apps| execute_native(apps, &pending.request))
                        }
                        #[cfg(not(feature = "rp-composite-direct-role"))]
                        {
                            runtime
                                .apps
                                .idle_context(&AP_ENDPOINT)
                                .ok_or(ObjectError::Denied)
                                .and_then(|apps| execute_native(apps, &pending.request))
                        }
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
            runtime.presence.cancel();
            let (owner, ticket) = (pending.request.owner, pending.request.ticket);
            drop(pending);
            NATIVE.complete(owner, ticket, status);
            #[cfg(any(
                feature = "rp-composite-direct-role",
                feature = "rp-composite-shared-arbiter-role"
            ))]
            NATIVE_ACTIVE.store(false, Ordering::Release);
        }
        #[cfg(not(feature = "rp-composite-cyw43-role"))]
        runtime
            .led
            .set_level(if native.is_some() || FIDO_LED.load(Ordering::Acquire) {
                Level::High
            } else {
                Level::Low
            });
        #[cfg(feature = "rp-composite-cyw43-role")]
        NATIVE_LED.store(native.is_some(), Ordering::Release);
        Timer::after_millis(1).await;
    }
}
