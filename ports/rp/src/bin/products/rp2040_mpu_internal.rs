
#![no_std]
#![no_main]
#[cfg(all(
    feature = "rp2040-mpu-composite-experimental",
    not(any(
        any()                                      ,
        feature = "rp2040-mpu-composite-bootstrap-role"
    ))
))]
compile_error!(
    "RP2040 MPU composite is incomplete: stack layout, admission and initialization remain unqualified"
);
#[cfg(all(
    feature = "rp2040-mpu-composite-experimental",
    feature = "rp2040-mpu-ble"
))]
compile_error!("RP2040 MPU composite BLE is not qualified");
#[cfg(all(feature = "rp2040-mpu-cyw43-ui", feature = "rp2040-mpu-ble"))]
compile_error!("select one CYW43 owner");
#[cfg(feature = "rp2040-mpu-cyw43-ui")]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'W' => (),
    _ => panic!("RP2040 MPU CYW43-only UI is not qualified"),
};
#[cfg(all(
    feature = "rp2040-mpu-flash-384k-experimental",
    feature = "rp2040-mpu-cyw43-ui"
))]
compile_error!("RP2040 MPU 384 KiB Flash window excludes CYW43 UI");
#[cfg(all(
    feature = "rp2040-mpu-composite-split-window-experimental",
    feature = "rp2040-mpu-ble"
))]
compile_error!("RP2040 MPU split window and BLE both use region 6");








#[cfg(all(
    feature = "rp2040-mpu-composite-bootstrap-role",
    any(
        feature = "up-always-present",
        feature = "rp-flash-managed-key-setup",
        feature = "rp-composite-initialize-role"
    )
))]
compile_error!("MPU bootstrap requires physical user presence");
#[cfg(all(
    feature = "rp2040-mpu-composite-bootstrap-ecc",
    feature = "rp-composite-restartable-rsa-role"
))]
compile_error!("MPU ECC and RSA profiles cannot be combined");
#[cfg(not(any(
    feature = "up-always-present",
    all(feature = "up-bootsel-experimental", feature = "board-ui-experimental")
)))]
compile_error!("select explicit Always UP or BOOTSEL with the board LED UI");
#[cfg(any(
    feature = "dual-core-transport",
    feature = "single-core-task-transport"
))]
compile_error!(
    "RP2040 MPU product owns a single-core cooperative SVC runtime, not a mailbox worker"
);
use core::cell::RefCell;





use defmt_rtt as _;
use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::{bind_interrupts, peripherals};


use manekey::{
    boundary::{arm_m_frontend::Workspace, arm_m_mpu},
    ctaphid::{
        crypto::SoftwareClientPinCrypto,
        entropy::HmacDrbgEntropy,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::{TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    security::{SharedMemoryRegion, trusted_status},
    transport::usb::embassy::privileged_pump::{self as usb, BulkPacket},
};
use manekey_rp::platform::rp::{
    entropy::RoscEntropy,
    storage::{SharedFlashStorage, SharedPinUvAuthFlashStorage, SharedRpFlash},
};
use panic_probe as _;
use static_cell::StaticCell;
#[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
#[path = "rp2040_mpu_maintenance.rs"]
mod maintenance;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
use manekey::frontend::apdu::ApduHandler;
#[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
use manekey::security::dispatch_trusted_call_from_shared;







#[cfg(all(
    feature = "rp2040-mpu-composite-experimental",
    not(any()                                 )
))]
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();






#[cfg(feature = "rp2040-mpu-composite-experimental")]
type CardEntropy = HmacDrbgEntropy<RoscEntropy>;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
static CARD_ENTROPY: StaticCell<RefCell<CardEntropy>> = StaticCell::new();
#[cfg(feature = "rp2040-mpu-composite-experimental")]
type CardHandler = manekey::boundary::direct_apdu::DirectApdu<
    manekey_rp::platform::rp::composite::Router,
    manekey_rp::platform::rp::composite::Applications,
>;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
static CARD_HANDLER: StaticCell<CardHandler> = StaticCell::new();
#[cfg(feature = "rp2040-mpu-composite-experimental")]
static mut CARD_HANDLER_PTR: *mut CardHandler = core::ptr::null_mut();
#[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
fn bootstrap_setup(
    flash: &'static SharedRpFlash<'static>,
    presence: &mut Presence,
    observer: &mut Observer,
) -> bool {
    use manekey::ctaphid::managed_key_open::SetupState;
    use manekey::presence::{
        PresenceCondition, PresenceEvent, PresenceObserver, PresenceReason, PresenceStatus,
        PresenceUiHint, UserPresence,
    };
    use manekey_rp::platform::rp::composite::check_blank_smartcard_setup;

    if !matches!(check_blank_smartcard_setup(flash), Ok(SetupState::Blank)) {
        return false;
    }
    assert!(
        presence.begin_confirmation(PresenceCondition::Touch),
        "bootstrap presence unavailable"
    );
    observer.on_presence_event(PresenceEvent::WaitStarted {
        reason: PresenceReason::Other,
        ui_hint: PresenceUiHint::TouchRequired,
    });
    let started = embassy_time::Instant::now();
    let confirmed = loop {
        #[cfg(feature = "rp2040-mpu-ble")]
        unsafe {
            ble::pump()
        };
        #[cfg(feature = "rp2040-mpu-cyw43-ui")]
        unsafe {
            cyw43_ui::pump()
        };
        match presence.poll() {
            PresenceStatus::Confirmed => break true,
            PresenceStatus::Pending if started.elapsed().as_millis() < 120_000 => {
                cortex_m::asm::nop()
            }
            _ => break false,
        }
    };
    presence.cancel();
    observer.on_presence_event(if confirmed {
        PresenceEvent::Confirmed {
            reason: PresenceReason::Other,
            ui_hint: PresenceUiHint::TouchConfirmed,
        }
    } else {
        PresenceEvent::TimedOut {
            reason: PresenceReason::Other,
            ui_hint: PresenceUiHint::Attention,
        }
    });
    assert!(confirmed, "bootstrap presence denied");
    assert!(
        matches!(check_blank_smartcard_setup(flash), Ok(SetupState::Blank)),
        "bootstrap media changed"
    );
    true
}
#[cfg(feature = "rp2040-mpu-composite-experimental")]
static mut CARD_PRIVATE: manekey::boundary::apdu_gateway::PrivateWorkspace =
    manekey::boundary::apdu_gateway::PrivateWorkspace::new();
#[cfg(feature = "rp2040-mpu-composite-experimental")]
type CardGate = manekey::boundary::arm_apdu_gateway::ArmApduGateway<
    'static,
    manekey::boundary::arm_m_mpu::SvcApduCallGate<14>,
>;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
type CardExternal = manekey::frontend::ingress::external_apdu::ExternalApdu<CardGate, 4096>;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
type CardRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    CardExternal,
>;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
const COMPOSITE_CCID_MAX: usize = 4108;
#[cfg(feature = "rp2040-mpu-composite-experimental")]
const _: () = assert!(COMPOSITE_CCID_MAX >= manekey::frontend::ccid::CCID_HEADER_LEN + 4096 + 2);
#[cfg(feature = "rp2040-mpu-composite-experimental")]
#[repr(C)]
struct CompositeShared {
    frontend: core::mem::MaybeUninit<Workspace<CardRouter, COMPOSITE_CCID_MAX>>,
    apdu: core::mem::MaybeUninit<manekey::boundary::arm_apdu_gateway::ArmApduWorkspace>,
}
bind_interrupts!(struct Irqs { USBCTRL_IRQ => embassy_rp::usb::InterruptHandler<peripherals::USB>; });
#[cfg(any(feature = "rp2040-mpu-ble", feature = "rp2040-mpu-cyw43-ui"))]
bind_interrupts!(struct BleIrqs {
    PIO0_IRQ_0 => embassy_rp::pio::InterruptHandler<peripherals::PIO0>;
    DMA_IRQ_0 => embassy_rp::dma::InterruptHandler<peripherals::DMA_CH0>, embassy_rp::dma::InterruptHandler<peripherals::DMA_CH1>;
});
#[cfg(feature = "rp2040-mpu-ble")]
#[path = "ble/pico_cyw43_privileged_pump.rs"]
mod ble;
#[cfg(feature = "rp2040-mpu-cyw43-ui")]
#[path = "rp2040_mpu_cyw43_ui.rs"]
mod cyw43_ui;












#[cfg(feature = "up-always-present")]
type Presence = manekey::presence::AlwaysPresent;
#[cfg(all(
    not(feature = "up-always-present"),
    feature = "up-bootsel-experimental"
))]
type Presence = manekey_rp::platform::rp::user_interface::RpBootselPresence;
#[cfg(all(feature = "board-ui-experimental", feature = "rp2040-mpu-ble"))]
type Observer = ble::PresenceObserver;
#[cfg(feature = "rp2040-mpu-cyw43-ui")]
type Observer = cyw43_ui::Observer;
#[cfg(all(
    feature = "board-ui-experimental",
    not(any(feature = "rp2040-mpu-ble", feature = "rp2040-mpu-cyw43-ui"))
))]
type Observer = manekey::user_interface::UiPresenceObserver<
    manekey::presence::NoPresenceObserver,
    manekey_rp::platform::rp::user_interface::RpGpio25Led,
>;
#[cfg(not(feature = "board-ui-experimental"))]
type Observer = manekey::presence::NoPresenceObserver;


#[cfg(all())]
type ClassicalKeys = manekey_rp::platform::rp::key_store::ClassicalKeys<
    manekey_rp::platform::rp::managed_flash::SharedManagedKeyFlashStorage<'static>,
>;
#[cfg(not(feature = "rp-ml-dsa-credential-experimental"))]
type BaseKeys = ClassicalKeys;
#[cfg(feature = "rp-ml-dsa-credential-experimental")]
type BaseKeys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    ClassicalKeys,
    manekey_rp::platform::rp::crypto::MlDsa,
>;
#[cfg(not(feature = "rp-composite-fido-ed25519"))]
type Keys = BaseKeys;
#[cfg(feature = "rp-composite-fido-ed25519")]
type Keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    BaseKeys,
    manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature,
>;
struct Clock;
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
type Pin = StoredPinUvAuthProvider<
    JournaledPinUvAuthStorage<SharedPinUvAuthFlashStorage<'static>>,
    SoftwareClientPinCrypto,
    Clock,
>;
type Dispatcher = TrustedDispatcher<
    SharedFlashStorage<'static>,
    Presence,
    UnavailableUserVerification,
    Pin,
    Keys,
    HmacDrbgEntropy<RoscEntropy>,
    Observer,
>;
struct Kernel {
    dispatcher: Dispatcher,
    uart: embassy_rp::uart::Uart<'static, embassy_rp::uart::Blocking>,
}
static FLASH: StaticCell<SharedRpFlash<'static>> = StaticCell::new();
#[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
static KERNEL: StaticCell<Kernel> = StaticCell::new();
#[cfg(feature = "rp2040-mpu-composite-experimental")]
static KERNEL: StaticCell<core::mem::MaybeUninit<Kernel>> = StaticCell::new();
static mut KERNEL_PTR: *mut Kernel = core::ptr::null_mut();
#[cfg(not(any(
    feature = "experimental-large-message-buffers",
    feature = "rp2040-mpu-composite-experimental"
)))]
#[repr(C, align(16384))]
struct Shared(core::mem::MaybeUninit<Workspace>);
#[cfg(all(
    feature = "rp2040-mpu-composite-experimental",
    not(feature = "rp2040-mpu-composite-wide-window")
))]
#[repr(C, align(32768))]
struct Shared([core::mem::MaybeUninit<u8>; 32768]);
#[cfg(all(
    feature = "rp2040-mpu-composite-wide-window",
    not(feature = "rp2040-mpu-composite-split-window-experimental")
))]
#[repr(C, align(65536))]
struct Shared([core::mem::MaybeUninit<u8>; 65536]);
#[cfg(feature = "rp2040-mpu-composite-split-window-experimental")]
#[repr(C, align(16384))]
struct Shared([core::mem::MaybeUninit<u8>; 49152]);
#[cfg(all(
    feature = "experimental-large-message-buffers",
    not(feature = "rp2040-mpu-composite-experimental")
))]
#[repr(C, align(32768))]

struct Shared([core::mem::MaybeUninit<u8>; 65536]);
#[cfg(not(any(
    feature = "experimental-large-message-buffers",
    feature = "rp2040-mpu-composite-experimental"
)))]
#[cfg_attr(
    feature = "rp-flash-managed-keys",
    unsafe(link_section = ".mpu_shared")
)]
static mut SHARED_DATA: Shared = Shared(core::mem::MaybeUninit::uninit());
#[cfg(all(
    feature = "experimental-large-message-buffers",
    not(feature = "rp2040-mpu-composite-experimental")
))]
#[cfg_attr(
    feature = "rp-flash-managed-keys",
    unsafe(link_section = ".mpu_shared")
)]
static mut SHARED_DATA: Shared = Shared([core::mem::MaybeUninit::uninit(); 65536]);
#[cfg(all(
    feature = "rp2040-mpu-composite-experimental",
    not(feature = "rp2040-mpu-composite-wide-window")
))]
#[cfg_attr(
    feature = "rp-flash-managed-keys",
    unsafe(link_section = ".mpu_shared")
)]
static mut SHARED_DATA: Shared = Shared([core::mem::MaybeUninit::uninit(); 32768]);
#[cfg(all(
    feature = "rp2040-mpu-composite-wide-window",
    not(feature = "rp2040-mpu-composite-split-window-experimental")
))]
#[cfg_attr(
    feature = "rp-flash-managed-keys",
    unsafe(link_section = ".mpu_shared")
)]
static mut SHARED_DATA: Shared = Shared([core::mem::MaybeUninit::uninit(); 65536]);
#[cfg(feature = "rp2040-mpu-composite-split-window-experimental")]
#[cfg_attr(
    feature = "rp-flash-managed-keys",
    unsafe(link_section = ".mpu_shared")
)]
static mut SHARED_DATA: Shared = Shared([core::mem::MaybeUninit::uninit(); 49152]);
#[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
#[repr(C, align(32768))]
struct Stack([u8; 32768]);
#[cfg(feature = "rp2040-mpu-composite-experimental")]
#[repr(C, align(16384))]
struct Stack([u8; 16384]);
#[cfg_attr(feature = "rp-flash-managed-keys", unsafe(link_section = ".mpu_stack"))]
static mut USER_STACK: Stack = Stack([0; core::mem::size_of::<Stack>()]);
const SHARED_SIZE: u32 = if cfg!(feature = "rp2040-mpu-composite-experimental") {
    if cfg!(feature = "rp2040-mpu-composite-split-window-experimental") {
        49152
    } else if cfg!(feature = "rp2040-mpu-composite-wide-window") {
        65536
    } else {
        32768
    }
} else if cfg!(feature = "experimental-large-message-buffers") {
    65536
} else {
    16384
};
const _: () = assert!(core::mem::size_of::<Workspace>() <= SHARED_SIZE as usize);
const _: () = assert!(core::mem::size_of::<Shared>() == SHARED_SIZE as usize);
#[cfg(feature = "rp2040-mpu-composite-experimental")]
const _: () = assert!(core::mem::size_of::<CompositeShared>() <= SHARED_SIZE as usize);




















unsafe extern "C" {
    static _stack_end: u8;
    static _stack_start: u8;
}

fn shared() -> SharedMemoryRegion {
    let start = core::ptr::addr_of_mut!(SHARED_DATA) as u32;
    SharedMemoryRegion {
        start,
        end: start + SHARED_SIZE,
    }
}
fn stack() -> (u32, u32) {
    let start = core::ptr::addr_of_mut!(USER_STACK) as u32;
    (start, start + core::mem::size_of::<Stack>() as u32)
}
/// # Safety
/// Privileged startup only with exclusive disabled MPU ownership and aligned regions matching the intended priority layout.
unsafe fn region(index: u32, base: u32, log2: u32, access: u32, xn: bool) {
    assert!(log2 >= 8);
    let value = arm_m_mpu::normal_region_rasr(base, log2, access, xn).unwrap();
    let mpu = unsafe { &*cortex_m::peripheral::MPU::PTR };
    unsafe {
        mpu.rnr.write(index);
        mpu.rbar.write(base);
        mpu.rasr.write(value);
    }
}
#[cfg(feature = "rp2040-mpu-composite-experimental")]
#[inline(never)]
unsafe fn init_composite_frontend() {
    let shared = core::ptr::addr_of_mut!(SHARED_DATA).cast::<CompositeShared>();
    unsafe {
        let apdu = &mut *core::ptr::addr_of_mut!((*shared).apdu);
        let apdu = apdu.write(manekey::boundary::arm_apdu_gateway::ArmApduWorkspace::new());
        let gate = manekey::boundary::arm_m_mpu::SvcApduCallGate::<14>::new();
        let gateway = manekey::boundary::arm_apdu_gateway::ArmApduGateway::with_gate(gate, apdu);
        let external = manekey::frontend::ingress::external_apdu::ExternalApdu::new(gateway);
        let router = manekey::frontend::ingress::external_apdu::ccid_three_app_router_with_external(
            external,
        );
        Workspace::init_in_place(&mut *core::ptr::addr_of_mut!((*shared).frontend), router);
    }
}
#[cfg(feature = "rp2040-mpu-composite-experimental")]
#[inline(never)]
fn init_card_handler(flash: &'static SharedRpFlash<'static>, setup: bool) {
    let entropy = CARD_ENTROPY.init(RefCell::new(HmacDrbgEntropy::new(RoscEntropy).unwrap()));
    let entropy = manekey_rp::platform::rp::composite::Entropy::new(entropy);










    let apps = manekey_rp::platform::rp::composite::open(flash, entropy, setup)
        .expect("existing smartcard media");
    let handler = CARD_HANDLER.init_with(|| {
        manekey::boundary::direct_apdu::DirectApdu::new(
            manekey_rp::platform::rp::composite::router(),
            apps,
        )
    });
    unsafe {
        CARD_HANDLER_PTR = handler;
    }
}
#[inline(never)]
#[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
fn init_kernel(
    flash: &'static SharedRpFlash<'static>,
    presence: Presence,
    observer: Observer,
    uart: embassy_rp::uart::Uart<'static, embassy_rp::uart::Blocking>,
    setup: bool,

) -> &'static mut Kernel {
    KERNEL.init_with(|| {
        let mut storage = Storage::new(SharedFlashStorage::new(flash));
        let mut entropy = HmacDrbgEntropy::new(RoscEntropy).unwrap();
        #[cfg(all())]
        let classical_keys = manekey_rp::platform::rp::key_store::open_classical(
            manekey_rp::platform::rp::managed_flash::SharedManagedKeyFlashStorage::new(flash),
            &mut storage,
            &mut entropy,
            manekey::ctaphid::hash::SoftwareSha256,
            setup || cfg!(feature = "rp-flash-managed-key-setup"),
        )
        .expect("RP managed keys");
        #[cfg(feature = "rp-ml-dsa-credential-experimental")]
        let keys = BaseKeys::new(classical_keys, manekey_rp::platform::rp::crypto::ml_dsa());
        #[cfg(not(feature = "rp-ml-dsa-credential-experimental"))]
        let keys = classical_keys;
        #[cfg(feature = "rp-composite-fido-ed25519")]
        let keys = Keys::new(
            keys,
            manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default(),
        );
        Kernel {
            dispatcher: TrustedDispatcher::new_with_transports_and_presence_observer(
                storage,
                presence,
                UnavailableUserVerification,
                Pin::new_with_crypto_and_clock(
                    JournaledPinUvAuthStorage::new(SharedPinUvAuthFlashStorage::new(flash)),
                    SoftwareClientPinCrypto,
                    Clock,
                ),
                keys,
                entropy,
                if cfg!(feature = "rp2040-mpu-ble") {
                    manekey::transport::USB_BLE_TRANSPORTS
                } else {
                    manekey::transport::USB_TRANSPORTS
                },
                observer,
            ),
            uart,
        }
    })
}
#[inline(never)]
#[cfg(feature = "rp2040-mpu-composite-experimental")]
fn init_kernel(
    flash: &'static SharedRpFlash<'static>,
    presence: Presence,
    observer: Observer,
    uart: embassy_rp::uart::Uart<'static, embassy_rp::uart::Blocking>,
    setup: bool,

) -> &'static mut Kernel {
    let kernel = KERNEL.init(core::mem::MaybeUninit::uninit());
    let pointer = kernel.as_mut_ptr();

    unsafe {
        let dispatcher = &mut *core::ptr::addr_of_mut!((*pointer).dispatcher)
            .cast::<core::mem::MaybeUninit<Dispatcher>>();
        TrustedDispatcher::try_initialize_in_place_with_storage_and_observer(
            dispatcher,
            |slot| {
                Storage::initialize_in_place(slot, |backend| {
                    backend.write(SharedFlashStorage::new(flash))
                })
            },
            presence,
            UnavailableUserVerification,
            Pin::new_with_crypto_and_clock(
                JournaledPinUvAuthStorage::new(SharedPinUvAuthFlashStorage::new(flash)),
                SoftwareClientPinCrypto,
                Clock,
            ),
            |storage, entropy| {
                #[cfg(all())]
                let classical_keys = manekey_rp::platform::rp::key_store::open_classical(
                    manekey_rp::platform::rp::managed_flash::SharedManagedKeyFlashStorage::new(
                        flash,
                    ),
                    storage,
                    entropy,
                    manekey::ctaphid::hash::SoftwareSha256,
                    setup || cfg!(feature = "rp-flash-managed-key-setup"),
                )?;


                #[cfg(feature = "rp-ml-dsa-credential-experimental")]
                let keys =
                    BaseKeys::new(classical_keys, manekey_rp::platform::rp::crypto::ml_dsa());
                #[cfg(not(feature = "rp-ml-dsa-credential-experimental"))]
                let keys = classical_keys;
                #[cfg(feature = "rp-composite-fido-ed25519")]
                let keys = Keys::new(
                    keys,
                    manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default(),
                );
                Ok::<_, manekey::ctaphid::managed_key_store::ManagedKeyError>(keys)
            },
            HmacDrbgEntropy::new(RoscEntropy).unwrap(),
            if cfg!(feature = "rp2040-mpu-ble") {
                manekey::transport::USB_BLE_TRANSPORTS
            } else {
                manekey::transport::USB_TRANSPORTS
            },
            observer,
        )
        .expect("RP managed keys");
        core::ptr::addr_of_mut!((*pointer).uart).write(uart);
        kernel.assume_init_mut()
    }
}
#[cortex_m_rt::entry]
/// Single-core privileged startup with reserved kernel/shared/stack regions and exclusive HAL/Flash ownership.
/// CPU MPU does not isolate DMA masters; delegated transfers must use privileged-owned buffers.
fn main() -> ! {


    #[cfg(feature = "rp2040-mpu-composite-experimental")]

    unsafe {
        embedded_alloc::init!(
            HEAP,
            if cfg!(feature = "rp2040-mpu-composite-split-window-experimental") {
                72 * 1024
            } else if cfg!(feature = "rp2040-mpu-composite-wide-window") {
                80 * 1024
            } else {
                96 * 1024
            }
        );
    }

    unsafe {
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(SHARED_DATA).cast::<u8>(),
            0,
            SHARED_SIZE as usize,
        );
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(USER_STACK).cast::<u8>(),
            0,
            core::mem::size_of::<Stack>(),
        );
        #[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
        Workspace::init_in_place(
            &mut *core::ptr::addr_of_mut!(SHARED_DATA).cast::<core::mem::MaybeUninit<Workspace>>(),
            manekey::frontend::fido_apdu::FidoApduFrontend::new_ccid(0),
        );
        #[cfg(feature = "rp2040-mpu-composite-experimental")]
        {


            init_composite_frontend();


        }
    }
    let p = embassy_rp::init(Default::default());
    let mut config = embassy_rp::uart::Config::default();
    config.baudrate = 115200;
    let mut uart = embassy_rp::uart::Uart::new_blocking(p.UART0, p.PIN_0, p.PIN_1, config);
    uart.blocking_write(if cfg!(feature = "up-always-present") {
        b"MK RP2040 MPU boot Always-UP\r\n"
    } else {
        b"MK RP2040 MPU boot Physical-UP\r\n"
    })
    .unwrap();
    let mut flash = Flash::<_, Blocking, { 2 * 1024 * 1024 }>::new_blocking(p.FLASH);
    let mut id = [0; 8];
    flash.blocking_unique_id(&mut id).unwrap();


    #[cfg(feature = "up-always-present")]
    let presence = manekey::presence::AlwaysPresent;
    #[cfg(not(feature = "up-always-present"))]
    let mut presence = manekey_rp::platform::rp::user_interface::rp_bootsel_presence(p.BOOTSEL);
    #[cfg(all(feature = "board-ui-experimental", feature = "rp2040-mpu-ble"))]
    #[allow(unused_mut)]
    let mut observer = ble::presence_observer();
    #[cfg(feature = "rp2040-mpu-cyw43-ui")]
    let mut observer = cyw43_ui::observer();
    #[cfg(all(
        feature = "board-ui-experimental",
        not(any(feature = "rp2040-mpu-ble", feature = "rp2040-mpu-cyw43-ui"))
    ))]
    let mut observer = Observer::new(
        manekey::presence::NoPresenceObserver,
        manekey_rp::platform::rp::user_interface::RpGpio25Led::new(p.PIN_25),
    );
    #[cfg(not(feature = "board-ui-experimental"))]
    let observer = manekey::presence::NoPresenceObserver;
    let flash = FLASH.init(SharedRpFlash::new(RefCell::new(flash)));
    #[cfg(feature = "rp2040-mpu-cyw43-ui")]
    {
        cyw43_ui::start(cyw43_ui::Hardware {
            pwr: p.PIN_23,
            cs: p.PIN_25,
            pio: p.PIO0,
            dio: p.PIN_24,
            clk: p.PIN_29,
            dma_tx: p.DMA_CH0,
            dma_rx: p.DMA_CH1,
        });
        let started = embassy_time::Instant::now();
        while !cyw43_ui::ready() {
            assert!(
                started.elapsed().as_millis() < 30_000,
                "CYW43 UI unavailable"
            );
            unsafe { cyw43_ui::pump() };
        }
    }
    #[cfg(all(
        feature = "rp2040-mpu-ble",
        feature = "rp2040-mpu-composite-bootstrap-role"
    ))]
    {
        ble::start(
            ble::Hardware {
                pwr: p.PIN_23,
                cs: p.PIN_25,
                pio: p.PIO0,
                dio: p.PIN_24,
                clk: p.PIN_29,
                dma_tx: p.DMA_CH0,
                dma_rx: p.DMA_CH1,
            },
            flash,
        );
        let started = embassy_time::Instant::now();
        while !ble::bootstrap_ui_ready() {
            assert!(
                started.elapsed().as_millis() < 30_000,
                "CYW43 bootstrap UI unavailable"
            );
            unsafe { ble::pump() };
        }
    }
    #[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
    let setup = bootstrap_setup(flash, &mut presence, &mut observer);
    #[cfg(not(feature = "rp2040-mpu-composite-bootstrap-role"))]
    let setup = false;
    #[cfg(feature = "rp2040-mpu-composite-experimental")]
    {


        init_card_handler(flash, setup);


    }
    let kernel = init_kernel(
        flash,
        presence,
        observer,
        uart,
        setup,


    );
    let kernel_start = kernel as *mut Kernel as u32;
    let kernel_end = kernel_start + core::mem::size_of::<Kernel>() as u32;
    assert!(kernel_end <= shared().start || kernel_start >= shared().end);
    unsafe {
        KERNEL_PTR = kernel;
    }
    #[cfg(all(
        feature = "rp2040-mpu-ble",
        feature = "rp2040-mpu-composite-bootstrap-role"
    ))]
    ble::finish_bootstrap();
    #[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
    usb::start(
        embassy_rp::usb::Driver::new(p.USB, Irqs),
        "ManeKey RP2040 MPU",
        "rp2040-mpu",
    );
    #[cfg(all(
        feature = "rp2040-mpu-composite-experimental",
        not(feature = "rp2040-mpu-composite-bootstrap-role")
    ))]
    usb::start_with_ccid_max(
        embassy_rp::usb::Driver::new(p.USB, Irqs),
        "ManeKey Pico MPU 3AP Diagnostic",
        "rp2040-mpu-3ap-diagnostic",
        COMPOSITE_CCID_MAX as u32,
    );
    #[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
    usb::start_with_ccid_handler(
        embassy_rp::usb::Driver::new(p.USB, Irqs),
        if cfg!(any()                                                ) {
            "ManeKey Pico MPU 3AP Bootstrap Diagnostic"
        } else {
            "ManeKey Pico MPU 3AP"
        },
        if cfg!(any()                                                ) {
            "rp2040-mpu-3ap-bootstrap-diagnostic"
        } else {
            "rp2040-mpu-3ap"
        },
        COMPOSITE_CCID_MAX as u32,
        maintenance::handler(),
    );
    #[cfg(all(
        feature = "rp2040-mpu-ble",
        not(feature = "rp2040-mpu-composite-bootstrap-role")
    ))]
    ble::start(
        ble::Hardware {
            pwr: p.PIN_23,
            cs: p.PIN_25,
            pio: p.PIO0,
            dio: p.PIN_24,
            clk: p.PIN_29,
            dma_tx: p.DMA_CH0,
            dma_rx: p.DMA_CH1,
        },
        flash,
    );
    unsafe {
        let mpu = &*cortex_m::peripheral::MPU::PTR;
        assert_eq!((mpu._type.read() >> 8) & 255, 8);
        mpu.ctrl.write(0);
        for i in 0..8 {
            mpu.rnr.write(i);
            mpu.rasr.write(0);
        }

        region(0, 0x10000000, 21, 1, false);


        region(1, 0x20000000, 19, 1, false);
        region(2, 0x10000000, 20, 6, false);
        #[cfg(feature = "rp2040-mpu-flash-384k-experimental")]
        {

            mpu.rnr.write(2);
            mpu.rasr
                .write(arm_m_mpu::normal_region_rasr(0x10000000, 20, 6, false).unwrap() | 0xf800);
        }

        #[cfg(all(
            feature = "experimental-large-message-buffers",
            not(feature = "rp2040-mpu-composite-experimental")
        ))]
        {
            region(3, shared().start, 15, 3, true);
            region(6, shared().start + 32768, 15, 3, true);
        }
        #[cfg(not(any(
            feature = "experimental-large-message-buffers",
            feature = "rp2040-mpu-composite-experimental"
        )))]
        region(3, shared().start, 14, 3, true);
        #[cfg(all(
            feature = "rp2040-mpu-composite-experimental",
            not(feature = "rp2040-mpu-composite-split-window-experimental")
        ))]
        region(
            3,
            shared().start,
            if cfg!(feature = "rp2040-mpu-composite-wide-window") {
                16
            } else {
                15
            },
            3,
            true,
        );
        #[cfg(feature = "rp2040-mpu-composite-split-window-experimental")]
        {
            region(3, shared().start, 15, 3, true);
            region(6, shared().start + 32768, 14, 3, true);
        }
        region(
            4,
            stack().0,
            if cfg!(feature = "rp2040-mpu-composite-experimental") {
                14
            } else {
                15
            },
            3,
            true,
        );
        region(5, stack().0, 8, 0, true);
        mpu.ctrl.write(5);
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
    kernel
        .uart
        .blocking_write(b"MK RP2040 MPU U framing ready\r\n")
        .unwrap();












    unsafe {
        enter_user(stack().1);
    }
}
#[unsafe(naked)]
/// # Safety
/// Require initialized MPU/gateway/shared workspace and a valid aligned exclusive PSP stack before dropping privilege.
unsafe extern "C" fn enter_user(_top: u32) -> ! {
    core::arch::naked_asm!(
        "msr psp, r0",
        "movs r0, #3",
        "msr control, r0",
        "isb",
        "ldr r0, =user_loop",
        "bx r0"
    );
}
#[unsafe(no_mangle)]
extern "C" fn user_loop() -> ! {


    unsafe {
        #[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
        manekey::boundary::arm_m_frontend::run(
            &mut *core::ptr::addr_of_mut!(SHARED_DATA).cast::<Workspace>(),
        );
        #[cfg(feature = "rp2040-mpu-composite-experimental")]
        manekey::boundary::arm_m_frontend::run_with_apdu(
            &mut *(*core::ptr::addr_of_mut!(SHARED_DATA).cast::<CompositeShared>())
                .frontend
                .as_mut_ptr(),
        );
    }
}
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!("mrs r0, psp", "mov r1, lr", "ldr r2, =svc_handler", "bx r2");
}
fn checked_buffer(address: u32, length: u32, align: u32) -> bool {
    address % align == 0
        && address >= shared().start
        && address
            .checked_add(length)
            .is_some_and(|end| end <= shared().end)
}
#[cfg(feature = "rp2040-mpu-composite-experimental")]
fn management_busy() -> bool {
    #[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
    {
        maintenance::busy()
    }
    #[cfg(not(feature = "rp2040-mpu-composite-bootstrap-role"))]
    {
        false
    }
}













#[unsafe(no_mangle)]
/// Exception-entry only; require the initialized sole kernel and exclude reentrant service polling or DMA mutation of shared buffers.
extern "C" fn svc_handler(psp: u32, exception_return: u32) {
    let (start, end) = stack();
    if exception_return != 0xfffffffd
        || arm_m_mpu::checked_psp_frame(psp, exception_return, start + 256, end).is_none()
    {
        fail(psp);
    }
    let frame = psp as *mut u32;
    let pc = unsafe { frame.add(6).read() };
    let flash_end = if cfg!(feature = "rp2040-mpu-flash-384k-experimental") { 0x10060000 } else { 0x10100000 };
    if !arm_m_mpu::valid_svc_pc(pc, 0x10000100, flash_end) {
        fail(pc);
    }
    let instruction = unsafe { ((pc - 2) as *const u16).read() };
    let Some(operation) = arm_m_mpu::svc_number(instruction).map(u16::from) else {
        fail(pc);
    };
    let xpsr = unsafe { frame.add(7).read() };
    if !arm_m_mpu::valid_thread_xpsr(psp, end, xpsr) {
        fail(pc);
    }
    let a = unsafe { frame.read() };
    let b = unsafe { frame.add(1).read() };
    let kernel = unsafe { &mut *KERNEL_PTR };
    if operation == 10 {
        usb::pump();
        #[cfg(feature = "rp2040-mpu-cyw43-ui")]
        unsafe {
            cyw43_ui::pump()
        };
        #[cfg(feature = "rp2040-mpu-composite-bootstrap-role")]
        maintenance::pump(&mut kernel.dispatcher, unsafe { &mut *CARD_HANDLER_PTR });
    }
    #[cfg(feature = "rp2040-mpu-ble")]
    if operation == 16 {
        unsafe { ble::pump() };
    }
    let result = match operation {
        0 => {
            #[cfg(not(feature = "rp2040-mpu-composite-experimental"))]
            let result =
                unsafe { dispatch_trusted_call_from_shared(shared(), a, &mut kernel.dispatcher) };
            #[cfg(feature = "rp2040-mpu-composite-experimental")]
            let result = unsafe {
                manekey::security::dispatch_trusted_call_from_shared_with_admission(
                    shared(),
                    a,
                    &mut kernel.dispatcher,
                    |operation| {
                        !matches!(
                            operation,
                            manekey::security::trusted_operation::SUBMIT_CBOR
                                | manekey::security::trusted_operation::SUBMIT_U2F
                        ) || (!(*CARD_HANDLER_PTR).owns_pending(&()) && !management_busy())
                    },
                )
            };


            result
        }
        #[cfg(feature = "rp2040-mpu-composite-experimental")]
        14 => {
            let result = unsafe {
                manekey::boundary::apdu_gateway::dispatch_from_shared_with_admission(
                    shared(),
                    a,
                    &mut *CARD_HANDLER_PTR,
                    &mut (),
                    &mut *core::ptr::addr_of_mut!(CARD_PRIVATE),
                    |operation| {
                        operation != manekey::security::trusted_operation::APDU_SUBMIT
                            || (!kernel.dispatcher.is_busy() && !management_busy())
                    },
                )
            };


            result
        }
        1 => embedded_hal_nb::serial::Read::read(&mut kernel.uart)
            .map(u32::from)
            .unwrap_or(u32::MAX),
        2 if b <= (TRUSTED_RESPONSE_MAX + 32) as u32 && checked_buffer(a, b, 1) => kernel
            .uart
            .blocking_write(unsafe { core::slice::from_raw_parts(a as *const u8, b as usize) })
            .map_or(trusted_status::INVALID_REQUEST, |_| trusted_status::OK),
        5 => embassy_time::Instant::now().as_millis() as u32,


































































































        8 | 9 if checked_buffer(a, 64, 1) => {
            if b != usb::generation() {
                trusted_status::BUSY
            } else if operation == 8 {
                if let Some(report) = usb::receive() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(report.as_ptr(), a as *mut u8, 64);
                    }
                    64
                } else {
                    0
                }
            } else {
                let mut report = [0; 64];
                unsafe {
                    core::ptr::copy_nonoverlapping(a as *const u8, report.as_mut_ptr(), 64);
                }
                if usb::send(report) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
        }
        10 => usb::generation(),
        11 | 12 if checked_buffer(a, core::mem::size_of::<BulkPacket>() as u32, 4) => {
            if b != usb::generation() {
                trusted_status::BUSY
            } else if operation == 11 {
                if let Some(packet) = usb::receive_ccid() {
                    unsafe {
                        (a as *mut BulkPacket).write(packet);
                    }
                    packet.len + 1
                } else {
                    0
                }
            } else {
                usb::send_ccid(unsafe { (a as *const BulkPacket).read() })
            }
        }
        13 => usb::take_abort(),
        #[cfg(feature = "rp2040-mpu-ble")]
        16 => ble::generation(),


        #[cfg(feature = "rp2040-mpu-ble")]
        17 | 18
            if checked_buffer(
                a,
                core::mem::size_of::<manekey::transport::ble::boundary_slots::BlePacket>() as u32,
                4,
            ) =>
        {
            use manekey::transport::ble::boundary_slots::BlePacket;
            if operation == 17 {
                if let Some(packet) = ble::receive(b) {
                    unsafe {
                        (a as *mut BlePacket).write(packet);
                    }
                    packet.len
                } else {
                    0
                }
            } else if ble::send(b, unsafe { (a as *const BlePacket).read() }) {
                trusted_status::OK
            } else {
                trusted_status::BUSY
            }
        }
        _ => trusted_status::INVALID_REQUEST,
    };
    unsafe {
        frame.write(result);
    }
}
fn fail(pc: u32) -> ! {












    let _ = pc;
    loop {
        cortex_m::asm::wfi();
    }
}
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn HardFault() {
    core::arch::naked_asm!(
        "mov r1, lr",
        "movs r2, #4",
        "tst r1, r2",
        "beq 2f",
        "mrs r0, psp",
        "b 3f",
        "2:",
        "mrs r0, msp",
        "3:",
        "ldr r2, =fault_handler",
        "bx r2"
    );
}
#[unsafe(no_mangle)]
/// Exception-entry only with the active linker stack bounds; production failures halt rather than recover.
extern "C" fn fault_handler(psp: u32, exception_return: u32) {
    let (start, end) = stack();

    let valid_frame = if exception_return == 0xfffffffd {
        arm_m_mpu::checked_psp_frame(psp, exception_return, start + 256, end).is_some()
    } else {
        matches!(exception_return, 0xfffffff1 | 0xfffffff9)
            && psp & 7 == 0
            && psp >= core::ptr::addr_of!(_stack_end) as u32
            && psp
                .checked_add(32)
                .is_some_and(|limit| limit <= core::ptr::addr_of!(_stack_start) as u32)
    };
    let pc = if valid_frame {
        unsafe { (psp as *const u32).add(6).read() }
    } else {
        psp
    };
















    fail(pc)
}











































































































































#[cfg(feature = "rp2040-mpu-composite-wide-window")]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'1' => (),
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'W' => (),
    _ => panic!("RP2040 MPU wide composite window is not qualified"),
};
#[cfg(feature = "rp2040-mpu-composite-split-window-experimental")]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'1' => (),
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'W' => (),
    _ => panic!("RP2040 MPU split composite window is not qualified"),
};
#[cfg(feature = "rp2040-mpu-flash-384k-experimental")]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'1' => (),
    _ => panic!("RP2040 MPU 384 KiB Flash window is not qualified"),
};
#[cfg(not(all(
    feature = "rp2040-mpu-mldsa-usb-curves-experimental",
    feature = "rp2040-mpu-flash-384k-experimental",
    feature = "up-bootsel-experimental",
    feature = "board-ui-experimental",
    not(any(
        feature = "up-always-present",
        any()                                 ,
        any()                                      ,
        any()                           ,
        feature = "rp2040-mpu-ble",
        feature = "rp2040-mpu-cyw43-ui"
    ))
)))]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'1' => {
        panic!("limited-install opt-in requires the physical-UP USB 384 KiB candidate")
    }
    _ => (),
};
#[cfg(not(all(
    feature = "rp2040-mpu-mldsa-cyw43-curves-experimental",
    feature = "up-bootsel-experimental",
    feature = "board-ui-experimental",
    not(any(
        feature = "up-always-present",
        any()                                 ,
        any()                                      ,
        any()                           ,
        feature = "rp2040-mpu-ble",
        feature = "rp2040-mpu-flash-384k-experimental",
        feature = "rp-composite-restartable-rsa-role",
        feature = "rp-composite-cooperative-rsa-role"
    ))
)))]
const _: () = match option_env!("MANEKEY_RP2040_LIMITED_INSTALL") {
    Some(v) if v.as_bytes().len() == 1 && v.as_bytes()[0] == b'W' => {
        panic!("limited-install W opt-in requires the physical-UP Pico W USB candidate")
    }
    _ => (),
};

#[cfg(not(feature = "rp-flash-managed-keys"))]
compile_error!("Public products require rp-flash-managed-keys");
