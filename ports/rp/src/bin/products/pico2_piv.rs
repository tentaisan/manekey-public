
#![no_std]
#![no_main]
use manekey_platform_support::piv_maintenance;

use core::cell::{Cell, RefCell};
use defmt_rtt as _;
use embassy_executor::Executor;
use embassy_rp::{
    bind_interrupts,
    gpio::{Level, Output},
    peripherals,
    usb::{Driver, InterruptHandler},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
#[cfg(feature = "up-bootsel-experimental")]
use manekey::presence::PresenceStatus;
use manekey::{
    application::ApplicationId,
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus,
    },
    ctaphid::entropy::HmacDrbgEntropy,
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply, ChainedApduHandler},
        ccid::CcidFrontend,
    },
    piv::{
        Interface, PivApplication,
        maintenance::{Command, Status},
        p256_backend::P256Backend,
    },
    presence::{PresenceCondition, UserPresence},
    transport::usb::{
        ccid_bulk::CcidBulkAssembler,
        embassy::{CcidUsbClass, CcidUsbState},
    },
};
#[cfg(feature = "up-bootsel-experimental")]
use manekey_rp::platform::rp::user_interface;
use manekey_rp::platform::rp::{media_links, storage::SharedRpFlash};
#[cfg(not(feature = "chip-rp2040"))]
use manekey_rp::platform::rp2350::{arm_security, entropy::Rp2350Trng};
use panic_probe as _;
use static_cell::StaticCell;
use zeroize::Zeroize;







fn record_stack_usage() {


}

#[cfg(not(any(feature = "up-always-present", feature = "up-bootsel-experimental")))]
compile_error!("PIV product requires an explicit physical or test-only UP provider");
#[cfg(all(feature = "up-always-present", feature = "up-bootsel-experimental"))]
compile_error!("PIV UP providers are exclusive");

#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
const HEAP_SIZE: usize = if cfg!(feature = "chip-rp2040") {
    64 * 1024
} else {
    96 * 1024
};
const RESPONSE: usize = if cfg!(feature = "chip-rp2040") {
    4096
} else {
    16448
};
const MESSAGE: usize = RESPONSE + 16;
const PRODUCT: &str = if cfg!(feature = "chip-rp2040") {
    "ManeKey Pico PIV Experimental"
} else {
    "ManeKey Pico 2 PIV Experimental"
};
const CONTROL_SIZE: usize = 128;
// This Embassy revision requires spare space after the final UTF-16 code unit.
const _: () = assert!(2 + PRODUCT.len() * 2 < CONTROL_SIZE);

#[cfg(not(feature = "chip-rp2040"))]
bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<peripherals::USB>;
    TRNG_IRQ => embassy_rp::trng::InterruptHandler<peripherals::TRNG>;
});
#[cfg(feature = "chip-rp2040")]
bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<peripherals::USB>;
});
#[cfg(not(feature = "chip-rp2040"))]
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

struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }
}
#[cfg(not(feature = "chip-rp2040"))]
type Entropy = HmacDrbgEntropy<Rp2350Trng<'static, peripherals::TRNG>>;
#[cfg(feature = "chip-rp2040")]
type Entropy = HmacDrbgEntropy<manekey_rp::platform::rp::entropy::RoscEntropy>;
type Backend = P256Backend<
    manekey::application::snapshot::wrapped::WrappedSnapshot<
        media_links::SnapshotBanks<'static>,
        media_links::WrappingKey,
        { media_links::BANK_SIZE },
    >,
    Entropy,
    Clock,
    { media_links::OBJECT_CAPACITY },
>;
type App = ChainedApduHandler<PivApplication<RESPONSE>, RESPONSE>;

static NATIVE: piv_maintenance::Shared = piv_maintenance::Shared::new();
struct Shared {
    backend: RefCell<Backend>,
    epoch: Cell<u64>,
}
impl Shared {
    fn revoke(&self) {
        self.epoch.set(
            self.epoch
                .get()
                .checked_add(1)
                .expect("PIV epoch exhausted"),
        );
    }
}

struct Contact(App);
impl ApduHandler<Backend> for Contact {
    fn handle_apdu<'a>(&'a mut self, backend: &mut Backend, apdu: &[u8]) -> ApduOutcome<'a> {
        if NATIVE.is_busy() {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        self.0.handle_apdu(backend, apdu)
    }
    fn poll_deferred<'a>(&'a mut self, b: &mut Backend) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(b)
    }
    fn poll_cancel(&mut self, b: &mut Backend) {
        self.0.poll_cancel(b);
    }
    fn owns_pending(&self, b: &Backend) -> bool {
        self.0.owns_pending(b)
    }
    fn disconnect(&mut self, b: &mut Backend) {
        self.0.disconnect(b);
    }
    fn cancel_exchange(&mut self, b: &mut Backend) {
        self.0.cancel_exchange(b);
    }
}
struct ContactState {
    frontend: CcidFrontend<Contact>,
    assembly: CcidBulkAssembler<MESSAGE>,
    response: [u8; MESSAGE],
}

#[embassy_executor::task]
async fn usb_task(mut usb: embassy_usb::UsbDevice<'static, Driver<'static, peripherals::USB>>) {
    usb.run().await
}

#[embassy_executor::task]
async fn contact_task(
    mut class: CcidUsbClass<'static, Driver<'static, peripherals::USB>>,
    state: &'static mut ContactState,
    shared: &'static Shared,
) {
    class.wait_connection().await;
    let (mut reader, mut writer, control) = class.split();
    let mut generation = control.reset_generation();
    let mut epoch = shared.epoch.get();
    let mut packet = [0; 64];
    loop {
        if epoch != shared.epoch.get() || generation != control.reset_generation() {
            state.frontend.disconnect(&mut *shared.backend.borrow_mut());
            state.assembly.reset();
            state.response.zeroize();
            epoch = shared.epoch.get();
            generation = control.reset_generation();
        }
        if let Some((slot, sequence)) = control.take_abort() {
            state
                .frontend
                .begin_abort(&mut *shared.backend.borrow_mut(), slot, sequence);
            state.assembly.reset();
        }
        match with_timeout(Duration::from_millis(5), reader.read_packet(&mut packet)).await {
            Ok(Ok(length)) => {
                if epoch != shared.epoch.get() || generation != control.reset_generation() {
                    state.frontend.disconnect(&mut *shared.backend.borrow_mut());
                    state.assembly.reset();
                    state.response.zeroize();
                    packet.zeroize();
                    epoch = shared.epoch.get();
                    generation = control.reset_generation();
                    continue;
                }
                if let Some((slot, sequence)) = control.take_abort() {
                    state
                        .frontend
                        .begin_abort(&mut *shared.backend.borrow_mut(), slot, sequence);
                    state.assembly.reset();
                    packet.zeroize();
                    continue;
                }
                if let Ok(Some(message)) = state.assembly.push(&packet[..length]) {
                    let result = state.frontend.handle_message(
                        &mut *shared.backend.borrow_mut(),
                        message,
                        &mut state.response,
                    );
                    record_stack_usage();
                    if let Ok(length) = result {
                        if !matches!(
                            with_timeout(
                                Duration::from_secs(3),
                                writer.write_message(&state.response[..length]),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            state.frontend.disconnect(&mut *shared.backend.borrow_mut());
                        }
                    }
                    state.assembly.reset();
                    state.response.zeroize();
                }
                packet.zeroize();
            }
            Ok(Err(_)) => {
                state.frontend.disconnect(&mut *shared.backend.borrow_mut());
                state.assembly.reset();
                Timer::after_millis(20).await;
            }
            Err(_) => {}
        }
    }
}

#[cfg(feature = "up-always-present")]
type Presence = manekey::presence::AlwaysPresent;
#[cfg(feature = "up-bootsel-experimental")]
type Presence = user_interface::RpBootselPresence;

struct LocalConfirmation {
    confirmed: bool,
}
impl VerificationProvider for LocalConfirmation {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        if self.confirmed {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Denied
        }
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }
    fn cancel(&mut self) {
        self.confirmed = false;
    }
}

#[embassy_executor::task]
async fn maintenance_task(
    shared: &'static Shared,
    mut presence: Presence,
    mut led: Output<'static>,
) {
    let session = AuthorizationSession::new(ApplicationId::Piv, 1);
    loop {
        let Some(request) = NATIVE.take() else {
            Timer::after_millis(5).await;
            continue;
        };
        shared.revoke();
        let reset = matches!(&request.command, Command::Reset);
        let condition = if reset {
            PresenceCondition::HoldMillis(5000)
        } else {
            PresenceCondition::Touch
        };
        #[cfg(feature = "up-always-present")]
        let supported = true;
        #[cfg(feature = "up-bootsel-experimental")]
        let supported = presence.begin_confirmation(condition);
        #[cfg(feature = "up-always-present")]
        let _ = condition;
        led.set_high();
        defmt::info!("PIV native confirmation pending reset={=bool}", reset);
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut confirmed = false;
        while supported && NATIVE.is_live(request.ticket) && Instant::now() < deadline {
            #[cfg(feature = "up-always-present")]
            {
                confirmed = true;
            }
            #[cfg(feature = "up-bootsel-experimental")]
            {
                confirmed = presence.poll() == PresenceStatus::Confirmed;
            }
            if confirmed {
                break;
            }
            Timer::after_millis(5).await;
        }
        led.set_low();
        presence.cancel();
        if !confirmed || !NATIVE.is_live(request.ticket) {
            NATIVE.complete(request.ticket, Status::Denied);
            continue;
        }
        let operation = if reset {
            Operation::Reset
        } else {
            Operation::Write
        };
        let scope = match session.begin(operation, None) {
            Ok(scope) => scope,
            Err(_) => {
                NATIVE.complete(request.ticket, Status::Failed);
                continue;
            }
        };
        let now = Instant::now().as_millis();
        let mut flow = VerificationFlow::new(LocalConfirmation { confirmed });
        let grant = flow
            .begin(scope, now, 1000)
            .and_then(|_| flow.poll(scope, now));
        let result = if let Ok(Some(grant)) = grant {
            if !NATIVE.is_live(request.ticket) {
                Err(manekey::application::ObjectError::Denied)
            } else {
                let mut backend = shared.backend.borrow_mut();
                match &request.command {
                    Command::Initialize(data) => backend.initialize(
                        Interface::Contact,
                        data[..8].try_into().unwrap(),
                        data[8..16].try_into().unwrap(),
                        data[16..].try_into().unwrap(),
                        &session,
                        grant,
                        now,
                    ),
                    Command::Reset => PivApplication::<256>::new(Interface::Contact).reset(
                        &mut *backend,
                        &session,
                        grant,
                        now,
                    ),
                }
            }
        } else {
            Err(manekey::application::ObjectError::Denied)
        };
        session.finish();
        record_stack_usage();
        shared.revoke();
        NATIVE.complete(
            request.ticket,
            if result.is_ok() {
                Status::Success
            } else {
                Status::Failed
            },
        );
        defmt::info!("PIV native completed success={=bool}", result.is_ok());
    }
}























































































#[cortex_m_rt::entry]
fn main() -> ! {


    static EXECUTOR: StaticCell<Executor> = StaticCell::new();
    EXECUTOR.init(Executor::new()).run(initialize)
}

#[inline(never)]
fn initialize_backend(
    peripheral: embassy_rp::Peri<'static, peripherals::FLASH>,
    mut entropy: Entropy,
) -> &'static Shared {
    static FLASH: StaticCell<SharedRpFlash<'static>> = StaticCell::new();
    let flash = FLASH.init(SharedRpFlash::new(RefCell::new(
        embassy_rp::flash::Flash::new_blocking(peripheral),
    )));
    let (objects, root) = media_links::PIV
        .open(media_links::FlashRef::new(flash), &mut entropy, true)
        .expect("PIV media refused");
    static SHARED: StaticCell<Shared> = StaticCell::new();
    SHARED.init(Shared {
        backend: RefCell::new(Backend::new(objects, root, entropy, Clock)),
        epoch: Cell::new(0),
    })
}

// Return the boot-only snapshot and USB construction frames before polling tasks.
#[inline(never)]
fn initialize(spawner: embassy_executor::Spawner) {
    #[cfg(not(feature = "chip-rp2040"))]
    arm_security::configure_rp2350_normal_access();
    // This single-threaded entry initializes the dedicated static arena exactly once.
    unsafe {
        embedded_alloc::init!(HEAP, HEAP_SIZE);
    }
    let p = embassy_rp::init(Default::default());
    #[cfg(not(feature = "chip-rp2040"))]
    let entropy = HmacDrbgEntropy::new(Rp2350Trng::new(embassy_rp::trng::Trng::new(
        p.TRNG,
        Irqs,
        Default::default(),
    )))
    .expect("PIV entropy refused");
    #[cfg(feature = "chip-rp2040")]
    let entropy = HmacDrbgEntropy::new(manekey_rp::platform::rp::entropy::RoscEntropy)
        .expect("PIV entropy refused");
    let shared = initialize_backend(p.FLASH, entropy);
    initialize_transports(
        spawner,
        shared,
        p.USB,
        p.PIN_25,
        #[cfg(feature = "up-bootsel-experimental")]
        p.BOOTSEL,


    );
}

#[inline(never)]
fn initialize_transports(
    spawner: embassy_executor::Spawner,
    shared: &'static Shared,
    usb: embassy_rp::Peri<'static, peripherals::USB>,
    led_pin: embassy_rp::Peri<'static, peripherals::PIN_25>,
    #[cfg(feature = "up-bootsel-experimental")] bootsel: embassy_rp::Peri<
        'static,
        peripherals::BOOTSEL,
    >,







) {
    static CONFIG: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL: StaticCell<[u8; CONTROL_SIZE]> = StaticCell::new();
    static CCID: StaticCell<CcidUsbState<'static>> = StaticCell::new();
    static NATIVE_HANDLER: StaticCell<piv_maintenance::UsbHandler<'static>> = StaticCell::new();
    let mut config = embassy_usb::Config::new(0xcafe, 0x4012);
    config.manufacturer = Some("ManeKey");
    config.product = Some(PRODUCT);
    config.serial_number = Some(if cfg!(feature = "chip-rp2040") {
        "pico-piv-experimental"
    } else {
        "pico2-piv-experimental"
    });
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    let mut builder = embassy_usb::Builder::new(
        Driver::new(usb, Irqs),
        config,
        CONFIG.init([0; 256]),
        BOS.init([0; 256]),
        MSOS.init([0; 256]),
        CONTROL.init([0; CONTROL_SIZE]),
    );
    let class = CcidUsbClass::new(
        &mut builder,
        CCID.init(CcidUsbState::new()),
        64,
        MESSAGE as u32,
    );
    builder.handler(NATIVE_HANDLER.init(piv_maintenance::UsbHandler::new(&NATIVE)));
    let usb = builder.build();
    static CONTACT: StaticCell<ContactState> = StaticCell::new();
    let contact = CONTACT.init(ContactState {
        frontend: CcidFrontend::with_apdu(Contact(
            PivApplication::<RESPONSE>::new(Interface::Contact).with_chaining(),
        )),
        assembly: CcidBulkAssembler::new(),
        response: [0; MESSAGE],
    });
    #[cfg(feature = "up-always-present")]
    let presence = manekey::presence::AlwaysPresent;
    #[cfg(feature = "up-bootsel-experimental")]
    let presence = user_interface::rp_bootsel_presence(bootsel);
    let led = Output::new(led_pin, Level::Low);




















    defmt::info!("PIV product ready (NFC/USB unverified)");
    spawner.spawn(usb_task(usb).unwrap());
    spawner.spawn(contact_task(class, contact, shared).unwrap());
    spawner.spawn(maintenance_task(shared, presence, led).unwrap());













}
