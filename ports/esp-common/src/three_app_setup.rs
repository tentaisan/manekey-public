

#[cfg(feature = "log-uart")]
compile_error!("3AP setup requires a private UART");
#[cfg(all(
    feature = "up-always-present",
    not(any()                              )
))]
compile_error!("automatic presence is restricted to the disposable setup test");
#[cfg(not(any(
    feature = "log-jtag-serial",
    feature = "log-none",
    feature = "esp32-uart2-3ap-setup"
)))]
compile_error!("3AP setup requires logs to be kept off its UART");

use core::cell::RefCell;
use embassy_futures::{
    join::join,
    select::{Either, select},
};
use embassy_time::Timer;
use esp_alloc as _;
use esp_backtrace as _;
#[cfg(not(any(feature = "s2-setup", feature = "esp32-uart2-3ap-setup", feature = "c2-setup")))]
use esp_hal::uart::ClockSource;
use esp_hal::{
    clock::CpuClock,
    interrupt::software::SoftwareInterruptControl,
    timer::timg::TimerGroup,
    uart::{Config, RxConfig, Uart},
};
use esp_port::{
    ap_composite,
    entropy::EspEntropy,
    flash_region::{EspFlashRegion, EspFlashStorageSource},
    presence::EspGpioUserPresence,
    shared_flash_storage::{SharedEspFlash, new_shared_esp_flash},
};
#[cfg(not(feature = "c5-setup"))]
use esp_hal::rng::TrngSource;
#[cfg(not(feature = "c5-setup"))]
use esp_port::entropy::build_trng_entropy;
use manekey::{
    application::{ApplicationId, ObjectError},
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    crypto_service::entropy::{EntropyError, EntropySource},
    presence::{PresenceStatus, UserPresence},
    storage_region::FixedPageRegion,
};
use manekey_platform_support::{
    composite_maintenance::{Command, Shared, is_public_fixture},
    composite_setup_frame::{Outcome, SetupFrame},
    object_media::{applications, binding::Binding, profiles},
};
use static_cell::StaticCell;
use zeroize::{Zeroize, Zeroizing};

esp_bootloader_esp_idf::esp_app_desc!();





static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
static ENTROPY: StaticCell<RefCell<EspEntropy>> = StaticCell::new();
static QUEUE: Shared = Shared::new();
#[cfg(not(feature = "c2-setup"))]
const RESERVED: [EspFlashRegion; 1] = [EspFlashRegion {
    base: esp_port::board::FLASH_MANAGED_BASE,
    #[cfg(any(
        feature = "esp32-uart2-3ap-setup",
        feature = "c5-setup",
        feature = "c3-setup",
        feature = "h2-setup"
    ))]
    len: 0x7000,
    #[cfg(not(any(
        feature = "esp32-uart2-3ap-setup",
        feature = "c5-setup",
        feature = "c3-setup",
        feature = "h2-setup"
    )))]
    len: 0x400000 - esp_port::board::FLASH_MANAGED_BASE,
    source: EspFlashStorageSource::Fallback,
}];
#[cfg(feature = "c2-setup")]
const RESERVED: [EspFlashRegion; 2] = [
    EspFlashRegion { base: 0x50000, len: 0x1000, source: EspFlashStorageSource::Fallback },
    EspFlashRegion { base: esp_port::board::FLASH_MANAGED_BASE, len: 0x7000, source: EspFlashStorageSource::Fallback },
];

fn preflight(flash: &'static SharedEspFlash<'static>) -> Result<(), ObjectError> {
    use esp_port::object_flash::EspObjectFlash;
    let [piv, pgp] = ap_composite::resolve_media_partitions(flash, &RESERVED)?;
    if piv.len < 0x6000 || pgp.len < 0x6000 || piv.base.checked_add(piv.len) != Some(pgp.base) {
        return Err(ObjectError::Denied);
    }
    let binding = |profile: profiles::Profile, base: u32| {
        Binding::<8192, 8128>::new(profile.layout(
            FixedPageRegion::new(base as usize, 4096, 2),
            FixedPageRegion::new(base as usize + 8192, 8192, 2),
        ))
    };
    applications::preflight_blank_piv(
        &EspObjectFlash::new(flash, piv)?,
        binding(profiles::PIV, piv.base),
    )?;
    applications::preflight_blank_openpgp(
        &EspObjectFlash::new(flash, pgp)?,
        binding(profiles::OPENPGP, pgp.base),
    )
}

#[derive(Clone, Copy)]
struct SharedEntropy(&'static RefCell<EspEntropy>);
impl EntropySource for SharedEntropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        match self.0.try_borrow_mut() {
            Ok(mut entropy) => entropy.fill_entropy(out),
            Err(_) => {
                out.zeroize();
                Err(EntropyError::Unavailable)
            }
        }
    }
}

struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        esp_hal::time::Instant::now()
            .duration_since_epoch()
            .as_millis()
    }
}

// Constructed only after a successful physical presence check.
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

fn initialize(
    flash: &'static SharedEspFlash<'static>,
    entropy: SharedEntropy,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
) -> Result<(), ObjectError> {
    let now = Clock.now_ms();
    let piv = AuthorizationSession::new(ApplicationId::Piv, 1);
    let pgp = AuthorizationSession::new(ApplicationId::OpenPgp, 1);
    let piv_scope = piv
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let pgp_scope = pgp
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let mut piv_flow = VerificationFlow::new(Approved);
    let mut pgp_flow = VerificationFlow::new(Approved);
    piv_flow
        .begin(piv_scope, now, 60_000)
        .map_err(|_| ObjectError::Denied)?;
    pgp_flow
        .begin(pgp_scope, now, 60_000)
        .map_err(|_| ObjectError::Denied)?;
    let piv_grant = piv_flow
        .poll(piv_scope, now)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    let pgp_grant = pgp_flow
        .poll(pgp_scope, now)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    ap_composite::initialize_pair::<_, _, 8192, 8128>(
        flash, &RESERVED, &QUEUE, request, entropy, Clock, &piv, piv_grant, &pgp, pgp_grant, now,
    )
}

async fn worker(
    flash: &'static SharedEspFlash<'static>,
    entropy: SharedEntropy,
    mut presence: EspGpioUserPresence<'static>,
    #[cfg(feature = "s2-setup")] mut led: esp_hal::gpio::Output<'static>,
) -> ! {
    loop {
        let Some(request) = QUEUE.take() else {
            Timer::after_millis(10).await;
            continue;
        };
        if !matches!(request.command, Command::InitializeComposite { .. }) {
            QUEUE.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        if cfg!(any()                              ) != is_public_fixture(&request.command) {
            #[cfg(feature = "c6-setup")]
            esp_println::println!("C6 setup: fixture policy denied");
            QUEUE.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        if preflight(flash).is_err() {
            #[cfg(feature = "c6-setup")]
            esp_println::println!("C6 setup: media preflight failed");
            QUEUE.complete(request.owner, request.ticket, Status::Failed);
            continue;
        }
        presence.begin_wait();
        #[cfg(feature = "c6-setup")]
        esp_println::println!("C6 setup: presence pending");
        #[cfg(feature = "s2-setup")]
        led.set_high();
        let confirmed = if cfg!(any()                              ) {
            QUEUE.is_live(request.owner, request.ticket)
        } else {
            loop {
                if !QUEUE.is_live(request.owner, request.ticket) {
                    break false;
                }
                match presence.poll() {
                    PresenceStatus::Confirmed => break true,
                    PresenceStatus::TimedOut => break false,
                    _ => Timer::after_millis(10).await,
                }
            }
        };
        presence.cancel();
        #[cfg(feature = "s2-setup")]
        led.set_low();
        if !confirmed {
            #[cfg(feature = "c6-setup")]
            esp_println::println!("C6 setup: presence denied");
            QUEUE.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        if initialize(flash, entropy, &request).is_ok() {
            #[cfg(feature = "c6-setup")]
            esp_println::println!("C6 setup: initialization succeeded");
            QUEUE.seal_after_success(request.owner, request.ticket);
        } else {
            #[cfg(feature = "c6-setup")]
            esp_println::println!("C6 setup: initialization failed");
            QUEUE.complete(request.owner, request.ticket, Status::Failed);
        }
    }
}

async fn serial(mut uart: Uart<'static, esp_hal::Async>) -> ! {
    let mut frame = SetupFrame::new();
    let mut report = Zeroizing::new([0u8; 64]);
    let mut pos = 0;
    loop {
        match select(uart.read_async(&mut report[pos..]), Timer::after_secs(5)).await {
            Either::First(Ok(n)) if n != 0 => pos += n,
            Either::First(Ok(_)) => continue,
            Either::First(Err(_)) => {
                report.zeroize();
                frame.disconnect(&QUEUE);
                // The HAL leaves the FIFO intact on error. Do not parse stale bytes.
                loop {
                    Timer::after_secs(60).await;
                }
            }
            Either::Second(_) => {
                report.zeroize();
                if pos != 0 {
                    frame.disconnect(&QUEUE);
                } else {
                    frame.abandon();
                }
                pos = 0;
                continue;
            }
        }
        if pos != report.len() {
            continue;
        }
        let outcome = frame.push_report(&QUEUE, &mut report);
        pos = 0;
        let mut response = [0u8; 64];
        response[..2].copy_from_slice(b"MS");
        response[2] = match outcome {
            Outcome::Pending => 0,
            Outcome::Accepted => 1,
            Outcome::Rejected => 2,
            Outcome::Cancelled => 3,
            Outcome::Finish => 4,
            Outcome::Status { status, busy, .. } => {
                response[3] = status;
                response[4] = u8::from(busy);
                5
            }
        };
        let mut sent = 0;
        while sent < response.len() {
            match uart.write_async(&response[sent..]).await {
                Ok(n) if n != 0 => sent += n,
                _ => {
                    frame.disconnect(&QUEUE);
                    break;
                }
            }
        }
        if sent != response.len() || uart.flush_async().await.is_err() {
            frame.disconnect(&QUEUE);
            loop {
                Timer::after_secs(60).await;
            }
        }
    }
}

#[esp_rtos::main]
async fn main(_spawner: embassy_executor::Spawner) {


    #[cfg(not(feature = "esp32-uart2-3ap-setup"))]
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    #[cfg(feature = "esp32-uart2-3ap-setup")]
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::_160MHz));
    esp_alloc::heap_allocator!(size: 64 * 1024);
    #[cfg(not(feature = "c5-setup"))]
    let _source = TrngSource::new(p.RNG, p.ADC1);
    let timer = TimerGroup::new(p.TIMG0);
    let interrupts = SoftwareInterruptControl::new(p.SW_INTERRUPT);
    esp_rtos::start(timer.timer0, interrupts.software_interrupt0);
    let flash = FLASH.init(new_shared_esp_flash(p.FLASH));
    #[cfg(feature = "c5-setup")]
    let _controller = esp_port::ble_fido::build_ble_controller(p.BT);
    #[cfg(feature = "c5-setup")]
    let entropy = SharedEntropy(ENTROPY.init(RefCell::new(esp_port::entropy::build_radio_entropy())));
    #[cfg(not(feature = "c5-setup"))]
    let entropy = SharedEntropy(ENTROPY.init(RefCell::new(build_trng_entropy())));
    #[cfg(not(any(
        feature = "esp32-uart2-3ap-setup",
        feature = "c6-setup",
        feature = "c5-setup",
        feature = "c3-setup",
        feature = "c2-setup",
        feature = "h2-setup"
    )))]
    let presence = EspGpioUserPresence::from_gpio0(p.GPIO0);
    #[cfg(any(feature = "c3-setup", feature = "c2-setup", feature = "h2-setup"))]
    let presence = EspGpioUserPresence::from_input(
        esp_hal::gpio::Input::new(
            p.GPIO9,
            esp_hal::gpio::InputConfig::default().with_pull(esp_hal::gpio::Pull::Up),
        ),
        manekey::presence::TimedPresenceConfig::low_active_button(
            "gpio9",
            manekey::presence::DEFAULT_GPIO_PRESENCE_STABLE_MILLIS,
            30_000,
        ),
        true,
        "GPIO9",
    );
    #[cfg(feature = "c5-setup")]
    let presence = EspGpioUserPresence::from_input(
        esp_hal::gpio::Input::new(p.GPIO28, esp_hal::gpio::InputConfig::default().with_pull(esp_hal::gpio::Pull::Up)),
        manekey::presence::TimedPresenceConfig::low_active_button("gpio28", manekey::presence::DEFAULT_GPIO_PRESENCE_STABLE_MILLIS, 30_000),
        true, "GPIO28");
    #[cfg(feature = "c6-setup")]
    let presence = EspGpioUserPresence::from_input(
        esp_hal::gpio::Input::new(
            p.GPIO2,
            esp_hal::gpio::InputConfig::default().with_pull(esp_hal::gpio::Pull::Up),
        ),
        manekey::presence::TimedPresenceConfig::low_active_button(
            "gpio2",
            manekey::presence::DEFAULT_GPIO_PRESENCE_STABLE_MILLIS,
            30_000,
        ),
        true,
        "GPIO2",
    );
    #[cfg(feature = "esp32-uart2-3ap-setup")]
    let presence = esp_port::board_ui::presence_button(p.GPIO0);
    let uart_config = Config::default()
        .with_baudrate(115_200)
        .with_rx(RxConfig::default().with_fifo_full_threshold(1));
    #[cfg(not(any(feature = "s2-setup", feature = "esp32-uart2-3ap-setup", feature = "c2-setup")))]
    let uart_config = uart_config.with_clock_source(ClockSource::Xtal);
    #[cfg(not(any(
        feature = "esp32-uart2-3ap-setup",
        feature = "c6-setup",
        feature = "c5-setup",
        feature = "c3-setup",
        feature = "c2-setup",
        feature = "h2-setup"
    )))]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO43)
        .with_rx(p.GPIO44)
        .into_async();
    #[cfg(feature = "c3-setup")]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO21)
        .with_rx(p.GPIO20)
        .into_async();
    #[cfg(feature = "c2-setup")]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO20)
        .with_rx(p.GPIO19)
        .into_async();
    #[cfg(feature = "h2-setup")]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO24)
        .with_rx(p.GPIO23)
        .into_async();
    #[cfg(feature = "c5-setup")]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO11)
        .with_rx(p.GPIO12)
        .into_async();
    #[cfg(feature = "c6-setup")]
    let uart = Uart::new(p.UART0, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO16)
        .with_rx(p.GPIO17)
        .into_async();
    #[cfg(feature = "esp32-uart2-3ap-setup")]
    let uart = Uart::new(p.UART2, uart_config)
        .expect("UART configuration")
        .with_tx(p.GPIO17)
        .with_rx(p.GPIO16)
        .into_async();
    join(
        serial(uart),
        worker(
            flash,
            entropy,
            presence,
            #[cfg(feature = "s2-setup")]
            esp_hal::gpio::Output::new(p.GPIO13, esp_hal::gpio::Level::Low, Default::default()),
        ),
    )
    .await;
}
