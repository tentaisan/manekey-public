
#![no_std]
#![no_main]
use core::cell::RefCell;
use defmt_rtt as _;
use embassy_executor::{Executor, InterruptExecutor};
use embassy_rp::{
    bind_interrupts,
    gpio::{Level, Output},
    interrupt::{InterruptExt, Priority},
    peripherals,
    usb::{Driver, InterruptHandler},
};
use embassy_time::{Duration, Instant, Timer};
use manekey::{
    application::ApplicationId,
    authorization::{
        AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
        VerificationStatus, request_queue::Status,
    },
    ctaphid::entropy::HmacDrbgEntropy,
    presence::{PresenceCondition, PresenceStatus, UserPresence},
};
use manekey_platform_support::{
    composite_maintenance::{ManagementFrontend, Shared},
    maintenance_usb::UsbHandler,
    object_media::openpgp_maintenance,
};
use manekey_rp::platform::rp::{
    entropy::RoscEntropy, media_links, storage::SharedRpFlash, user_interface,
};
use panic_probe as _;
use static_cell::StaticCell;

#[cfg(all(feature = "rp2040-openpgp-setup", feature = "rp2040-openpgp-ecc-setup"))]
compile_error!("select exactly one OpenPGP media profile");

#[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))]
bind_interrupts!(struct Irqs { USBCTRL_IRQ => InterruptHandler<peripherals::USB>; });
#[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<peripherals::USB>;
    PIO0_IRQ_0 => embassy_rp::pio::InterruptHandler<peripherals::PIO0>;
    DMA_IRQ_0 => embassy_rp::dma::InterruptHandler<peripherals::DMA_CH0>, embassy_rp::dma::InterruptHandler<peripherals::DMA_CH1>;
});

#[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
mod picow_led {
    use super::{Irqs, Level, Output, peripherals};
    use embassy_rp::{Peri, dma, pio::Pio};
    use static_cell::StaticCell;

    static WIFI: &cyw43::Aligned<cyw43::A4, [u8]> = &cyw43::Aligned(*cyw43_firmware::CYW43_43439A0);
    static CLM: &cyw43::Aligned<cyw43::A4, [u8]> =
        &cyw43::Aligned(*cyw43_firmware::CYW43_43439A0_CLM);
    static NVRAM: &cyw43::Aligned<cyw43::A4, [u8]> =
        cyw43::aligned_bytes!(env!("MANEKEY_CYW43_NVRAM_VERIFIED", "Set MANEKEY_CYW43_NVRAM_FILE to the fixed upstream NVRAM file"));

    pub struct Hardware {
        pub pwr: Peri<'static, peripherals::PIN_23>,
        pub cs: Peri<'static, peripherals::PIN_25>,
        pub pio: Peri<'static, peripherals::PIO0>,
        pub dio: Peri<'static, peripherals::PIN_24>,
        pub clk: Peri<'static, peripherals::PIN_29>,
        pub dma0: Peri<'static, peripherals::DMA_CH0>,
        pub dma1: Peri<'static, peripherals::DMA_CH1>,
    }

    #[embassy_executor::task]
    async fn runner(
        runner: cyw43::Runner<
            'static,
            cyw43::SpiBus<Output<'static>, cyw43_pio::PioSpi<'static, peripherals::PIO0, 0>>,
            cyw43::Cyw43439,
        >,
    ) -> ! {
        runner.run().await
    }

    pub async fn initialize(hardware: Hardware) -> cyw43::Control<'static> {
        let pwr = Output::new(hardware.pwr, Level::Low);
        let cs = Output::new(hardware.cs, Level::High);
        let mut pio = Pio::new(hardware.pio, Irqs);
        let spi = cyw43_pio::PioSpi::new(
            &mut pio.common,
            pio.sm0,
            cyw43_pio::RM2_CLOCK_DIVIDER.saturating_mul_int(10),
            pio.irq0,
            cs,
            hardware.dio,
            hardware.clk,
            dma::Channel::new(hardware.dma0, Irqs),
            dma::Channel::new(hardware.dma1, Irqs),
        );
        static STATE: StaticCell<cyw43::State> = StaticCell::new();
        let (_, mut control, task) =
            cyw43::new(STATE.init(cyw43::State::new()), pwr, spi, WIFI, NVRAM).await;
        let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
        spawner.spawn(runner(task).unwrap());
        control.init(CLM).await;
        control.gpio_set(0, false).await;
        control
    }
}
static USB_EXECUTOR: InterruptExecutor = InterruptExecutor::new();
#[unsafe(no_mangle)]
unsafe extern "C" fn SWI_IRQ_0() {
    unsafe {
        USB_EXECUTOR.on_interrupt();
    }
}
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
static REQUESTS: Shared = Shared::new();

// No PIV/reset operation is exposed by this setup-only image.
struct SetupFrontend;
impl ManagementFrontend for SetupFrontend {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        operation == 0x0201 && (&REQUESTS).enqueue(operation, data)
    }
    fn cancel(&self) {
        REQUESTS.cancel();
    }
    fn status(&self, owner: u16) -> Option<Status> {
        if owner == 2 {
            (&REQUESTS).status(owner)
        } else {
            None
        }
    }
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

#[embassy_executor::task]
async fn usb_task(mut usb: embassy_usb::UsbDevice<'static, Driver<'static, peripherals::USB>>) {
    usb.run().await
}
#[embassy_executor::task]
async fn start_usb(peripheral: embassy_rp::Peri<'static, peripherals::USB>) {
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    static CONFIG: StaticCell<[u8; 128]> = StaticCell::new();
    static BOS: StaticCell<[u8; 128]> = StaticCell::new();
    static MSOS: StaticCell<[u8; 128]> = StaticCell::new();
    static CONTROL: StaticCell<[u8; 272]> = StaticCell::new();
    static HANDLER: StaticCell<UsbHandler<SetupFrontend>> = StaticCell::new();
    #[cfg(not(feature = "rp2040-openpgp-ecc-setup"))]
    let mut config = embassy_usb::Config::new(0xcafe, 0x4018);
    #[cfg(feature = "rp2040-openpgp-ecc-setup")]
    let mut config = embassy_usb::Config::new(0xcafe, 0x401a);
    config.manufacturer = Some("ManeKey");
    #[cfg(not(feature = "rp2040-openpgp-ecc-setup"))]
    {
        config.product = Some("Pico OpenPGP Setup Test");
        config.serial_number = Some("pico-openpgp-setup-test");
    }
    #[cfg(all(
        feature = "rp2040-openpgp-ecc-setup",
        not(feature = "pico-w-openpgp-ecc-setup-experimental")
    ))]
    {
        config.product = Some("Pico OpenPGP ECC Setup Test");
        config.serial_number = Some("pico-openpgp-ecc-setup-test");
    }
    #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
    {
        config.product = Some("Pico W OpenPGP ECC Setup Test");
        config.serial_number = Some("picow-openpgp-ecc-setup-test");
    }
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    let mut builder = embassy_usb::Builder::new(
        Driver::new(peripheral, Irqs),
        config,
        CONFIG.init([0; 128]),
        BOS.init([0; 128]),
        MSOS.init([0; 128]),
        CONTROL.init([0; 272]),
    );
    {
        let mut function = builder.function(0xff, 0, 0);
        let mut interface = function.interface();
        let _setting = interface.alt_setting(0xff, 0, 0, None);
    }
    builder.handler(HANDLER.init(UsbHandler::new(SetupFrontend)));
    let usb = builder.build();
    spawner.spawn(usb_task(usb).unwrap());
}

#[embassy_executor::task]
async fn setup_task(
    flash: &'static SharedRpFlash<'static>,
    bootsel: embassy_rp::Peri<'static, peripherals::BOOTSEL>,
    #[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))] led: embassy_rp::Peri<
        'static,
        peripherals::PIN_25,
    >,
    #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")] hardware: picow_led::Hardware,
) {
    let mut presence = user_interface::rp_bootsel_presence(bootsel);
    #[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))]
    let mut led = Output::new(led, Level::Low);
    #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
    let mut led = picow_led::initialize(hardware).await;
    let mut closed = false;
    loop {
        let Some(request) = REQUESTS.take() else {
            Timer::after_millis(5).await;
            continue;
        };
        if closed {
            REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        if request.owner != ApplicationId::OpenPgp
            || !presence.begin_confirmation(PresenceCondition::Touch)
        {
            REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        #[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))]
        led.set_high();
        #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
        led.gpio_set(0, true).await;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut confirmed = false;
        while REQUESTS.is_live(request.owner, request.ticket) && Instant::now() < deadline {
            if presence.poll() == PresenceStatus::Confirmed {
                confirmed = true;
                break;
            }
            Timer::after_millis(5).await;
        }
        #[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))]
        led.set_low();
        #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
        led.gpio_set(0, false).await;
        presence.cancel();
        let mut status = Status::Denied;
        if confirmed && REQUESTS.is_live(request.owner, request.ticket) {
            let session = AuthorizationSession::new(ApplicationId::OpenPgp, 1);
            if let Ok(scope) = session.begin(Operation::Write, None) {
                let now = Instant::now().as_millis();
                let mut flow = VerificationFlow::new(Approved);
                if let Ok(Some(grant)) = flow
                    .begin(scope, now, 1000)
                    .and_then(|_| flow.poll(scope, now))
                {
                    let entropy = HmacDrbgEntropy::new(RoscEntropy);
                    if let Ok(entropy) = entropy {
                        #[cfg(not(feature = "rp2040-openpgp-ecc-setup"))]
                        let result = HmacDrbgEntropy::new(RoscEntropy).ok().map(|rsa_entropy| {
                            openpgp_maintenance::initialize_blank(
                                &REQUESTS,
                                &request,
                                media_links::FlashRef::new(flash),
                                media_links::OPENPGP,
                                entropy,
                                manekey_mbedtls_rsa::MbedRsa::new(rsa_entropy),
                                &session,
                                grant,
                                now,
                            )
                            .map(|value| value.is_some())
                        });
                        #[cfg(feature = "rp2040-openpgp-ecc-setup")]
                        let result = Some(
                            openpgp_maintenance::initialize_blank_ecc(
                                &REQUESTS,
                                &request,
                                media_links::FlashRef::new(flash),
                                media_links::OPENPGP,
                                entropy,
                                &session,
                                grant,
                                now,
                            )
                            .map(|value| value.is_some()),
                        );
                        status = match result {
                            Some(Ok(true)) => Status::Success,
                            Some(Ok(false)) => Status::Denied,
                            Some(Err(_)) => {
                                closed = true;
                                Status::Failed
                            }
                            None => Status::Failed,
                        };
                    } else {
                        status = Status::Failed;
                    }
                }
            }
            session.finish();
        }
        REQUESTS.complete(request.owner, request.ticket, status);
    }
}

#[cortex_m_rt::entry]
fn main() -> ! {
    static EXECUTOR: StaticCell<Executor> = StaticCell::new();
    EXECUTOR.init(Executor::new()).run(initialize)
}
fn initialize(spawner: embassy_executor::Spawner) {
    unsafe {
        embedded_alloc::init!(HEAP, 96 * 1024);
    }
    let p = embassy_rp::init(Default::default());
    static FLASH: StaticCell<SharedRpFlash<'static>> = StaticCell::new();
    let flash = FLASH.init(SharedRpFlash::new(RefCell::new(
        embassy_rp::flash::Flash::new_blocking(p.FLASH),
    )));
    #[cfg(not(feature = "pico-w-openpgp-ecc-setup-experimental"))]
    spawner.spawn(setup_task(flash, p.BOOTSEL, p.PIN_25).unwrap());
    #[cfg(feature = "pico-w-openpgp-ecc-setup-experimental")]
    spawner.spawn(
        setup_task(
            flash,
            p.BOOTSEL,
            picow_led::Hardware {
                pwr: p.PIN_23,
                cs: p.PIN_25,
                pio: p.PIO0,
                dio: p.PIN_24,
                clk: p.PIN_29,
                dma0: p.DMA_CH0,
                dma1: p.DMA_CH1,
            },
        )
        .unwrap(),
    );
    embassy_rp::interrupt::SWI_IRQ_0.set_priority(Priority::P2);
    USB_EXECUTOR
        .start(rp_pac::Interrupt::SWI_IRQ_0)
        .spawn(start_usb(p.USB).unwrap());
}
