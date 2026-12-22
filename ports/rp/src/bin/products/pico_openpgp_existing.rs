
#![no_std]
#![no_main]
extern crate alloc;

use core::cell::RefCell;
use defmt_rtt as _;
use embassy_executor::{Executor, InterruptExecutor};
use embassy_rp::{
    bind_interrupts,
    interrupt::{InterruptExt, Priority},
    peripherals,
    usb::{Driver, InterruptHandler},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use manekey::{
    boundary::apdu_mailbox::{Frontend, Shared, Worker},
    ctaphid::entropy::HmacDrbgEntropy,
    frontend::{apdu::ChainedApduHandler, ccid::CcidFrontend},
    openpgp::OpenPgpApplication,
    transport::usb::{
        ccid_bulk::CcidBulkAssembler,
        embassy::{CcidUsbClass, CcidUsbState},
    },
};
use manekey_platform_support::object_media::applications;
use manekey_rp::platform::rp::{entropy::RoscEntropy, media_links, storage::SharedRpFlash};
use panic_probe as _;
use static_cell::StaticCell;
use zeroize::Zeroize;

bind_interrupts!(struct Irqs { USBCTRL_IRQ => InterruptHandler<peripherals::USB>; });
static USB_EXECUTOR: InterruptExecutor = InterruptExecutor::new();
#[unsafe(no_mangle)]
unsafe extern "C" fn SWI_IRQ_0() {
    unsafe {
        USB_EXECUTOR.on_interrupt();
    }
}
#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
const CAPACITY: usize = 4096;
const MESSAGE: usize = CAPACITY + 16;
type Entropy = HmacDrbgEntropy<RoscEntropy>;
#[cfg(all(
    feature = "rp2040-openpgp-existing",
    feature = "rp2040-openpgp-ecc-existing"
))]
compile_error!("select exactly one OpenPGP media profile");
#[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
type Rsa = manekey_mbedtls_rsa::MbedRsa<Entropy>;
#[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
type Backend = applications::OpenPgp<
    media_links::FlashRef<'static>,
    Entropy,
    Rsa,
    { media_links::BANK_SIZE },
    { media_links::OBJECT_CAPACITY },
>;
#[cfg(feature = "rp2040-openpgp-ecc-existing")]
type Backend = applications::OpenPgpEcc<
    media_links::FlashRef<'static>,
    Entropy,
    { media_links::BANK_SIZE },
    { media_links::OBJECT_CAPACITY },
>;
type App = ChainedApduHandler<OpenPgpApplication<CAPACITY>, CAPACITY>;
#[cfg(not(any(
    feature = "rp2040-openpgp-compose-experimental",
    feature = "rp2040-compose-piv-openpgp-existing-experimental"
)))]
type Rpc = Worker<App, Backend, CAPACITY, { CAPACITY + 2 }>;
#[cfg(feature = "rp2040-openpgp-compose-experimental")]
type Rpc = Worker<
    manekey_platform_support::openpgp_only::OpenPgpOnlyHandler<App>,
    manekey_platform_support::openpgp_only::OpenPgpOnly<Backend>,
    CAPACITY,
    { CAPACITY + 2 },
>;
#[cfg(feature = "rp2040-compose-piv-openpgp-existing-experimental")]
type Rpc = Worker<
    manekey_rp::platform::rp::composite::Router,
    manekey_rp::platform::rp::composite::Applications,
    CAPACITY,
    { CAPACITY + 2 },
>;
#[cfg(all(
    feature = "rp2040-compose-piv-openpgp-existing-experimental",
    feature = "rp2040-openpgp-compose-experimental"
))]
compile_error!("select exactly one existing-media card composition");
#[cfg(all(
    feature = "rp2040-compose-piv-openpgp-existing-experimental",
    any(
        feature = "rp2040-compose-fido-piv-existing-experimental",
        feature = "rp2040-compose-fido-openpgp-existing-experimental",
        feature = "rp-composite-setup-base",
        feature = "rp-composite-initialize-role",
        feature = "rp-composite-cooperative-rsa-role",
        any()                                    ,
        any()
    )
))]
compile_error!(
    "existing PIV/OpenPGP composition excludes setup, reduced heap, diagnostics and single-card modes"
);

#[cfg(feature = "rp2040-openpgp-compose-experimental")]
struct SelectedProvider(Option<Backend>);
#[cfg(feature = "rp2040-openpgp-compose-experimental")]
impl manekey_platform_support::composition::Provider for SelectedProvider {
    type Error = ();
    type OpenPgp = Backend;
    fn openpgp(&mut self) -> Result<Backend, ()> {
        self.0.take().ok_or(())
    }
}
type Mailbox = Shared<CAPACITY, { CAPACITY + 2 }>;
type Usb = Driver<'static, peripherals::USB>;
fn now() -> u32 {
    Instant::now().as_millis() as u32
}

#[embassy_executor::task]
async fn usb_task(mut usb: embassy_usb::UsbDevice<'static, Usb>) {
    usb.run().await
}

#[embassy_executor::task]
async fn worker_task(worker: &'static mut Rpc, shared: &'static Mailbox) {
    loop {
        if worker.pump(shared, now).is_err() {
            panic!("APDU mailbox fault");
        }
        Timer::after_millis(2).await;
    }
}

struct Contact {
    frontend: CcidFrontend<Frontend<'static, CAPACITY, { CAPACITY + 2 }>>,
    assembly: CcidBulkAssembler<MESSAGE>,
    response: [u8; MESSAGE],
}
#[embassy_executor::task]
async fn contact_task(mut class: CcidUsbClass<'static, Usb>, contact: &'static mut Contact) {
    class.wait_connection().await;
    let (mut reader, mut writer, control) = class.split();
    let mut generation = control.reset_generation();
    let mut packet = [0; 64];
    let mut next_poll = now();
    loop {
        if generation != control.reset_generation() {
            contact.frontend.disconnect(&mut ());
            contact.assembly.reset();
            contact.response.zeroize();
            generation = control.reset_generation();
        }
        if let Some((slot, seq)) = control.take_abort() {
            contact.frontend.begin_abort(&mut (), slot, seq);
            contact.assembly.reset();
        }
        let mut result = None;
        match with_timeout(Duration::from_millis(5), reader.read_packet(&mut packet)).await {
            Ok(Ok(n)) if generation == control.reset_generation() => {
                if let Some((slot, seq)) = control.take_abort() {
                    contact.frontend.begin_abort(&mut (), slot, seq);
                    contact.assembly.reset();
                }
                match contact.assembly.push(&packet[..n]) {
                    Ok(Some(message)) => {
                        result = contact
                            .frontend
                            .handle_message_or_defer(&mut (), message, &mut contact.response)
                            .ok()
                            .flatten();
                        contact.assembly.reset();
                    }
                    Err(_) => {
                        contact.frontend.disconnect(&mut ());
                        contact.assembly.reset();
                    }
                    Ok(None) => {}
                }
            }
            Ok(_) => {
                contact.frontend.disconnect(&mut ());
                contact.assembly.reset();
                Timer::after_millis(10).await;
            }
            Err(_) => {}
        }
        packet.zeroize();
        if result.is_none() && (now().wrapping_sub(next_poll) as i32) >= 0 {
            result = contact
                .frontend
                .poll(&mut (), &mut contact.response)
                .ok()
                .flatten();
            next_poll = now().wrapping_add(100);
        }
        if let Some(n) = result {
            if generation != control.reset_generation()
                || !matches!(
                    with_timeout(
                        Duration::from_secs(3),
                        writer.write_message(&contact.response[..n])
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                contact.frontend.disconnect(&mut ());
                contact.assembly.reset();
            }
        }
        contact.response.zeroize();
    }
}

#[cortex_m_rt::entry]
fn main() -> ! {
    static EXECUTOR: StaticCell<Executor> = StaticCell::new();
    EXECUTOR.init(Executor::new()).run(initialize)
}

#[inline(never)]
fn initialize(spawner: embassy_executor::Spawner) {
    unsafe {

        embedded_alloc::init!(HEAP, 96 * 1024);


    }
    let p = embassy_rp::init(Default::default());
    static FLASH: StaticCell<SharedRpFlash<'static>> = StaticCell::new();
    let flash = FLASH.init(SharedRpFlash::new(RefCell::new(
        embassy_rp::flash::Flash::new_blocking(p.FLASH),
    )));
    #[cfg(not(feature = "rp2040-compose-piv-openpgp-existing-experimental"))]
    let entropy = Entropy::new(RoscEntropy).expect("entropy unavailable");
    #[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
    let rsa = Rsa::new(Entropy::new(RoscEntropy).expect("RSA entropy unavailable"));
    #[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
    let backend = applications::open_existing_openpgp(
        media_links::FlashRef::new(flash),
        media_links::OPENPGP,
        entropy,
        rsa,
    )
    .expect("OpenPGP existing media required");
    #[cfg(all(
        feature = "rp2040-openpgp-ecc-existing",
        not(feature = "rp2040-compose-piv-openpgp-existing-experimental")
    ))]
    let backend = applications::open_existing_openpgp_ecc(
        media_links::FlashRef::new(flash),
        media_links::OPENPGP,
        entropy,
    )
    .expect("OpenPGP ECC existing media required");
    static SHARED: StaticCell<Mailbox> = StaticCell::new();
    static WORKER: StaticCell<Rpc> = StaticCell::new();
    let shared = SHARED.init(Shared::new());
    #[cfg(not(any(
        feature = "rp2040-openpgp-compose-experimental",
        feature = "rp2040-compose-piv-openpgp-existing-experimental"
    )))]
    let worker = WORKER.init(Worker::new(
        OpenPgpApplication::new().with_chaining(),
        *backend,
    ));
    #[cfg(feature = "rp2040-openpgp-compose-experimental")]
    let worker = {
        let mut provider = SelectedProvider(Some(*backend));
        let parts = manekey_platform_support::composition::card_parts::<_, CAPACITY, CAPACITY>(
            &mut provider,
        )
        .expect("selected OpenPGP backend required");
        WORKER.init(parts.into_worker())
    };
    #[cfg(feature = "rp2040-compose-piv-openpgp-existing-experimental")]
    let worker = {
        static ENTROPY: StaticCell<RefCell<Entropy>> = StaticCell::new();
        let entropy = ENTROPY.init(RefCell::new(
            Entropy::new(RoscEntropy).expect("entropy unavailable"),
        ));
        let entropy = manekey_rp::platform::rp::composite::Entropy::new(entropy);
        let apps = manekey_rp::platform::rp::composite::open(flash, entropy, false)
            .expect("existing PIV and OpenPGP media required");
        WORKER.init(Worker::new(
            manekey_rp::platform::rp::composite::router(),
            apps,
        ))
    };
    spawner.spawn(worker_task(worker, shared).unwrap());
    embassy_rp::interrupt::SWI_IRQ_0.set_priority(Priority::P2);
    USB_EXECUTOR
        .start(rp_pac::Interrupt::SWI_IRQ_0)
        .spawn(start_usb(p.USB, shared).unwrap());
}

#[embassy_executor::task]
async fn start_usb(
    usb_peripheral: embassy_rp::Peri<'static, peripherals::USB>,
    shared: &'static Mailbox,
) {
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    static CONFIG: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL: StaticCell<[u8; 128]> = StaticCell::new();
    static CCID: StaticCell<CcidUsbState<'static>> = StaticCell::new();
    #[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
    let mut config = embassy_usb::Config::new(0xcafe, 0x4017);
    #[cfg(all(
        feature = "rp2040-openpgp-ecc-existing",
        not(feature = "rp2040-compose-piv-openpgp-existing-experimental")
    ))]
    let mut config = embassy_usb::Config::new(0xcafe, 0x4019);
    #[cfg(feature = "rp2040-compose-piv-openpgp-existing-experimental")]
    let mut config = embassy_usb::Config::new(0xcafe, 0x401b);
    config.manufacturer = Some("ManeKey");
    #[cfg(not(feature = "rp2040-openpgp-ecc-existing"))]
    {
        config.product = Some("ManeKey Pico OpenPGP Test");
        config.serial_number = Some("pico-openpgp-test");
    }
    #[cfg(all(
        feature = "rp2040-openpgp-ecc-existing",
        not(feature = "rp2040-compose-piv-openpgp-existing-experimental")
    ))]
    {
        config.product = Some("ManeKey Pico OpenPGP ECC Test");
        config.serial_number = Some("pico-openpgp-ecc-test");
    }
    #[cfg(feature = "rp2040-compose-piv-openpgp-existing-experimental")]
    {
        config.product = Some("ManeKey Pico PIV OpenPGP Test");
        config.serial_number = Some("pico-piv-openpgp-test");
    }
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    let mut builder = embassy_usb::Builder::new(
        Driver::new(usb_peripheral, Irqs),
        config,
        CONFIG.init([0; 256]),
        BOS.init([0; 256]),
        MSOS.init([0; 256]),
        CONTROL.init([0; 128]),
    );
    let class = CcidUsbClass::new(
        &mut builder,
        CCID.init(CcidUsbState::new()),
        64,
        MESSAGE as u32,
    );
    let usb = builder.build();
    static CONTACT: StaticCell<Contact> = StaticCell::new();
    let contact = CONTACT.init(Contact {
        frontend: CcidFrontend::with_apdu(
            Frontend::new(shared, now, 60_000)
                .expect("mailbox config")
                .with_timeout_selector(key_generation_timeout),
        ),
        assembly: CcidBulkAssembler::new(),
        response: [0; MESSAGE],
    });
    spawner.spawn(contact_task(class, contact).unwrap());
    spawner.spawn(usb_task(usb).unwrap());
}

fn key_generation_timeout(raw: &[u8]) -> Option<u32> {
    if manekey::openpgp::is_key_generation_apdu(raw) {
        Some(900_000)
    } else {
        None
    }
}
