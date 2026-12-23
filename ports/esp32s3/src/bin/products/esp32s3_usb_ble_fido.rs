#![no_std]
#![no_main]

#[cfg(feature = "ap-three-app-direct-irq-experimental")]
#[path = "s3_direct_irq.rs"]
mod s3_direct_irq;

#[cfg(feature = "ap-three-app-base")]
extern crate alloc;

#[cfg(any(feature = "large-response-layout", feature = "usb-ccid-experimental"))]
use core::mem::MaybeUninit;

use core::cell::RefCell;
#[cfg(feature = "usb-ble-dual-core")]
use core::sync::atomic::AtomicU32;

use embassy_futures::join::join;
use embassy_sync::blocking_mutex::{Mutex, raw::NoopRawMutex};
use esp_alloc as _;
use esp_backtrace as _;
#[cfg(feature = "usb-ble-dual-core")]
use esp_hal::system::{CpuControl, Stack};
#[cfg(feature = "managed-internal-uart")]
use esp_hal::{
    Async,
    uart::{ClockSource, Config as UartConfig, RxConfig, Uart},
};
use esp_hal::{
    clock::CpuClock,
    efuse,
    gpio::{Level, Output},
    rng::TrngSource,
    usb::otg::{
        Usb,
        embassy_usb_device::{Config as UsbConfig, Driver},
    },
};
use esp_println::println;

use esp32s3::board::USB_IDENTITY;
#[cfg(any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"))]
use esp32s3::esp_local_mailbox::EspMailboxEndpoint;
#[cfg(feature = "usb-ble-dual-task")]
use esp32s3::esp_local_mailbox::{EspLocalTrustedWorker, run_local_trusted_worker};
#[cfg(all(feature = "usb-ble-dual-task", feature = "up-always-present"))]
use esp32s3::fido::EspAlwaysSharedTrustedDispatcher as EspSharedTrustedDispatcher;
#[cfg(all(feature = "usb-ble-dual-task", not(feature = "up-always-present")))]
use esp32s3::fido::EspSharedTrustedDispatcher;
#[cfg(feature = "up-always-present")]
use esp32s3::fido::build_usb_ble_direct_dispatcher_always_present_from_parts;
#[cfg(all(not(feature = "board-ui"), not(feature = "up-always-present")))]
use esp32s3::fido::build_usb_ble_direct_dispatcher_from_parts;
#[cfg(feature = "managed-internal-uart")]
use esp32s3::multi_transport::MultiInternalFrontend;
#[cfg(not(feature = "usb-ble-dual-core"))]
use esp32s3::storage::new_shared_esp_flash;
#[cfg(feature = "usb-ccid-experimental")]
use esp32s3::usb_composite::CcidIoBuffers;
#[cfg(feature = "usb-ble-dual-core")]
use esp32s3::{app_core::AppCoreTrustedWorker, storage::new_multicore_shared_esp_flash};
use esp32s3::{
    ble_fido::{
        build_ble_controller, profile_for_esp_mac,
        run_ble_peripheral_encrypted_with_profile_and_bond_store, start_ble_rtos,
    },
    ctaphid_usb::run_esp32s3_ctaphid_usb_multi,
    multi_transport::{MultiUsbFrontend, SharedArbiter, build_ble_frontend},
    storage::{EspFlashBondStore, SharedEspFlash},
};
#[cfg(all(feature = "board-ui", not(feature = "up-always-present")))]
use esp32s3::{board_ui::run_status_pixel, fido::build_usb_ble_direct_dispatcher_with_boot};
#[cfg(feature = "managed-internal-uart")]
use manekey::{
    ctaphid::trusted::TRUSTED_RESPONSE_MAX,
    transport::interconnect::{HEADER_LEN, TRAILER_LEN},
};

#[cfg(all(feature = "managed-internal-uart", feature = "log-uart"))]
compile_error!("Internal UART owns the WCH COM link; select log-jtag-serial");
#[cfg(feature = "managed-internal-uart")]
const INTERNAL_FRAME_MAX: usize = 1024 + HEADER_LEN + TRAILER_LEN;
#[cfg(feature = "managed-internal-uart")]
const INTERNAL_RESPONSE_MAX: usize = TRUSTED_RESPONSE_MAX + HEADER_LEN + TRAILER_LEN;
#[cfg(feature = "managed-internal-uart")]
static INTERNAL: StaticCell<MultiInternalFrontend<INTERNAL_FRAME_MAX>> = StaticCell::new();
#[cfg(feature = "managed-internal-uart")]
static INTERNAL_RESPONSE: StaticCell<[u8; INTERNAL_RESPONSE_MAX]> = StaticCell::new();
#[cfg(any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"))]
use manekey::boundary::{mailbox::LocalMailboxTransport, mailbox_backend::MailboxTrustedBackend};
use manekey::frontend::ingress::IngressArbiter;
use static_cell::StaticCell;

#[cfg(feature = "ap-three-app-base")]
use core::sync::atomic::AtomicBool;
#[cfg(feature = "ap-three-app-base")]
use manekey::boundary::apdu_mailbox;
#[cfg(feature = "ap-three-app-base")]
use manekey::frontend::ingress::external_apdu::{ExternalApdu, FidoGate, ccid_three_app_router};

#[cfg(feature = "ap-three-app-base")]
const AP_REQUEST: usize = 1024;
#[cfg(feature = "ap-three-app-base")]
const AP_RESPONSE: usize = 1026;
#[cfg(feature = "ap-three-app-base")]
const AP_BANK: usize = 8192;
#[cfg(feature = "ap-three-app-base")]
const AP_OBJECTS: usize = AP_BANK - 64;
#[cfg(all(
    feature = "ap-three-app-base",
    not(feature = "ap-rsa-hw-base"),
    not(feature = "ap-three-app-direct")
))]
static AP_SHARED: apdu_mailbox::Shared<AP_REQUEST, AP_RESPONSE> = apdu_mailbox::Shared::new();
#[cfg(all(
    feature = "ap-three-app-base",
    feature = "ap-rsa-hw-base",
    not(feature = "ap-three-app-direct")
))]
#[unsafe(link_section = ".dram2_uninit")]
static mut AP_SHARED_DRAM2: MaybeUninit<apdu_mailbox::Shared<AP_REQUEST, AP_RESPONSE>> =
    MaybeUninit::uninit();
#[cfg(all(feature = "ap-three-app-base", not(feature = "ap-three-app-direct")))]
fn ap_shared() -> &'static apdu_mailbox::Shared<AP_REQUEST, AP_RESPONSE> {
    #[cfg(not(feature = "ap-rsa-hw-base"))]
    {
        &AP_SHARED
    }
    #[cfg(feature = "ap-rsa-hw-base")]

    unsafe {
        &*(*(&raw const AP_SHARED_DRAM2)).as_ptr()
    }
}
#[cfg(feature = "ap-three-app-base")]
static AP_RESERVED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ap-three-app-base")]
static AP_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(feature = "ap-three-app-base", not(feature = "ap-three-app-direct")))]
type ApduFrontend = apdu_mailbox::FrontendInto<'static, AP_REQUEST, AP_RESPONSE>;
#[cfg(all(feature = "ap-three-app-base", not(feature = "ap-three-app-direct")))]
type CcidRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    ExternalApdu<ApduFrontend, AP_RESPONSE>,
>;
#[cfg(feature = "ap-three-app-direct")]
type DirectApps = esp32s3::ap_composite::Apps<
    'static,
    esp32s3::entropy::EspEntropy,
    esp32s3::entropy::EspEntropy,
    ApClock,
    AP_BANK,
    AP_OBJECTS,
>;
#[cfg(feature = "ap-three-app-direct")]
type DirectRouter = esp32s3::ap_composite::AppRouter<
    'static,
    esp32s3::entropy::EspEntropy,
    esp32s3::entropy::EspEntropy,
    ApClock,
    AP_BANK,
    AP_OBJECTS,
    1024,
    1024,
>;
#[cfg(feature = "ap-three-app-direct")]
struct DirectHandle(
    &'static mut manekey::boundary::direct_apdu::DirectApdu<DirectRouter, DirectApps>,
);
#[cfg(feature = "ap-three-app-direct")]
impl manekey::frontend::apdu::ApduHandler<()> for DirectHandle {
    fn handle_apdu<'a>(
        &'a mut self,
        context: &mut (),
        command: &[u8],
    ) -> manekey::frontend::apdu::ApduOutcome<'a> {
        self.0.handle_apdu(context, command)
    }
    fn poll_deferred<'a>(
        &'a mut self,
        context: &mut (),
    ) -> Option<manekey::frontend::apdu::ApduReply<'a>> {
        self.0.poll_deferred(context)
    }
    fn poll_cancel(&mut self, context: &mut ()) {
        self.0.poll_cancel(context);
    }
    fn response_consumed(&mut self, context: &mut ()) {
        self.0.response_consumed(context);
    }
    fn owns_pending(&self, context: &()) -> bool {
        self.0.owns_pending(context)
    }
    fn disconnect(&mut self, context: &mut ()) {
        self.0.disconnect(context);
    }
    fn cancel_exchange(&mut self, context: &mut ()) {
        self.0.cancel_exchange(context);
    }
}
#[cfg(feature = "ap-three-app-direct")]
type CcidRouter = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    ExternalApdu<DirectHandle, AP_RESPONSE>,
>;
#[cfg(feature = "ap-three-app-base")]
fn ap_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
fn ap_rsa_live() -> bool {
    #[cfg(not(feature = "ap-three-app-direct"))]
    {
        ap_shared().request_is_live(ap_clock())
    }
    #[cfg(feature = "ap-three-app-direct")]
    {
        use core::sync::atomic::Ordering;
        AP_RESERVED.load(Ordering::Acquire) && !AP_FAULT.load(Ordering::Acquire) && {
            #[cfg(feature = "ap-three-app-direct-irq-experimental")]
            {
                s3_direct_irq::request_live()
            }
            #[cfg(not(feature = "ap-three-app-direct-irq-experimental"))]
            {
                true
            }
        }
    }
}
#[cfg(all(
    feature = "ap-rsa-hw-cooperative-base",
    not(any()                             )
))]
#[unsafe(no_mangle)]
extern "C" fn manekey_s3_rsa_request_live() -> u32 {
    u32::from(ap_rsa_live())
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
fn ap_rsa_timeout(command: &[u8]) -> Option<u32> {
    if manekey::piv::is_rsa_key_generation_apdu(command)
        || manekey::openpgp::is_key_generation_apdu(command)
    {
        Some(600_000)
    } else {
        None
    }
}
#[cfg(feature = "ap-three-app-base")]
struct ApClock;
#[cfg(feature = "ap-three-app-base")]
impl manekey::authorization::AuthorizationClock for ApClock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}

static EP_OUT_BUFFER: StaticCell<[u8; 1024]> = StaticCell::new();
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
#[cfg(all(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"))]
compile_error!("S3 dual-task and dual-core are separate boundary configurations");
#[cfg(all(
    feature = "ap-three-app-direct",
    any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core")
))]
compile_error!("S3 direct, task and core 3AP boundaries are mutually exclusive");
#[cfg(all(
    feature = "ap-three-app-base",
    not(any(
        feature = "ap-three-app-direct",
        feature = "ap-three-app-task",
        feature = "usb-ble-dual-core"
    ))
))]
compile_error!("S3 3AP requires an explicit direct, task or core boundary");
#[cfg(all(
    feature = "up-always-present",
    any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"),
    not(feature = "flash-managed-keys")
))]
compile_error!("S3 Always-UP is limited to the direct transport experiment");
#[cfg(all(feature = "up-always-present", feature = "board-ui"))]
compile_error!("S3 Always-UP does not carry the physical GPIO/LED board UI");













#[cfg(any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"))]
static MAILBOX: EspMailboxEndpoint = EspMailboxEndpoint::new();
#[cfg(feature = "usb-ble-dual-task")]
static WORKER: StaticCell<EspLocalTrustedWorker<EspSharedTrustedDispatcher>> = StaticCell::new();
#[cfg(feature = "usb-ble-dual-core")]
const APP_CORE_STACK_SIZE: usize = if cfg!(feature = "flash-managed-keys") {


    if cfg!(feature = "ap-rsa-hw-base") {
        88 * 1024
    } else {
        96 * 1024
    }
} else {
    64 * 1024
};
#[cfg(feature = "usb-ble-dual-core")]
static APP_CORE_STACK: StaticCell<Stack<APP_CORE_STACK_SIZE>> = StaticCell::new();
#[cfg(feature = "usb-ble-dual-core")]
static APP_CORE_MARKER: AtomicU32 = AtomicU32::new(0);
#[cfg(all(feature = "usb-ccid-experimental", not(feature = "ap-three-app-base")))]
#[unsafe(link_section = ".dram2_uninit")]
static mut CCID_BUFFERS: MaybeUninit<CcidIoBuffers> = MaybeUninit::uninit();
#[cfg(all(feature = "ap-three-app-base", not(feature = "ap-three-app-direct")))]
#[unsafe(link_section = ".dram2_uninit")]
static mut CCID_BUFFERS: MaybeUninit<CcidIoBuffers<CcidRouter>> = MaybeUninit::uninit();
#[cfg(feature = "ap-three-app-direct")]
static mut CCID_BUFFERS: MaybeUninit<CcidIoBuffers<CcidRouter>> = MaybeUninit::uninit();
#[cfg(not(feature = "large-response-layout"))]
static ARBITER: StaticCell<SharedArbiter> = StaticCell::new();

#[cfg(feature = "large-response-layout")]
#[unsafe(link_section = ".dram2_uninit")]
static mut ARBITER: MaybeUninit<StaticCell<SharedArbiter>> = MaybeUninit::uninit();
#[cfg(all(
    feature = "large-response-layout",
    not(feature = "usb-ccid-experimental"),
    not(feature = "ap-three-app-base")
))]
const ML_DSA_HEAP_SIZE: usize = 48 * 1024;
#[cfg(all(
    feature = "large-response-layout",
    feature = "usb-ccid-experimental",
    not(feature = "flash-managed-keys"),
    not(feature = "ap-three-app-base")
))]
const ML_DSA_HEAP_SIZE: usize = 40 * 1024;
#[cfg(all(
    feature = "large-response-layout",
    feature = "usb-ccid-experimental",
    feature = "flash-managed-keys",
    not(feature = "ap-three-app-base")
))]
const ML_DSA_HEAP_SIZE: usize = 39 * 1024;
#[cfg(feature = "ap-three-app-base")]
const ML_DSA_HEAP_SIZE: usize = 51 * 1024;

#[cfg(feature = "large-response-layout")]
#[unsafe(link_section = ".dram2_uninit")]
static mut ML_DSA_HEAP: MaybeUninit<[u8; ML_DSA_HEAP_SIZE]> = MaybeUninit::uninit();



#[cfg(all(feature = "ap-three-app-base", feature = "ap-rsa-hw-base"))]
static mut RSA_INTERNAL_HEAP: MaybeUninit<[u8; 15792]> = MaybeUninit::uninit();

esp_bootloader_esp_idf::esp_app_desc!();

#[cfg(all(
    any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core"),
    not(feature = "flash-managed-keys"),
    any(
        feature = "experimental-ml-dsa-fips204",
        feature = "usb-ccid-experimental"
    )
))]
compile_error!("S3 mailbox ML-DSA/CCID needs a separate memory and response-size review");

#[cfg(feature = "managed-internal-uart")]
#[embassy_executor::task]
async fn internal_uart_task(
    uart: Uart<'static, Async>,
    frontend: &'static mut MultiInternalFrontend<INTERNAL_FRAME_MAX>,
    response: &'static mut [u8; INTERNAL_RESPONSE_MAX],
) {
    esp32s3::internal_ingress::run_internal_uart(uart, frontend, response).await;
}

#[cfg(feature = "usb-ble-dual-task")]
#[embassy_executor::task]
async fn trusted_task(worker: &'static mut EspLocalTrustedWorker<EspSharedTrustedDispatcher>) {
    run_local_trusted_worker(worker, &MAILBOX).await;
}







































































#[esp_rtos::main]


async fn main(spawner: embassy_executor::Spawner) {
    #[cfg(not(any(feature = "usb-ble-dual-task", feature = "managed-internal-uart")))]
    let _ = spawner;
    esp_println::logger::init_logger(log::LevelFilter::Info);
    println!("MANEKEY ESP32-S3 USB/BLE FIDO boot");
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));





    #[cfg(all(
        feature = "ap-three-app-base",
        feature = "ap-rsa-hw-base",
        not(feature = "ap-three-app-direct")
    ))]

    unsafe {
        (&raw mut AP_SHARED_DRAM2).write(MaybeUninit::new(apdu_mailbox::Shared::new()))
    };








    #[cfg(feature = "ap-rsa-hw-base")]
    esp32s3::crypto::initialize_rsa_modexp(peripherals.RSA);
    #[cfg(not(feature = "large-response-layout"))]
    esp_alloc::heap_allocator!(size: 64 * 1024);
    #[cfg(feature = "large-response-layout")]
    unsafe {
        esp_alloc::HEAP.add_region(esp_alloc::HeapRegion::new(
            (&raw mut ML_DSA_HEAP).cast::<u8>(),
            ML_DSA_HEAP_SIZE,
            esp_alloc::MemoryCapability::Internal.into(),
        ));
    }
    #[cfg(all(feature = "ap-three-app-base", feature = "ap-rsa-hw-base"))]
    unsafe {
        esp_alloc::HEAP.add_region(esp_alloc::HeapRegion::new(
            (&raw mut RSA_INTERNAL_HEAP).cast::<u8>(),
            15792,
            esp_alloc::MemoryCapability::Internal.into(),
        ));
    }
    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);















































































































    #[cfg(not(feature = "ap-three-app-direct-irq-experimental"))]
    start_ble_rtos(peripherals.TIMG0, peripherals.SW_INTERRUPT);
    #[cfg(feature = "ap-three-app-direct-irq-experimental")]
    let direct_irq = {
        use esp_hal::{
            interrupt::{Priority, software::SoftwareInterruptControl},
            timer::timg::TimerGroup,
        };
        let timer = TimerGroup::new(peripherals.TIMG0);
        let interrupts = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
        esp_rtos::start(timer.timer0, interrupts.software_interrupt0);
        static EXECUTOR: StaticCell<esp_rtos::embassy::InterruptExecutor<1>> = StaticCell::new();
        EXECUTOR
            .init(esp_rtos::embassy::InterruptExecutor::new(
                interrupts.software_interrupt1,
            ))
            .start(Priority::Priority1)
    };



    let usb = Usb::new_fs(peripherals.USB_FS, peripherals.GPIO20, peripherals.GPIO19);
    let driver = Driver::new(usb, EP_OUT_BUFFER.init([0; 1024]), UsbConfig::default());
    #[cfg(not(feature = "usb-ble-dual-core"))]
    let flash: &'static SharedEspFlash<'static> =
        FLASH.init(new_shared_esp_flash(peripherals.FLASH));
    #[cfg(feature = "usb-ble-dual-core")]
    let flash: &'static SharedEspFlash<'static> =
        FLASH.init(new_multicore_shared_esp_flash(peripherals.FLASH));
    #[cfg(all(not(feature = "board-ui"), not(feature = "up-always-present")))]
    let dispatcher = build_usb_ble_direct_dispatcher_from_parts(
        flash,
        peripherals.GPIO2,
        peripherals.SHA,
        peripherals.AES,
    );
    #[cfg(all(feature = "board-ui", not(feature = "up-always-present")))]
    let dispatcher = build_usb_ble_direct_dispatcher_with_boot(
        flash,
        peripherals.GPIO0,
        peripherals.SHA,
        peripherals.AES,
    );
    #[cfg(feature = "up-always-present")]
    let dispatcher = build_usb_ble_direct_dispatcher_always_present_from_parts(
        flash,
        peripherals.SHA,
        peripherals.AES,
    );


    #[cfg(feature = "ap-three-app-base")]
    let ap_worker = {
        use esp32s3::{
            ap_composite,
            flash_region::{EspFlashRegion, EspFlashStorageSource},
            object_flash::EspObjectFlash,
        };
        use manekey::storage_region::FixedPageRegion;
        use manekey_platform_support::object_media::{binding::Binding, profiles};
        let reserved = [EspFlashRegion {
            base: 0x3f9000,
            len: 0x7000,
            source: EspFlashStorageSource::Fallback,
        }];
        let [piv, pgp] = ap_composite::resolve_media_partitions(flash, &reserved)
            .expect("explicit AP media partitions required");


        let binding = |profile: manekey_platform_support::object_media::profiles::Profile,
                       base: u32| {
            Binding::<AP_BANK, AP_OBJECTS>::new(profile.layout(
                FixedPageRegion::new(base as usize, 4096, 2),
                FixedPageRegion::new(base as usize + 8192, AP_BANK, 2),
            ))
        };
        if piv.len < 0x6000 || pgp.len < 0x6000 {
            panic!("AP media partition too small");
        }
        let piv_flash = EspObjectFlash::new(flash, piv).expect("PIV flash");
        let pgp_flash = EspObjectFlash::new(flash, pgp).expect("OpenPGP flash");
        let piv_binding = binding(profiles::PIV, piv.base);
        let pgp_binding = binding(profiles::OPENPGP, pgp.base);












        let setup = false;
        let piv_entropy = esp32s3::entropy::build_trng_entropy();
        let pgp_entropy = esp32s3::entropy::build_trng_entropy();





























        let apps = {
            let _ = setup;
            ap_composite::open_existing(
                piv_flash,
                piv_binding,
                piv_entropy,
                ApClock,
                pgp_flash,
                pgp_binding,
                pgp_entropy,
                &reserved,
                #[cfg(feature = "ap-rsa-hw-cooperative-base")]
                ap_rsa_live,
            )
        };
        let apps = apps.expect("AP media unavailable or partially initialized");


        #[cfg(not(feature = "ap-three-app-direct"))]
        let owner = alloc::boxed::Box::leak(alloc::boxed::Box::new(ap_composite::worker::<
            _,
            _,
            _,
            AP_BANK,
            AP_OBJECTS,
            1024,
            1024,
            AP_REQUEST,
            AP_RESPONSE,
        >(apps)));
        #[cfg(feature = "ap-three-app-direct")]
        let owner = {
            let owner = manekey::boundary::direct_apdu::DirectApdu::new(
                manekey_platform_support::composite::router_with_chaining_capacity(),
                apps,
            );
            #[cfg(feature = "ap-three-app-direct-irq-experimental")]
            let owner = owner.with_commit_guard(s3_direct_irq::begin_commit);
            DirectHandle(alloc::boxed::Box::leak(alloc::boxed::Box::new(owner)))
        };
        owner
    };
    #[cfg(feature = "usb-ble-dual-task")]
    let backend = {
        spawner.spawn(trusted_task(WORKER.init(EspLocalTrustedWorker::new(dispatcher))).unwrap());
        MailboxTrustedBackend::new(LocalMailboxTransport::new(&MAILBOX))
    };
    #[cfg(feature = "usb-ble-dual-core")]
    let _app_core_guard = {
        let mut cpu_control = CpuControl::new(peripherals.CPU_CTRL);
        let app_core_worker = AppCoreTrustedWorker::new(
            APP_CORE_STACK.init(Stack::new()),
            &MAILBOX,
            &APP_CORE_MARKER,
        );
        #[cfg(not(feature = "ap-three-app-base"))]
        let result = app_core_worker.start(&mut cpu_control, dispatcher, 4);
        #[cfg(feature = "ap-three-app-base")]
        let result = app_core_worker.start_with_apdu(
            &mut cpu_control,
            dispatcher,
            ap_worker,
            ap_shared(),
            &AP_RESERVED,
            &AP_FAULT,
            ap_clock,
            4,
        );
        match result {
            Ok((guard, marker)) => {
                println!("ESP32-S3 APP trusted worker marker={marker}");
                guard
            }
            Err(_) => {
                println!("ESP32-S3 APP core start failed");
                core::future::pending::<()>().await;
                unreachable!()
            }
        }
    };
    #[cfg(feature = "usb-ble-dual-core")]
    let backend = MailboxTrustedBackend::new(LocalMailboxTransport::new(&MAILBOX));
    #[cfg(not(any(feature = "usb-ble-dual-task", feature = "usb-ble-dual-core")))]
    let backend = dispatcher;
    #[cfg(feature = "ap-three-app-base")]
    let backend = FidoGate::with_fault(backend, &AP_RESERVED, &AP_FAULT);
    #[cfg(all(feature = "ap-three-app-task", feature = "usb-ble-dual-task"))]
    let ap_task = async move {
        use core::sync::atomic::Ordering;
        use manekey::boundary::{apdu_mailbox::pump_mailbox_when_fido_idle, mailbox::MailboxState};
        loop {
            if !AP_FAULT.load(Ordering::Acquire) && AP_RESERVED.load(Ordering::Acquire) {
                let idle = match MAILBOX.state() {
                    Ok(state) => state == MailboxState::Idle,
                    Err(_) => {
                        AP_FAULT.store(true, Ordering::Release);
                        false
                    }
                };
                if pump_mailbox_when_fido_idle(!idle, ap_worker, ap_shared(), ap_clock, &AP_FAULT)
                    .is_err()
                {
                    AP_RESERVED.store(true, Ordering::Release);
                    AP_FAULT.store(true, Ordering::Release);
                }
            }
            embassy_time::Timer::after_millis(2).await;
        }
    };
    #[cfg(not(feature = "large-response-layout"))]
    let arbiter_cell = &ARBITER;
    #[cfg(feature = "large-response-layout")]
    let arbiter_cell = unsafe {
        let cell = (&raw mut ARBITER).cast::<StaticCell<SharedArbiter>>();
        cell.write(StaticCell::new());
        &*cell
    };
    let arbiter = arbiter_cell.init(Mutex::<NoopRawMutex, _>::new(RefCell::new(
        IngressArbiter::new(backend),
    )));
    #[cfg(feature = "managed-internal-uart")]
    {
        let uart = Uart::new(
            peripherals.UART0,
            UartConfig::default()
                .with_baudrate(115_200)
                .with_clock_source(ClockSource::Xtal)
                .with_rx(RxConfig::default().with_fifo_full_threshold(1)),
        )
        .expect("UART0 configuration")
        .with_tx(peripherals.GPIO43)
        .with_rx(peripherals.GPIO44)
        .into_async();
        spawner.spawn(
            internal_uart_task(
                uart,
                INTERNAL.init(MultiInternalFrontend::new(0, arbiter)),
                INTERNAL_RESPONSE.init([0; INTERNAL_RESPONSE_MAX]),
            )
            .unwrap(),
        );
    }

    let profile = profile_for_esp_mac(
        efuse::base_mac_address()
            .as_bytes()
            .try_into()
            .expect("ESP base MAC has six bytes"),
    );
    let led = Output::new(peripherals.GPIO21, Level::Low, Default::default());








    #[cfg(all(feature = "usb-ccid-experimental", not(feature = "ap-three-app-base")))]
    let ccid_buffers = unsafe {
        let ptr = (&raw mut CCID_BUFFERS).cast::<CcidIoBuffers>();

        ptr.write(CcidIoBuffers::new());
        &mut *ptr
    };
    #[cfg(all(feature = "ap-three-app-base", not(feature = "ap-three-app-direct")))]
    let ccid_buffers = unsafe {
        let ptr = (&raw mut CCID_BUFFERS).cast::<CcidIoBuffers<CcidRouter>>();
        let frontend = ApduFrontend::new(ap_shared(), ap_clock, 60_000).expect("APDU mailbox");
        #[cfg(feature = "ap-rsa-hw-cooperative-base")]
        let frontend = frontend.with_timeout_selector(ap_rsa_timeout);
        ptr.write(CcidIoBuffers::with_apdu(ccid_three_app_router(frontend)));
        &mut *ptr
    };
    #[cfg(feature = "ap-three-app-direct")]
    let ccid_buffers = unsafe {
        let ptr = (&raw mut CCID_BUFFERS).cast::<CcidIoBuffers<CcidRouter>>();
        ptr.write(CcidIoBuffers::with_apdu(ccid_three_app_router(ap_worker)));
        &mut *ptr
    };
    let controller = build_ble_controller(peripherals.BT);
    let mut usb_fido = MultiUsbFrontend::new(arbiter);
    let ble_fido = build_ble_frontend(arbiter);
    println!("USB/BLE FIDO frontends initialized");



    let usb_identity = &USB_IDENTITY;
    #[cfg(not(feature = "ap-three-app-direct-irq-experimental"))]
    let usb_task = run_esp32s3_ctaphid_usb_multi(
        driver,
        &mut usb_fido,
        usb_identity,
        #[cfg(feature = "usb-ccid-experimental")]
        ccid_buffers,
    );
    #[cfg(feature = "ap-three-app-direct-irq-experimental")]
    let usb_task = s3_direct_irq::run(
        driver,
        &mut usb_fido,
        usb_identity,
        ccid_buffers,
        direct_irq,
    );
    let ble_task = run_ble_peripheral_encrypted_with_profile_and_bond_store(
        controller,
        led,
        ble_fido,
        profile,
        EspFlashBondStore::new(flash),
    );
    #[cfg(all(not(feature = "board-ui"), not(feature = "ap-three-app-task")))]
    join(usb_task, ble_task).await;
    #[cfg(all(not(feature = "board-ui"), feature = "ap-three-app-task"))]
    join(join(usb_task, ble_task), ap_task).await;
    #[cfg(all(
        feature = "board-ui",
        not(any()                     ),
        not(feature = "ap-three-app-task")
    ))]
    join(
        join(usb_task, ble_task),
        run_status_pixel(peripherals.RMT, peripherals.GPIO48),
    )
    .await;
    #[cfg(all(
        feature = "board-ui",
        not(any()                     ),
        feature = "ap-three-app-task"
    ))]
    join(
        join(
            join(usb_task, ble_task),
            run_status_pixel(peripherals.RMT, peripherals.GPIO48),
        ),
        ap_task,
    )
    .await;





















    unreachable!()
}
