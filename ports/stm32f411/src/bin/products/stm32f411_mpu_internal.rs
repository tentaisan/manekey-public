
#![no_std]
#![no_main]


#[cfg(feature = "f411-direct-restartable-rsa-common")]
compile_error!("restartable RSA typecheck is not an executable MPU runtime");
#[cfg(all(feature = "mpu-composite-restartable-rsa-link-probe", any(feature = "f411-physical-diagnostic", feature = "f411-composite-normal-runtime-experimental")))]
compile_error!("MPU restartable RSA probe is link-only and cannot enable a physical runtime");
#[cfg(all(feature = "f411-mpu-restartable-rsa-fixture", any(any()                               , feature = "f411-migration-cutover-on-boot", feature = "f411-physical-idle-candidate")))]
compile_error!("MPU RSA fixture excludes migration and other physical diagnostics");
#[cfg(all(feature = "mpu-composite-restartable-rsa-link-probe", not(feature = "f411-mpu-restartable-rsa-fixture")))]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_RSA_ANALYSIS_HALT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "f411-mpu-restartable-rsa-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_MPU_RSA_FIXTURE: u32 = 0x4d4b4d52;
#[cfg(feature = "f411-mpu-rsa-erased-resource-fixture")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_MPU_RSA_ERASED_RESOURCE_FIXTURE: u32 = 0x4d524552;


use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m_rt::entry;
use embassy_stm32::{gpio, mode::Blocking, usart};
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
use embassy_stm32::pac::interrupt;
#[cfg(feature = "mpu-usb-hid")]
use manekey::frontend::{
    ctaphid::CtaphidReportFrontend,
    ingress::{IngressId, IngressKind},
};
#[cfg(any(not(feature = "physical-up"), any()                                  ))]
use manekey::presence::AlwaysPresent;
use manekey::{
    boundary::local_trusted_call::{SharedTrustedCallBackend, SharedTrustedCallState},
    ctaphid::{
        crypto::SoftwareClientPinCrypto,
        entropy::HmacDrbgEntropy,
        pin_uv_auth::{JournaledPinUvAuthStorage, PinUvAuthTokenClock, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::{TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    frontend::{
        ingress::IngressArbiter,
        internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    },
    presence::{NoPresenceObserver, PresenceUiHint},
    security::{SharedMemoryRegion, trusted_status},
    user_interface::UiPresenceObserver,
};
#[cfg(not(feature = "mpu-apdu-layout-probe"))]
use manekey::security::dispatch_trusted_call_from_shared;
use manekey_stm32f411::{
    entropy::ExperimentalEntropy,
    storage::{Journal, SharedFlash},
    ui::STATUS,
};
use static_cell::StaticCell;
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
mod privileged_uart_rx;
#[cfg(feature = "dual-task")]
compile_error!("MPU image has a dedicated PSP/SVC scheduler");
#[cfg(all(feature = "mpu-composite-static-frontend-link-probe", feature = "mpu-composite-rtos-svc-link-probe"))]
compile_error!("cooperative frontend probe does not support the RTOS SVC experiment");


#[cfg(all(feature = "f411-composite-normal-candidate", feature = "f411-physical-idle-candidate"))]
compile_error!("the separate normal candidate must not enable FIDO idle erase");
#[cfg(all(feature = "f411-composite-normal-runtime-experimental", any(any()                               , feature = "f411-migration-cutover-on-boot")))]
compile_error!("normal runtime candidate cannot enable diagnostic or migration startup");


#[cfg(all(feature = "usb-ccid", not(feature = "mpu-usb-hid")))]
compile_error!("select mpu-usb-ccid for MPU bulk transport");
#[cfg(feature = "usb-ccid")]
use manekey::frontend::ccid::CcidFrontend;
#[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
use manekey::frontend::ccid::CCID_RESPONSE_MAX;
#[cfg(feature = "usb-ccid")]
use manekey::transport::usb::ccid_bulk::{CcidBulkAssembler, CcidBulkResponseCursor};
#[cfg(feature = "usb-ccid")]
use manekey_stm32f411::mpu_usb::BulkPacket;
#[cfg(all(feature = "physical-up", not(any()                                  )))]
type Presence = manekey_stm32f411::ui::PhysicalPresence;
#[cfg(any(not(feature = "physical-up"), any()                                  ))]
type Presence = AlwaysPresent;
struct Clock;
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}
type Dispatcher = TrustedDispatcher<
    Journal,
    Presence,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<Journal>, SoftwareClientPinCrypto, Clock>,
    manekey_stm32f411::key_store::KeyStore,
    HmacDrbgEntropy<ExperimentalEntropy>,
    UiPresenceObserver<NoPresenceObserver, &'static manekey::user_interface::AtomicUiStatus>,
>;
struct Kernel {
    #[cfg(not(feature = "mpu-composite-runtime-link-probe"))]
    dispatcher: Dispatcher,
    uart: usart::Uart<'static, Blocking>,
    led: gpio::Output<'static>,
}
static KERNEL: StaticCell<Kernel> = StaticCell::new();
static mut KERNEL_PTR: *mut Kernel = core::ptr::null_mut();
#[cfg(feature = "mpu-composite-runtime-link-probe")]
static COMPOSITE_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(all(feature = "mpu-composite-cooperative-link-probe", feature = "flash-managed-key-setup"))]
compile_error!("cooperative link-only startup requires existing keys; setup is not permitted");
#[cfg(feature = "mpu-composite-cooperative-link-probe")]
static TURN_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);



const SHARED: SharedMemoryRegion = SharedMemoryRegion {
    start: 0x20014000,
    end: 0x2001c000,
};
const PSP_START: u32 = 0x2001c100;
const PSP_END: u32 = 0x20020000;



#[unsafe(no_mangle)]
pub static MPU_STAGE: AtomicU32 = AtomicU32::new(0);





unsafe extern "C" {
    static _stack_end: u8;
    static _stack_start: u8;
}



#[cfg(any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture"))]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_RESOURCE_DIAGNOSTIC: u32 = 0x52534345;









fn msp_guard() -> u32 {
    (core::ptr::addr_of!(_stack_end) as u32 + 255) & !255
}















#[repr(C, align(8))]
struct Workspace {
    call: SharedTrustedCallState,
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    response: [u8; TRUSTED_RESPONSE_MAX + 32],
    #[cfg(feature = "mpu-usb-hid")]
    hid: CtaphidReportFrontend,
    #[cfg(feature = "mpu-usb-hid")]
    report: [u8; 64],
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid: CcidFrontend,
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid_request: CcidBulkAssembler<CCID_RESPONSE_MAX>,
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid_response: [u8; CCID_RESPONSE_MAX],
    #[cfg(feature = "usb-ccid")]
    ccid_packet: BulkPacket,
}
const _: () = assert!(core::mem::size_of::<Workspace>() <= 32768);
#[unsafe(link_section = ".mpu_shared")]
static mut WORKSPACE: Workspace = Workspace {
    call: SharedTrustedCallState::new(),
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    response: [0; TRUSTED_RESPONSE_MAX + 32],
    #[cfg(feature = "mpu-usb-hid")]
    hid: CtaphidReportFrontend::new(),
    #[cfg(feature = "mpu-usb-hid")]
    report: [0; 64],
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid: CcidFrontend::new(0),
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid_request: CcidBulkAssembler::new(),
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    ccid_response: [0; CCID_RESPONSE_MAX],
    #[cfg(feature = "usb-ccid")]
    ccid_packet: BulkPacket {
        len: 0,
        data: [0; 64],
    },
};
#[unsafe(link_section = ".mpu_psp")]
#[used]
static mut STACK: [u8; 16384] = [0; 16384];


#[cfg(feature = "mpu-apdu-layout-probe")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_LINK_ONLY: u32 = 0x4d4b4c4f;
#[cfg(any(feature = "f411-composite-normal-runtime-experimental", feature = "f411-standalone-blank"))]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_NORMAL_RUNTIME_EXPERIMENTAL: u32 = 0x4d4b4e52;
#[cfg(feature = "f411-physical-diagnostic")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_PHYSICAL_DIAGNOSTIC: u32 = 0x4d4b4447;
#[cfg(feature = "f411-migration-cutover-on-boot")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_MIGRATION_CUTOVER_ON_BOOT: u32 = 0x4d4b4d43;






#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[unsafe(link_section = ".mpu_shared")]
static mut APDU_SHARED_PROBE: manekey::boundary::arm_apdu_gateway::ArmApduWorkspace =
    manekey::boundary::arm_apdu_gateway::ArmApduWorkspace::new();
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
type ApduPrivateProbe = manekey::boundary::apdu_gateway::PrivateWorkspace;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
type ApduPrivateProbe = manekey::boundary::apdu_gateway::PrivateWorkspaceSized<1024>;
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
static mut APDU_PRIVATE_PROBE: ApduPrivateProbe = ApduPrivateProbe::new();
#[cfg(feature = "mpu-apdu-layout-probe")]
const APDU_SVC: u8 = if cfg!(feature = "mpu-composite-rtos-svc-link-probe") { 142 } else { 14 };
const APP_SVC_BASE: u8 = if cfg!(feature = "mpu-composite-rtos-svc-link-probe") { 128 } else { 0 };
#[cfg(feature = "mpu-apdu-layout-probe")]
type ApduGateProbe = manekey::boundary::arm_apdu_gateway::ArmApduGateway<
    'static,
    manekey::boundary::arm_m_mpu::SvcApduCallGate<APDU_SVC>,
>;
#[cfg(feature = "mpu-apdu-layout-probe")]
type CcidRouterProbe = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::apdu::BorrowedApdu<'static, ExternalProbe>,
>;
#[cfg(feature = "mpu-apdu-layout-probe")]
type ExternalProbe = manekey::frontend::ingress::external_apdu::ExternalApdu<ApduGateProbe, 4096>;
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[unsafe(link_section = ".mpu_shared")]
static mut EXTERNAL_PROBE: core::mem::MaybeUninit<ExternalProbe> = core::mem::MaybeUninit::uninit();
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[unsafe(link_section = ".mpu_shared")]
static mut CCID_ROUTER_PROBE: core::mem::MaybeUninit<CcidFrontend<CcidRouterProbe>> = core::mem::MaybeUninit::uninit();
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[unsafe(link_section = ".mpu_shared")]
static mut CCID_REQUEST_PROBE: CcidBulkAssembler<4108> = CcidBulkAssembler::new();
#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[unsafe(link_section = ".mpu_shared")]
static mut CCID_RESPONSE_PROBE: [u8; 4108] = [0; 4108];

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
type PrivilegedCcidHandler = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<manekey::boundary::apdu_mailbox::FrontendInto<'static, 1024, 1024, ApduMailboxEndpoint>, 1024>,
>;
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
type PrivilegedCcidContext = IngressArbiter<manekey::frontend::ingress::external_apdu::FidoGate<'static, PrivilegedFido>>;
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
type PrivilegedCcidOwner = manekey::transport::usb::embassy::privileged_ccid_owner::Owner<'static, 1034, 1024, 1024, PrivilegedCcidHandler, PrivilegedCcidContext>;
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
static mut PRIVILEGED_CCID: core::mem::MaybeUninit<PrivilegedCcidOwner> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
static PRIVILEGED_APDU_RESERVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
#[used]
#[unsafe(no_mangle)]
static MANEKEY_F411_PRIVILEGED_CCID_LIMITS: [u32; 4] = [1034, 1024, 1024, core::mem::size_of::<PrivilegedCcidOwner>() as u32];
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
const _: () = assert!(1034 >= 1024 + 10);
#[cfg(feature = "mpu-apdu-layout-probe")]
#[unsafe(link_section = ".mpu_shared")]
static APDU_RESERVED_PROBE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "mpu-apdu-layout-probe")]
struct ApduProbe { pending: bool }
#[cfg(feature = "mpu-apdu-layout-probe")]
static mut APDU_HANDLER_PROBE: ApduProbe = ApduProbe { pending: false };
#[cfg(all(feature = "mpu-composite-type-probe", not(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))))]
#[global_allocator]

static TYPE_PROBE_ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
struct DiagnosticAllocator(embedded_alloc::LlffHeap);
#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
#[global_allocator]
static TYPE_PROBE_ALLOCATOR: DiagnosticAllocator = DiagnosticAllocator(embedded_alloc::LlffHeap::empty());
#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
#[unsafe(no_mangle)]
static RAM_DIAGNOSTIC_HEAP_PEAK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
#[unsafe(no_mangle)]
static RAM_DIAGNOSTIC_HEAP_FAILURE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);



#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
impl DiagnosticAllocator {
    unsafe fn init(&self, start: usize, size: usize) { unsafe { self.0.init(start, size) } }
}
#[cfg(any(any()                              , any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture")))]
unsafe impl core::alloc::GlobalAlloc for DiagnosticAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let ptr = unsafe { core::alloc::GlobalAlloc::alloc(&self.0, layout) };
        if ptr.is_null() { RAM_DIAGNOSTIC_HEAP_FAILURE.store(layout.size(), Ordering::Relaxed); }
        else { RAM_DIAGNOSTIC_HEAP_PEAK.fetch_max(self.0.used(), Ordering::Relaxed); }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        unsafe { core::alloc::GlobalAlloc::dealloc(&self.0, ptr, layout) }
    }
}
#[cfg(all(feature = "mpu-composite-type-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
type RealRouterProbe = manekey_platform_support::composite::Router<
    manekey_stm32f411::composite_runtime::Piv,
    manekey_stm32f411::composite_runtime::Pgp,
    manekey_platform_support::composite::NoObserver,
    1024,
    1024,
>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[cfg(feature = "mpu-composite-wide-chaining-link-probe")]
const COMPOSITE_CHAIN_CAPACITY: usize = 2048;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[cfg(not(feature = "mpu-composite-wide-chaining-link-probe"))]
const COMPOSITE_CHAIN_CAPACITY: usize = 1024;
#[cfg(all(feature = "mpu-composite-mailbox-link-probe", feature = "mpu-composite-wide-chaining-link-probe"))]
const COMPOSITE_RESPONSE_CAPACITY: usize = 2048;
#[cfg(all(feature = "mpu-composite-mailbox-link-probe", not(feature = "mpu-composite-wide-chaining-link-probe")))]
const COMPOSITE_RESPONSE_CAPACITY: usize = 1024;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
type RealRouterProbe = manekey_platform_support::composite::IndependentRouter<
    manekey_stm32f411::composite_runtime::MailboxPiv,
    manekey_stm32f411::composite_runtime::MailboxPgp,
    manekey_platform_support::composite::NoObserver,
    COMPOSITE_RESPONSE_CAPACITY,
    COMPOSITE_CHAIN_CAPACITY,
    1024,
    1024,
>;
#[cfg(all(feature = "mpu-composite-type-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
type RealHandlerProbe = manekey::boundary::direct_apdu::DirectApdu<
    RealRouterProbe,
    manekey_stm32f411::composite_runtime::Apps,
>;
#[cfg(all(feature = "mpu-composite-type-probe", not(feature = "mpu-composite-mailbox-link-probe")))]

static mut REAL_HANDLER_BUDGET: core::mem::MaybeUninit<RealHandlerProbe> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[cfg(feature = "mpu-fido-worker-link-probe")]
type ApduMailboxEndpoint = manekey::boundary::mailbox::CompactMailboxEndpoint<1024, 1024, 1024>;
#[cfg(feature = "mpu-fido-worker-link-probe")]
type ApduMailboxSession = manekey::boundary::mailbox::CompactWorkerSession<'static, 1024, 1024, 1024>;
#[cfg(all(feature = "mpu-composite-mailbox-link-probe", not(feature = "mpu-fido-worker-link-probe")))]
type ApduMailboxEndpoint = manekey::boundary::mailbox::MailboxEndpoint<1024, 1024>;
#[cfg(all(feature = "mpu-composite-mailbox-link-probe", not(feature = "mpu-fido-worker-link-probe")))]
type ApduMailboxSession = ();
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
type RealMailboxWorker = manekey::boundary::apdu_mailbox::Worker<
    RealRouterProbe,
    manekey_stm32f411::composite_runtime::MailboxApps,
    1024,
    1024,
    ApduMailboxSession,
    { if cfg!(feature = "mpu-fido-worker-link-probe") { 0 } else { 1024 } },
>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[used]
#[unsafe(no_mangle)]
static F411_MAILBOX_SIZE_COMPARISON: [u32; 6] = [
    core::mem::size_of::<manekey::boundary::apdu_mailbox::Shared<1024, 1024>>() as u32,
    core::mem::size_of::<manekey::boundary::apdu_mailbox::Frontend<'static, 1024, 1024>>() as u32,
    core::mem::size_of::<RealMailboxWorker>() as u32,
    core::mem::size_of::<manekey::boundary::apdu_mailbox::Shared<4096, 4096>>() as u32,
    core::mem::size_of::<manekey::boundary::apdu_mailbox::Frontend<'static, 4096, 4096>>() as u32,
    core::mem::size_of::<manekey::boundary::apdu_mailbox::Worker<RealRouterProbe, manekey_stm32f411::composite_runtime::MailboxApps, 4096, 4096>>() as u32,
];
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
static APDU_PRIVATE_MAILBOX: manekey::boundary::apdu_mailbox::Shared<1024, 1024, ApduMailboxEndpoint> =
    manekey::boundary::apdu_mailbox::Shared::with_endpoint(ApduMailboxEndpoint::new());
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
static APDU_WORKER_STATE: manekey_stm32f411::composite_shared::TrustedWorkerState<'static> =
    manekey_stm32f411::composite_shared::TrustedWorkerState::new(&TRUSTED_OWNER);
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
static TRUSTED_OWNER: manekey_stm32f411::composite_shared::TrustedOwnerGate =
    manekey_stm32f411::composite_shared::TrustedOwnerGate::new();
#[cfg(feature = "mpu-fido-worker-link-probe")]
static FIDO_ENDPOINT: manekey::boundary::mailbox::CompactMailboxEndpoint<
    { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX },
    { manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX },
    { if manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX > manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX } else { manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX } },
> = manekey::boundary::mailbox::CompactMailboxEndpoint::new();
#[cfg(feature = "mpu-fido-worker-link-probe")]
static FIDO_CANCEL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-fido-worker-link-probe")]
static IDLE_MEDIA_INVALIDATE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "f411-idle-physical-erase-contract")]
static IDLE_FLASH_TURN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-fido-worker-link-probe")]
static FIDO_OWNER_INITIALIZED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "mpu-fido-worker-link-probe")]
static FIDO_FLASH_REQUEST: critical_section::Mutex<core::cell::RefCell<Option<manekey::frontend::ingress::IngressRequest>>> =
    critical_section::Mutex::new(core::cell::RefCell::new(None));
#[cfg(feature = "mpu-fido-worker-link-probe")]
static FIDO_WORKER_STATE: manekey_stm32f411::composite_shared::TrustedWorkerState<'static> =
    manekey_stm32f411::composite_shared::TrustedWorkerState::new(&TRUSTED_OWNER);
#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
static FLASH_REQUEST: critical_section::Mutex<core::cell::RefCell<Option<manekey_stm32f411::ccid_flash_candidate::Ticket>>> =
    critical_section::Mutex::new(core::cell::RefCell::new(None));
#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-privileged-ccid-owner-link-probe"))]
static FLASH_REQUEST: critical_section::Mutex<core::cell::RefCell<Option<manekey_stm32f411::ccid_flash_candidate::BoundTicket>>> =
    critical_section::Mutex::new(core::cell::RefCell::new(None));



#[cfg(feature = "mpu-composite-mailbox-link-probe")]
static mut MAILBOX_WORKER_BUDGET: core::mem::MaybeUninit<RealMailboxWorker> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-cooperative-link-probe")]
static mut MAILBOX_APPS_STAGING: core::mem::MaybeUninit<manekey_stm32f411::composite_runtime::MailboxApps> = core::mem::MaybeUninit::uninit();
#[cfg(all(feature = "mpu-composite-mailbox-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
static mut MAILBOX_FRONTEND_BUDGET: core::mem::MaybeUninit<
    manekey::boundary::apdu_mailbox::Frontend<'static, 1024, 1024, ApduMailboxEndpoint>,
> = core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
fn retain_build_real_frontend() -> Result<manekey::boundary::apdu_mailbox::Frontend<'static, 1024, 1024, ApduMailboxEndpoint>, manekey::boundary::mailbox::MailboxError> {
    #[cfg(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe"))]
    let selector = manekey_stm32f411::composite_shared::cooperative_generation_timeout;
    #[cfg(not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe")))]
    let selector = manekey_stm32f411::composite_shared::openpgp_generation_timeout;
    Ok(manekey::boundary::apdu_mailbox::Frontend::new(&APDU_PRIVATE_MAILBOX, mailbox_clock, 20_000)?
        .with_timeout_selector(selector))
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
fn retain_build_real_worker(
    destination: &mut core::mem::MaybeUninit<RealMailboxWorker>,
    apps: manekey_stm32f411::composite_runtime::MailboxApps,
) {
    let router = manekey_platform_support::composite::router_with_independent_capacities::<
        manekey_stm32f411::composite_runtime::MailboxPiv,
        manekey_stm32f411::composite_runtime::MailboxPgp,
        manekey_platform_support::composite::NoObserver,
        COMPOSITE_RESPONSE_CAPACITY,
        COMPOSITE_CHAIN_CAPACITY,
        1024,
        1024,
    >(1022, 1022);
    destination.write(RealMailboxWorker::with_response_storage(router, apps));
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
unsafe fn retain_real_mailbox_paths(
    frontend: *mut manekey::boundary::apdu_mailbox::Frontend<'static, 1024, 1024, ApduMailboxEndpoint>,
    fido: *const CompactDispatcher,
    descriptor: u32,
    scratch: *mut ApduPrivateProbe,
) -> u32 {
    let Some(owner) = TRUSTED_OWNER.try_enter() else {
        return unsafe { manekey::security::reject_shared_busy(SHARED, descriptor, manekey::security::SharedCallKind::Apdu) };
    };

    let (frontend, fido, scratch) = unsafe { (&mut *frontend, &*fido, &mut *scratch) };
    let fido_busy = manekey::ctaphid::trusted::TrustedBackend::is_busy(fido);
    let allowed = manekey_stm32f411::composite_shared::mailbox_accepts_apdu(
        fido_busy,
        frontend.is_poisoned(), APDU_WORKER_STATE.active(), APDU_WORKER_STATE.fault(),
    );
    let result = unsafe { manekey::boundary::apdu_gateway::dispatch_from_shared_with_admission(
        SHARED, descriptor, frontend, &mut (), scratch,
        |op| op != manekey::security::trusted_operation::APDU_SUBMIT
            || allowed,
    ) };
    owner.finish();
    result
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
unsafe fn retain_pump_real_worker(worker: *mut RealMailboxWorker, fido: *const CompactDispatcher) -> u32 {
    let Some(owner) = TRUSTED_OWNER.try_enter() else { return trusted_status::BUSY };
    #[cfg(not(feature = "mpu-fido-worker-link-probe"))]
    let busy = manekey::ctaphid::trusted::TrustedBackend::is_busy(unsafe { &*fido });
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    let busy = FIDO_WORKER_STATE.active() || FIDO_WORKER_STATE.fault()
        || unsafe { (&mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr()).context_mut().is_busy() };
    let Some(permit) = APDU_WORKER_STATE.try_start(&owner, busy) else {
        owner.finish();
        return trusted_status::BUSY;
    };
    owner.finish();

    let worker = unsafe { &mut *worker };
    #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
    critical_section::with(|cs| {
        *FLASH_REQUEST.borrow(cs).borrow_mut() = manekey_stm32f411::mpu_usb::ccid_flash_candidate_ticket();
    });
    #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-privileged-ccid-owner-link-probe"))]
    critical_section::with(|cs| {
        let ticket = manekey_stm32f411::mpu_usb::ccid_flash_candidate_ticket();
        let owner = flash_owner_identity();
        let pending = manekey::transport::usb::embassy::privileged_pump::ccid_input_pending();
        let bound = if pending { None } else {
            ticket.zip(owner).and_then(|(ticket, owner)| manekey_stm32f411::ccid_flash_candidate::BoundTicket::bind(ticket, owner))
        };
        *FLASH_REQUEST.borrow(cs).borrow_mut() = bound;













    });
    let result = worker.pump(&APDU_PRIVATE_MAILBOX, mailbox_clock);








    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    critical_section::with(|cs| *FLASH_REQUEST.borrow(cs).borrow_mut() = None);










    let success = result.is_ok() && !worker.is_poisoned();
    permit.finish(success);
    if success { trusted_status::OK } else { trusted_status::INVALID_OPERATION }
}
#[cfg(feature = "mpu-composite-compact-journal-probe")]
type CompactManagedKeys = manekey::ctaphid::managed_key_store::ManagedPrivateKeyStore<
    manekey::ctaphid::flash_key_storage::FlashKeyStorage<manekey_stm32f411::composite_runtime::KeyPages>,
    manekey::ctaphid::crypto::SoftwareEs256,
>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[cfg(not(feature = "mpu-fido-worker-link-probe"))]
type CompactEntropy = HmacDrbgEntropy<manekey_stm32f411::composite_runtime::SharedEntropy>;
#[cfg(feature = "mpu-fido-worker-link-probe")]
type CompactEntropy = manekey::crypto_service::entropy::GuardedEntropy<
    HmacDrbgEntropy<manekey_stm32f411::composite_runtime::SharedEntropy>,
>;
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
type CompactDispatcher = TrustedDispatcher<
    Journal,
    Presence,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<Journal>, SoftwareClientPinCrypto, Clock>,
    CompactManagedKeys,
    CompactEntropy,
    UiPresenceObserver<NoPresenceObserver, &'static manekey::user_interface::AtomicUiStatus>,
>;
#[cfg(all(feature = "mpu-privileged-ccid-owner-link-probe", not(feature = "mpu-fido-worker-link-probe")))]
struct PrivilegedFido(*mut CompactDispatcher);
#[cfg(all(feature = "mpu-privileged-ccid-owner-link-probe", not(feature = "mpu-fido-worker-link-probe")))]
impl PrivilegedFido {
    fn blocked() -> bool { APDU_WORKER_STATE.active() || APDU_WORKER_STATE.fault() }
}
#[cfg(all(feature = "mpu-privileged-ccid-owner-link-probe", not(feature = "mpu-fido-worker-link-probe")))]
impl manekey::ctaphid::trusted::TrustedBackend for PrivilegedFido {


    fn is_processing(&self) -> bool { Self::blocked() || unsafe { (&*self.0).is_processing() } }
    fn begin_transaction(&mut self) { if !Self::blocked() { unsafe { (&mut *self.0).begin_transaction() } } }
    fn finish_transaction(&mut self, commit: bool) -> bool { !Self::blocked() && unsafe { (&mut *self.0).finish_transaction(commit) } }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> manekey::ctaphid::trusted::TrustedResult<'a> {
        if Self::blocked() { return manekey::ctaphid::trusted::TrustedResult::Busy; }
        unsafe { (&mut *self.0).submit_cbor(request) }
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> manekey::ctaphid::trusted::TrustedResult<'a> {
        if Self::blocked() { return manekey::ctaphid::trusted::TrustedResult::Busy; }
        unsafe { (&mut *self.0).submit_u2f(request) }
    }
    fn poll<'a>(&'a mut self) -> Option<manekey::ctaphid::trusted::TrustedResult<'a>> {
        if Self::blocked() { return None; }
        unsafe { (&mut *self.0).poll() }
    }
    fn cancel(&mut self) -> bool { !Self::blocked() && unsafe { (&mut *self.0).cancel() } }
    fn is_busy(&self) -> bool { Self::blocked() || unsafe { (&*self.0).is_busy() } }
}
#[cfg(feature = "mpu-fido-worker-link-probe")]
type PrivilegedFido = manekey::boundary::mailbox_backend::MailboxTrustedBackend<
    manekey::boundary::mailbox::CompactMailboxTransport<'static,
        { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX },
        { manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX },
        { if manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX > manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX { manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX } else { manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX } }>,
>;
#[cfg(feature = "mpu-fido-worker-link-probe")]
const FIDO_OWNED_SCRATCH: usize = if manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX > 1024 {
    manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX
} else { 0 };
#[cfg(feature = "mpu-fido-worker-link-probe")]
static mut FIDO_WORKER: core::mem::MaybeUninit<
    manekey::boundary::copied_mailbox::CopiedBackendWorker<&'static mut CompactDispatcher, FIDO_OWNED_SCRATCH>
> = core::mem::MaybeUninit::uninit();

#[cfg(feature = "mpu-fido-worker-link-probe")]
fn pump_fido_worker() -> u32 {
    let Some(owner) = TRUSTED_OWNER.try_enter() else { return trusted_status::BUSY; };
    let Some(permit) = FIDO_WORKER_STATE.try_start(&owner, APDU_WORKER_STATE.active() || APDU_WORKER_STATE.fault()) else {
        owner.finish(); return trusted_status::BUSY;
    };

    let request = unsafe { (&mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr()).context_mut().request() };
    critical_section::with(|cs| *FIDO_FLASH_REQUEST.borrow(cs).borrow_mut() = request);
    owner.finish();
    struct ClearRequest;
    impl Drop for ClearRequest {
        fn drop(&mut self) {
            critical_section::with(|cs| *FIDO_FLASH_REQUEST.borrow(cs).borrow_mut() = None);
        }
    }
    let _clear_request = ClearRequest;
    let fido = unsafe { &mut *(*core::ptr::addr_of_mut!(FIDO_WORKER)).as_mut_ptr() };
    let result = if FIDO_OWNED_SCRATCH != 0 {
        fido.pump_once(&FIDO_ENDPOINT)
    } else {


        let apdu = unsafe { &mut *(*core::ptr::addr_of_mut!(MAILBOX_WORKER_BUDGET)).as_mut_ptr() };
        let Some(scratch) = apdu.idle_request_scratch(&APDU_PRIVATE_MAILBOX) else {
            permit.finish(true);
            return trusted_status::BUSY;
        };
        let Ok(scratch) = (&mut scratch[..manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX]).try_into() else {
            permit.finish(false);
            return trusted_status::INVALID_OPERATION;
        };
        fido.pump_once_using(&FIDO_ENDPOINT, scratch)
    };
    permit.finish(result.is_ok());
    if result.is_ok() { trusted_status::OK } else { trusted_status::INVALID_OPERATION }
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
static mut COMPACT_DISPATCHER_BUDGET: core::mem::MaybeUninit<CompactDispatcher> =
    core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-heap-key-page-probe")]
static mut COMPOSITE_MANAGER_BUDGET: core::mem::MaybeUninit<manekey_stm32f411::composite_runtime::Manager> =
    core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-heap-key-page-probe")]
#[repr(align(8))]
#[allow(dead_code)]
struct HeapBudget([u8; 32768]);
#[cfg(feature = "mpu-composite-heap-key-page-probe")]
static mut COMPOSITE_HEAP_BUDGET: core::mem::MaybeUninit<HeapBudget> =
    core::mem::MaybeUninit::uninit();
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
fn mailbox_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
fn mailbox_entropy_live() -> bool {
    #[cfg(feature = "mpu-composite-cooperative-link-probe")]
    if APDU_PRIVATE_MAILBOX.request_is_live(mailbox_clock()) {
        cooperative_user_turn(cooperative_frontend_turn);
    }
    APDU_PRIVATE_MAILBOX.request_is_live(mailbox_clock())
}
#[cfg(feature = "mpu-fido-worker-link-probe")]
fn fido_entropy_live() -> bool {
    if FIDO_WORKER_STATE.active() && !FIDO_CANCEL.load(Ordering::Acquire) {
        cooperative_user_turn(cooperative_frontend_turn);
    }
    !FIDO_CANCEL.load(Ordering::Acquire)
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
unsafe fn retain_compact_admission(
    dispatcher: *mut CompactDispatcher,
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    frontend: *const manekey::boundary::apdu_mailbox::Frontend<'static, 1024, 1024>,
    descriptor: u32,
) -> u32 {
    let Some(owner) = TRUSTED_OWNER.try_enter() else {
        return unsafe { manekey::security::reject_shared_busy(SHARED, descriptor, manekey::security::SharedCallKind::Trusted) };
    };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let dispatcher = unsafe { &mut *dispatcher };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let frontend = unsafe { &*frontend };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let pending = manekey::frontend::apdu::ApduHandler::owns_pending(frontend, &())
        || frontend.is_poisoned() || APDU_WORKER_STATE.active() || APDU_WORKER_STATE.fault();
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    let pending = unsafe { (&*(*core::ptr::addr_of!(PRIVILEGED_CCID)).as_ptr()).pending() } || APDU_WORKER_STATE.active() || APDU_WORKER_STATE.fault();
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    let mut binding = unsafe { (&mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr()).context_mut() }
        .bind(IngressId::new(IngressKind::UsbHid, 0));
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    let dispatcher = &mut binding;
    let result = unsafe { manekey::security::dispatch_trusted_call_from_shared_with_admission_mode(
        SHARED, descriptor, dispatcher,
        |op| !APDU_WORKER_STATE.active() && (!matches!(op, manekey::security::trusted_operation::SUBMIT_CBOR
            | manekey::security::trusted_operation::SUBMIT_U2F) || !pending),
        cfg!(feature = "mpu-fido-worker-link-probe"),
    ) };
    owner.finish();
    result
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
fn retain_build_compact_dispatcher<'a>(
    destination: &'a mut core::mem::MaybeUninit<CompactDispatcher>,
    flash: &'static SharedFlash,
    presence: Presence,
    keys: CompactManagedKeys,
    entropy: manekey_stm32f411::composite_runtime::SharedEntropy,
) -> Result<&'a mut CompactDispatcher, ()> {
    let entropy = HmacDrbgEntropy::new(entropy).map_err(|_| ())?;
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    let entropy = manekey::crypto_service::entropy::GuardedEntropy::new(entropy, fido_entropy_live);
    Ok(TrustedDispatcher::initialize_in_place_with_storage_and_observer(
        destination,
        |slot| Storage::initialize_in_place(slot, |backend| backend.write(Journal::credentials(flash))),
        presence,
        UnavailableUserVerification,
        StoredPinUvAuthProvider::new_with_clock(
            JournaledPinUvAuthStorage::new(Journal::pin(flash)), Clock,
        ),
        keys,
        entropy,
        manekey::transport::USB_TRANSPORTS,
        UiPresenceObserver::new(NoPresenceObserver, &STATUS),
    ))
}
#[cfg(feature = "mpu-composite-mailbox-link-probe")]
#[inline(never)]
fn retain_open_composite_runtime(
    manager: &'static manekey_stm32f411::composite_runtime::Manager,
    root: &[u8; 32],
    flash: &'static SharedFlash,
    records: &mut Storage<Journal>,
    mut entropy: manekey_stm32f411::composite_runtime::SharedEntropy,
    presence: Presence,
    destination: &mut core::mem::MaybeUninit<CompactDispatcher>,
    worker_destination: &mut core::mem::MaybeUninit<RealMailboxWorker>,
) -> Result<(), ()> {
    let apps = manekey_stm32f411::composite_runtime::open_mailbox_apps(manager, root, entropy, mailbox_entropy_live)
        .map_err(|_| ())?;
    let pages = manekey_stm32f411::composite_runtime::key_pages(manager).map_err(|_| ())?;
    let keys = manekey_stm32f411::key_store::open_managed_pages(pages, &mut entropy, records)?;
    let _ = retain_build_compact_dispatcher(destination, flash, presence, keys, entropy)?;
    #[cfg(feature = "mpu-composite-cooperative-link-probe")]
    unsafe {
        let _ = worker_destination;
        (*core::ptr::addr_of_mut!(MAILBOX_APPS_STAGING)).write(apps);
    }
    #[cfg(not(feature = "mpu-composite-cooperative-link-probe"))]
    retain_build_real_worker(worker_destination, apps);
    Ok(())
}
#[cfg(all(feature = "mpu-composite-compact-journal-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
static mut COMPACT_KEYS_BUDGET: core::mem::MaybeUninit<
    CompactManagedKeys,
> = core::mem::MaybeUninit::uninit();
#[cfg(all(feature = "mpu-composite-compact-journal-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
#[inline(never)]
fn retain_compact_pages(
    pages: &mut manekey_stm32f411::composite_runtime::KeyPages,
    bytes: &mut [u8; manekey::application::pages::FLASH_SECTOR_SIZE],
) {
    use manekey::application::pages::StorageBackend;
    let _ = pages.read_page(0, bytes);
    let _ = pages.write_page(0, bytes);
    let _ = pages.commit_page(0);
}
#[cfg(all(feature = "mpu-composite-open-link-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
#[inline(never)]
fn retain_open_compact_keys(
    pages: manekey_stm32f411::composite_runtime::KeyPages,
) -> Result<
    manekey::application::key_storage::flash::FlashKeyStorage<
        manekey_stm32f411::composite_runtime::KeyPages,
        { manekey::ctaphid::storage::MAX_RECORDS },
    >,
    manekey::application::key_storage::ManagedKeyError,
> {
    let keys = manekey::application::key_storage::flash::FlashKeyStorage::open(pages, *b"F4-FIDO1")?;
    let _root = keys.load_root()?;
    Ok(keys)
}
#[cfg(all(feature = "mpu-composite-open-link-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
#[inline(never)]
fn retain_fido_open_reconcile(
    pages: manekey_stm32f411::composite_runtime::KeyPages,
    entropy: &mut ExperimentalEntropy,
    records: &mut Storage<Journal>,
) -> Result<CompactManagedKeys, ()> {
    manekey_stm32f411::key_store::open_managed_pages(pages, entropy, records)
}
#[cfg(all(feature = "mpu-composite-type-probe", not(feature = "mpu-composite-mailbox-link-probe")))]
#[inline(never)]
unsafe fn retain_real_handler_probe(handler: &mut RealHandlerProbe, descriptor: u32, scratch: &mut manekey::boundary::apdu_gateway::PrivateWorkspace) -> u32 {
    unsafe { manekey::boundary::apdu_gateway::dispatch_from_shared(SHARED, descriptor, handler, &mut (), scratch) }
}
#[cfg(feature = "mpu-apdu-layout-probe")]
impl manekey::frontend::apdu::ApduHandler<()> for ApduProbe {
    fn handle_apdu<'a>(&'a mut self, _: &mut (), _: &[u8]) -> manekey::frontend::apdu::ApduOutcome<'a> {
        self.pending = true;
        manekey::frontend::apdu::ApduOutcome::Deferred
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<manekey::frontend::apdu::ApduReply<'a>> { None }
    fn poll_cancel(&mut self, _: &mut ()) {}
    fn owns_pending(&self, _: &()) -> bool { self.pending }
    fn disconnect(&mut self, _: &mut ()) { self.pending = false; }
    fn cancel_exchange(&mut self, _: &mut ()) { self.pending = false; }
}

#[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
#[inline(never)]
unsafe fn init_apdu_probe(workspace: &'static mut manekey::boundary::arm_apdu_gateway::ArmApduWorkspace) -> &'static mut CcidFrontend<CcidRouterProbe> {
    use manekey::frontend::ingress::external_apdu::{ExternalApdu, ccid_three_app_router_with_external};
    let gate = unsafe { manekey::boundary::arm_m_mpu::SvcApduCallGate::<APDU_SVC>::new() };
    let gateway = unsafe { manekey::boundary::arm_apdu_gateway::ArmApduGateway::with_gate(gate, workspace) };
    let external = core::ptr::addr_of_mut!(EXTERNAL_PROBE);
    unsafe { (*external).write(ExternalApdu::new(gateway)); }
    let borrowed = manekey::frontend::apdu::BorrowedApdu(unsafe { &mut *(*external).as_mut_ptr() });
    let router = ccid_three_app_router_with_external(borrowed);
    let slot = core::ptr::addr_of_mut!(CCID_ROUTER_PROBE);
    unsafe { (*slot).write(CcidFrontend::with_apdu(router)); }
    unsafe { &mut *(*slot).as_mut_ptr() }
}





unsafe fn region(index: u32, base: u32, size: u32, ap: u32, xn: bool) {
    let rasr = manekey::boundary::armv7_m_mpu::normal_region_rasr(base, size, ap, xn).unwrap();
    let mpu = unsafe { &*cortex_m::peripheral::MPU::PTR };
    unsafe {
        mpu.rnr.write(index);
        mpu.rbar.write(base);
        mpu.rasr.write(rasr);
    }
}
#[cfg(feature = "mpu-owner-flash-x32-link-probe")]
#[inline(never)]
#[unsafe(no_mangle)]
fn manekey_f411_flash_x32_config() -> embassy_stm32::flash::Config {
    let mut config = embassy_stm32::flash::Config::default();
    config.erase_parallelism = Some(embassy_stm32::flash::EraseParallelism::X32);
    config
}

#[cfg(feature = "mpu-owner-flash-x32-link-probe")]
#[inline(never)]
#[unsafe(no_mangle)]
fn manekey_f411_flash_x32_new(
    flash: embassy_stm32::Peri<'static, embassy_stm32::peripherals::FLASH>,
) -> embassy_stm32::flash::Flash<'static, embassy_stm32::flash::Blocking> {
    embassy_stm32::flash::Flash::new_blocking_with_config(flash, manekey_f411_flash_x32_config())
}





#[cfg(feature = "f411-standalone-blank-link-analysis")]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_STANDALONE_BLANK_ANALYSIS: u32 = 0x4d4b5342;



#[cfg(all(feature = "f411-standalone-blank", not(any()                                    )))]
#[unsafe(no_mangle)]
pub static MANEKEY_F411_STANDALONE_BLANK: u32 = 0x4d4b5350;




#[entry]


fn main() -> ! {
    #[cfg(feature = "f411-standalone-blank-link-analysis")]
    {
        core::hint::black_box(&MANEKEY_F411_STANDALONE_BLANK_ANALYSIS);
        if core::hint::black_box(true) { fail(); }
    }
    #[cfg(any(any()                                , feature = "f411-standalone-blank-link-analysis", feature = "f411-standalone-blank"))]
    {


        #[cfg(all(feature = "f411-standalone-blank", not(any()                                    )))]
        core::hint::black_box(&MANEKEY_F411_STANDALONE_BLANK);




        let first = unsafe { core::ptr::read_volatile(0x0801_0000 as *const u32) };
        let second = unsafe { core::ptr::read_volatile(0x0802_0000 as *const u32) };
        if first == u32::MAX && second == u32::MAX {
            blank_public_fixture_start();
        }
    }
    run_main()
}

#[cfg(any(any()                                , feature = "f411-standalone-blank-link-analysis", feature = "f411-standalone-blank"))]
#[inline(never)]
fn blank_public_fixture_start() -> ! {


    let p = embassy_stm32::init(manekey_stm32f411::board::config());
    cortex_m::peripheral::NVIC::mask(embassy_stm32::interrupt::OTG_FS);
    critical_section::with(|_| {
        let reset = embassy_stm32::pac::RCC.ahb2rstr();
        reset.modify(|w| w.set_usb_otg_fsrst(true));
        let _ = reset.read();
        reset.modify(|w| w.set_usb_otg_fsrst(false));
    });
    cortex_m::peripheral::NVIC::unpend(embassy_stm32::interrupt::OTG_FS);
    let mut led = gpio::Output::new(p.PA5, gpio::Level::Low, gpio::Speed::Low);

    let mut presence = manekey_stm32f411::ui::physical_presence(gpio::Input::new(p.PC13, gpio::Pull::Up));


    static ENTROPY: StaticCell<critical_section::Mutex<core::cell::RefCell<ExperimentalEntropy>>> = StaticCell::new();
    let entropy = manekey_stm32f411::composite_runtime::SharedEntropy(ENTROPY.init(
        critical_section::Mutex::new(core::cell::RefCell::new(ExperimentalEntropy::new(p.ADC1, p.TIM5))),
    ));
    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    let flash = FLASH.init(critical_section::Mutex::new(core::cell::RefCell::new(
        embassy_stm32::flash::Flash::new_blocking(p.FLASH),
    )));
    unsafe {
        TYPE_PROBE_ALLOCATOR.init(core::ptr::addr_of_mut!(COMPOSITE_HEAP_BUDGET).cast::<u8>() as usize, 32768);
    }
    let root = manekey_stm32f411::storage::existing_device_secret(flash)
        .ok()
        .map(zeroize::Zeroizing::new);
    let root_missing = root.is_none();
    drop(root);
    manekey_stm32f411::composite_runtime::verify_blank_fresh(flash, root_missing).unwrap_or_else(|_| fail());
    static OUT: StaticCell<[u8; 192]> = StaticCell::new();
    let mut config = embassy_stm32::usb::Config::default();
    config.vbus_detection = false;
    let driver = embassy_stm32::usb::Driver::new_fs(
        p.USB_OTG_FS, p.PA12, p.PA11, manekey_stm32f411::mpu_usb::Irqs,
        OUT.init([0; 192]), config,
    );
    manekey_stm32f411::mpu_usb::setup_pump::start(driver);
    manekey_stm32f411::composite_setup::run(flash, &mut presence, entropy, &mut led)
}



#[inline(never)]
#[cfg_attr(feature = "f411-standalone-blank", unsafe(link_section = ".f411_setup_text"))]
fn run_main() -> ! {




    #[cfg(all(feature = "mpu-composite-restartable-rsa-link-probe", not(feature = "f411-mpu-restartable-rsa-fixture")))]
    if MANEKEY_F411_RSA_ANALYSIS_HALT.load(core::sync::atomic::Ordering::Relaxed) == 0 {
        fail();
    }
    #[cfg(feature = "f411-mpu-restartable-rsa-fixture")]
    core::hint::black_box(&MANEKEY_F411_MPU_RSA_FIXTURE);

    unsafe {
        (SHARED.start as *mut u8).write_bytes(0, (SHARED.end - SHARED.start) as usize);
        (PSP_START as *mut u8).write_bytes(0, (PSP_END - PSP_START) as usize);
    }
    #[cfg(all(feature = "f411-migration-setup-experimental", not(any()                                )))]
    if core::hint::black_box(true) {
        fail();
    }




    #[cfg(all(feature = "mpu-composite-runtime-link-probe", not(any(feature = "f411-physical-diagnostic", feature = "f411-composite-normal-runtime-experimental", feature = "f411-mpu-restartable-rsa-fixture"))))]
    if core::hint::black_box(true) {
        fail();
    }
    #[cfg(feature = "f411-physical-diagnostic")]
    core::hint::black_box(&MANEKEY_F411_PHYSICAL_DIAGNOSTIC);
    #[cfg(any(feature = "f411-composite-normal-runtime-experimental", feature = "f411-standalone-blank"))]
    core::hint::black_box(&MANEKEY_F411_NORMAL_RUNTIME_EXPERIMENTAL);
    #[cfg(any(any()                                       , feature = "f411-mpu-rsa-erased-resource-fixture"))]
    core::hint::black_box(&MANEKEY_F411_RESOURCE_DIAGNOSTIC);
    #[cfg(feature = "f411-mpu-rsa-erased-resource-fixture")]
    core::hint::black_box(&MANEKEY_F411_MPU_RSA_ERASED_RESOURCE_FIXTURE);
    #[cfg(feature = "f411-migration-cutover-on-boot")]
    core::hint::black_box(&MANEKEY_F411_MIGRATION_CUTOVER_ON_BOOT);




    #[cfg(feature = "mpu-apdu-layout-probe")]
    {
        core::hint::black_box(&MANEKEY_F411_LINK_ONLY);
        #[cfg(feature = "mpu-owner-flash-x32-link-probe")]
        core::hint::black_box(manekey_f411_flash_x32_config as fn() -> embassy_stm32::flash::Config);
        #[cfg(feature = "mpu-owner-flash-x32-link-probe")]
        core::hint::black_box(manekey_f411_flash_x32_new as *const ());
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        { core::hint::black_box(core::ptr::addr_of_mut!(APDU_SHARED_PROBE)); core::hint::black_box(core::ptr::addr_of_mut!(APDU_PRIVATE_PROBE)); core::hint::black_box(core::ptr::addr_of_mut!(CCID_REQUEST_PROBE)); core::hint::black_box(core::ptr::addr_of_mut!(CCID_RESPONSE_PROBE)); }
    }
    #[cfg(feature = "mpu-composite-type-probe")]
    {
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(core::ptr::addr_of_mut!(REAL_HANDLER_BUDGET));
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(retain_real_handler_probe as unsafe fn(&mut RealHandlerProbe, u32, &mut manekey::boundary::apdu_gateway::PrivateWorkspace) -> u32);
    }
    #[cfg(feature = "mpu-composite-mailbox-link-probe")]
    {
        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        core::hint::black_box(&MANEKEY_F411_PRIVILEGED_CCID_LIMITS);
        core::hint::black_box(core::ptr::addr_of_mut!(COMPACT_DISPATCHER_BUDGET));
        core::hint::black_box(&F411_MAILBOX_SIZE_COMPARISON);
        #[cfg(feature = "mpu-composite-heap-key-page-probe")]
        core::hint::black_box(core::ptr::addr_of_mut!(COMPOSITE_HEAP_BUDGET));
        #[cfg(feature = "mpu-composite-heap-key-page-probe")]
        core::hint::black_box(core::ptr::addr_of_mut!(COMPOSITE_MANAGER_BUDGET));
        core::hint::black_box(&APDU_PRIVATE_MAILBOX);
        core::hint::black_box(core::ptr::addr_of_mut!(MAILBOX_WORKER_BUDGET));
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        core::hint::black_box(core::ptr::addr_of_mut!(MAILBOX_FRONTEND_BUDGET));
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        core::hint::black_box(retain_real_mailbox_paths as *const ());
        core::hint::black_box(retain_pump_real_worker as *const ());
        core::hint::black_box(retain_build_real_frontend as *const ());
        core::hint::black_box(retain_build_real_worker as *const ());
    }
    #[cfg(feature = "mpu-composite-compact-journal-probe")]
    {
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(core::ptr::addr_of_mut!(COMPACT_KEYS_BUDGET));
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(retain_compact_pages as fn(&mut manekey_stm32f411::composite_runtime::KeyPages, &mut [u8; manekey::application::pages::FLASH_SECTOR_SIZE]));
    }
    #[cfg(feature = "mpu-composite-migration-link-probe")]
    {
        core::hint::black_box(
            manekey_stm32f411::composite_flash_migration_link::link_only_migrate_and_verify as *const (),
        );
        core::hint::black_box(
            manekey_stm32f411::composite_flash_migration_link::link_only_migrate_with_apps::<
                manekey_stm32f411::composite_runtime::SharedEntropy,
                manekey_stm32f411::composite_runtime::Clock,
                manekey_stm32f411::composite_runtime::Rsa,
            > as *const (),
        );
        #[cfg(feature = "composite-migration-app-link")]
        {
            core::hint::black_box(
                manekey_stm32f411::composite_flash_migration_link::link_only_verify_after_restart as *const (),
            );
            core::hint::black_box(
                manekey_stm32f411::composite_flash_migration_link::link_only_cutover_after_restart as *const (),
            );
            core::hint::black_box(
                manekey_stm32f411::composite_flash_migration_link::link_only_inspect_after_failed_cutover as *const (),
            );
        }
    }
    #[cfg(feature = "mpu-composite-open-link-probe")]
    {
        core::hint::black_box(manekey_stm32f411::composite_runtime::open_manager as *const ());
        core::hint::black_box(manekey_stm32f411::composite_runtime::key_pages as *const ());
        core::hint::black_box(manekey_stm32f411::composite_runtime::open_apps as *const ());
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(retain_open_compact_keys as *const ());
        #[cfg(not(feature = "mpu-composite-mailbox-link-probe"))]
        core::hint::black_box(retain_fido_open_reconcile as *const ());
    }
    #[cfg(feature = "mpu-composite-mailbox-link-probe")]
    {
        core::hint::black_box(retain_compact_admission as *const ());
        core::hint::black_box(retain_build_compact_dispatcher as *const ());
        core::hint::black_box(retain_open_composite_runtime as *const ());
    }
    let p = embassy_stm32::init(manekey_stm32f411::board::config());
    #[cfg(feature = "mpu-usb-hid")]
    {


        cortex_m::peripheral::NVIC::mask(embassy_stm32::interrupt::OTG_FS);
        critical_section::with(|_| {
            let reset = embassy_stm32::pac::RCC.ahb2rstr();
            reset.modify(|w| w.set_usb_otg_fsrst(true));

            let _ = reset.read();
            reset.modify(|w| w.set_usb_otg_fsrst(false));
        });
        cortex_m::peripheral::NVIC::unpend(embassy_stm32::interrupt::OTG_FS);
    }


    let mut uart =
        usart::Uart::new_blocking(p.USART2, p.PA2, p.PA3, usart::Config::default()).unwrap();
    uart.blocking_write(b"MK F411 MPU boot experimental entropy\r\n")
        .unwrap();
    #[cfg(all(feature = "physical-up", not(any()                                  )))]
    let mut presence =
        manekey_stm32f411::ui::physical_presence(gpio::Input::new(p.PC13, gpio::Pull::Up));
    #[cfg(any(not(feature = "physical-up"), any()                                  ))]
    let presence = AlwaysPresent;
    #[cfg(not(feature = "mpu-composite-runtime-link-probe"))]
    let mut source = ExperimentalEntropy::new(p.ADC1, p.TIM5);
    #[cfg(feature = "mpu-composite-runtime-link-probe")]
    let source = ExperimentalEntropy::new(p.ADC1, p.TIM5);
    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    #[cfg(not(feature = "mpu-owner-flash-x32-link-probe"))]
    let mut owned_flash = embassy_stm32::flash::Flash::new_blocking(p.FLASH);
    #[cfg(feature = "mpu-owner-flash-x32-link-probe")]
    let mut owned_flash = core::hint::black_box(manekey_f411_flash_x32_new(p.FLASH));
    #[cfg(feature = "mpu-composite-heap-paired-link-probe")]
    unsafe {
        TYPE_PROBE_ALLOCATOR.init(core::ptr::addr_of_mut!(COMPOSITE_HEAP_BUDGET).cast::<u8>() as usize, 32768);
    }
    #[cfg(all(feature = "f411-migration-cutover-on-boot", not(feature = "f411-migration-setup-experimental")))]
    {
        let root = zeroize::Zeroizing::new(
            manekey_stm32f411::storage::existing_owned_device_secret(&mut owned_flash)
                .expect("existing root"),
        );
        manekey_stm32f411::composite_flash_migration_link::cutover_on_boot(&mut owned_flash, &root)
            .expect("migration cutover");
    }
    let flash = FLASH.init(critical_section::Mutex::new(core::cell::RefCell::new(owned_flash)));
    #[cfg(any(feature = "f411-migration-setup-experimental", any()                                ))]
    static SETUP_ENTROPY: StaticCell<critical_section::Mutex<core::cell::RefCell<ExperimentalEntropy>>> = StaticCell::new();
    #[cfg(any(feature = "f411-migration-setup-experimental", any()                                ))]
    let setup_entropy = manekey_stm32f411::composite_runtime::SharedEntropy(
        SETUP_ENTROPY.init(critical_section::Mutex::new(core::cell::RefCell::new(source))),
    );
    #[allow(unused_mut)]
    let mut led = gpio::Output::new(p.PA5, gpio::Level::Low, gpio::Speed::Low);
    #[cfg(all(feature = "f411-migration-setup-experimental", not(any()                                )))]
    {
        let root = manekey_stm32f411::storage::existing_device_secret(flash);
        #[cfg(not(feature = "f411-blank-fresh-root-core"))]
        let root = Some(zeroize::Zeroizing::new(root.unwrap_or_else(|_| fail())));
        #[cfg(feature = "f411-blank-fresh-root-core")]
        let root = root.ok().map(zeroize::Zeroizing::new);
        #[cfg(feature = "f411-blank-fresh-root-core")]
        let root_missing = root.is_none();
        let initialized = if let Some(root) = root {
            let key = manekey_stm32f411::composite_shared::media_key(&root).unwrap_or_else(|_| fail());
            manekey_stm32f411::composite_shared::qualify_existing_banks(
                &manekey_stm32f411::composite_runtime::ManagedMedia(flash), &key, *b"F4MUX001",
            ).is_ok()
        } else { false };
        if !initialized {
            #[cfg(feature = "f411-blank-fresh-root-core")]
            {
                manekey_stm32f411::composite_runtime::verify_blank_fresh(flash, root_missing)
                    .unwrap_or_else(|_| fail());
            }
            static OUT: StaticCell<[u8; 192]> = StaticCell::new();
            let mut config = embassy_stm32::usb::Config::default();
            config.vbus_detection = false;
            let driver = embassy_stm32::usb::Driver::new_fs(
                p.USB_OTG_FS, p.PA12, p.PA11, manekey_stm32f411::mpu_usb::Irqs,
                OUT.init([0; 192]), config,
            );
            manekey_stm32f411::mpu_usb::setup_pump::start(driver);
            manekey_stm32f411::composite_setup::run(flash, &mut presence, setup_entropy, &mut led);
        }
    }
    manekey_stm32f411::storage::initialize_records(flash).expect("paired records");
    let mut records = Storage::new(Journal::credentials(flash));
    #[cfg(not(feature = "mpu-composite-runtime-link-probe"))]
    let keys =
        manekey_stm32f411::key_store::open(flash, &mut source, &mut records).expect("key store");
    #[cfg(not(feature = "mpu-composite-runtime-link-probe"))]
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        records,
        presence,
        UnavailableUserVerification,
        StoredPinUvAuthProvider::new_with_clock(
            JournaledPinUvAuthStorage::new(Journal::pin(flash)),
            Clock,
        ),
        keys,
        HmacDrbgEntropy::new(source).unwrap(),
        manekey::transport::USB_TRANSPORTS,
        UiPresenceObserver::new(NoPresenceObserver, &STATUS),
    );
    #[cfg(feature = "mpu-composite-runtime-link-probe")]
    {
        #[cfg(not(any(feature = "f411-migration-setup-experimental", any()                                )))]
        static ENTROPY: StaticCell<critical_section::Mutex<core::cell::RefCell<ExperimentalEntropy>>> = StaticCell::new();
        #[cfg(not(any(feature = "f411-migration-setup-experimental", any()                                )))]
        let entropy = manekey_stm32f411::composite_runtime::SharedEntropy(
            ENTROPY.init(critical_section::Mutex::new(core::cell::RefCell::new(source))),
        );
        #[cfg(any(feature = "f411-migration-setup-experimental", any()                                ))]
        let entropy = setup_entropy;
        #[cfg(not(feature = "mpu-composite-heap-paired-link-probe"))]
        unsafe {
            TYPE_PROBE_ALLOCATOR.init(core::ptr::addr_of_mut!(COMPOSITE_HEAP_BUDGET).cast::<u8>() as usize, 32768);
        }

        let root = zeroize::Zeroizing::new(
            manekey_stm32f411::storage::existing_device_secret(flash).expect("existing root"),
        );


        #[cfg(all(feature = "mpu-composite-cooperative-link-probe", not(any()                              ), not(feature = "f411-migration-setup-experimental")))]
        {
            let key = manekey_stm32f411::composite_shared::media_key(&root).expect("media key");
            manekey_stm32f411::composite_shared::qualify_existing_banks(
                &manekey_stm32f411::composite_runtime::ManagedMedia(flash), &key, *b"F4MUX001",
            ).expect("unqualified composite media");
        }
        #[allow(unused_mut)]
        let mut manager = manekey_stm32f411::composite_runtime::open_manager(flash, &root)
            .expect("existing composite media");



        let manager = unsafe { (*core::ptr::addr_of_mut!(COMPOSITE_MANAGER_BUDGET)).write(manager) };
        retain_open_composite_runtime(
            manager, &root, flash, &mut records, entropy, presence,
            unsafe { &mut *core::ptr::addr_of_mut!(COMPACT_DISPATCHER_BUDGET) },
            unsafe { &mut *core::ptr::addr_of_mut!(MAILBOX_WORKER_BUDGET) },
        ).expect("existing composite owners");




        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        let frontend = retain_build_real_frontend().expect("APDU frontend");
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        unsafe {
            (*core::ptr::addr_of_mut!(MAILBOX_FRONTEND_BUDGET)).write(frontend);
        }
    }
    let kernel = KERNEL.init(Kernel {
        #[cfg(not(feature = "mpu-composite-runtime-link-probe"))]
        dispatcher,
        uart,
        led,
    });
    #[cfg(feature = "mpu-usb-hid")]
    {

        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        const OUT_SIZE: usize = 3 * 64;
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        const OUT_SIZE: usize = 256;
        static OUT: StaticCell<[u8; OUT_SIZE]> = StaticCell::new();
        let mut config = embassy_stm32::usb::Config::default();
        config.vbus_detection = false;
        let driver = embassy_stm32::usb::Driver::new_fs(
            p.USB_OTG_FS,
            p.PA12,
            p.PA11,
            manekey_stm32f411::mpu_usb::Irqs,
            OUT.init([0; OUT_SIZE]),
            config,
        );
        #[cfg(any(feature = "f411-migration-setup-experimental", any()                                , feature = "f411-standalone-blank-link-analysis", feature = "f411-standalone-blank"))]
        manekey_stm32f411::mpu_usb::setup_pump::start_normal(driver);








        #[cfg(not(any(feature = "f411-migration-setup-experimental", any()                                , feature = "f411-standalone-blank-link-analysis", feature = "f411-standalone-blank", any()                               )))]
        manekey_stm32f411::mpu_usb::start(driver);
    }
    unsafe {
        KERNEL_PTR = kernel;

        let workspace = core::ptr::addr_of_mut!(WORKSPACE);

        workspace
            .cast::<u8>()
            .write_bytes(0, core::mem::size_of::<Workspace>());
        core::ptr::addr_of_mut!((*workspace).call).write(SharedTrustedCallState::new());
        #[cfg(feature = "mpu-usb-hid")]
        core::ptr::addr_of_mut!((*workspace).hid).write(CtaphidReportFrontend::new());
        #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
        core::ptr::addr_of_mut!((*workspace).ccid).write(CcidFrontend::new(0));
        #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
        core::ptr::addr_of_mut!((*workspace).ccid_request).write(CcidBulkAssembler::new());
        #[cfg(feature = "mpu-apdu-layout-probe")]
        {
            #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
            { core::ptr::addr_of_mut!(APDU_SHARED_PROBE).write(manekey::boundary::arm_apdu_gateway::ArmApduWorkspace::new()); core::ptr::addr_of_mut!(CCID_REQUEST_PROBE).write(CcidBulkAssembler::new()); core::ptr::addr_of_mut!(CCID_RESPONSE_PROBE).write([0; 4108]); }
            APDU_RESERVED_PROBE.store(false, Ordering::Relaxed);
        }










        let mpu = &*cortex_m::peripheral::MPU::PTR;
        assert_eq!((mpu._type.read() >> 8) & 0xff, 8);
        mpu.ctrl.write(0);
        for i in 0..8 {
            mpu.rnr.write(i);
            mpu.rasr.write(0);
        }
        region(0, 0x08040000, 18, 6, false);
        region(1, 0x20000000, 17, 1, true);
        region(2, SHARED.start, 14, 3, true);
        region(3, SHARED.start + 16384, 14, 3, true);
        region(4, 0x2001c000, 14, 3, true);
        region(5, 0x2001c000, 8, 1, true);

        region(6, msp_guard(), 8, 0, true);
        mpu.ctrl.write(5);
        (*cortex_m::peripheral::SCB::PTR)
            .shcsr
            .modify(|v| v | (1 << 16));
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
    kernel
        .uart
        .blocking_write(b"MK F411 MPU ready private80K shared32K PSP16K guard256\r\n")
        .unwrap();
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    start_privileged_uart_rx();
    MPU_STAGE.store(1, Ordering::Relaxed);


    #[cfg(all(feature = "mpu-composite-runtime-link-probe", not(feature = "mpu-composite-cooperative-link-probe")))]
    COMPOSITE_READY.store(true, Ordering::Release);
    #[cfg(feature = "mpu-composite-cooperative-link-probe")]
    unsafe { enter_cooperative() }
    #[cfg(not(feature = "mpu-composite-cooperative-link-probe"))]
    unsafe { enter_user() }
}
#[unsafe(naked)]




unsafe extern "C" fn enter_user() -> ! {

    core::arch::naked_asm!("ldr r0, =_stack_start", "msr msp, r0", "ldr r0, ={top}", "msr psp, r0", "movs r0, #3", "msr control, r0", "isb", "b user_loop", top = const PSP_END);
}
#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[unsafe(naked)]
unsafe extern "C" fn enter_cooperative() -> ! {

    core::arch::naked_asm!("ldr r0, =_stack_start", "msr msp, r0", "b {entry}", entry = sym cooperative_main);
}
fn syscall<const N: u8>(arg0: u32, arg1: u32) -> u32 {
    const { assert!(N <= 14) };
    let result;
    unsafe {
        core::arch::asm!("svc {n}", n = const (N as u16 + APP_SVC_BASE as u16), inout("r0") arg0 => result, in("r1") arg1);
    }
    result
}

struct FrontendState<T: manekey::ctaphid::trusted::TrustedBackend> {
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    frontend: InterconnectCtap2Frontend<{ TRUSTED_RESPONSE_MAX + 32 }>,
    arbiter: IngressArbiter<T>,
    #[cfg(feature = "mpu-usb-hid")]
    ingress: IngressId,
    #[cfg(feature = "mpu-usb-hid")]
    generation: u32,
    #[cfg(feature = "mpu-usb-hid")]
    last_poll: u32,
    #[cfg(feature = "usb-ccid")]
    ccid_cursor: CcidBulkResponseCursor<64>,
    #[cfg(feature = "usb-ccid")]
    ccid_poll: u32,
}

#[cfg(feature = "mpu-composite-static-frontend-link-probe")]
type StaticFrontendBackend = manekey::frontend::ingress::external_apdu::FidoGate<
    'static,
    SharedTrustedCallBackend<'static, manekey::boundary::armv7_m_mpu::SvcTrustedCallGate>,
>;
#[cfg(feature = "mpu-composite-static-frontend-link-probe")]
#[unsafe(link_section = ".mpu_shared")]
static mut STATIC_FRONTEND: core::mem::MaybeUninit<FrontendState<StaticFrontendBackend>> =
    core::mem::MaybeUninit::uninit();

struct FrontendIo<'a> {
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    response: &'a mut [u8; TRUSTED_RESPONSE_MAX + 32],
    #[cfg(feature = "mpu-usb-hid")]
    hid: &'a mut CtaphidReportFrontend,
    #[cfg(feature = "mpu-usb-hid")]
    report: &'a mut [u8; 64],
    #[cfg(feature = "usb-ccid")]
    ccid_packet: &'a mut BulkPacket,
}

macro_rules! frontend_turn {
    ($state:expr, $io:expr, $ccid:ident, $request:ident, $response:ident) => {{
        'turn: {
            let FrontendState {
                #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
                frontend,
                arbiter,
                #[cfg(feature = "mpu-usb-hid")]
                ingress,
                #[cfg(feature = "mpu-usb-hid")]
                generation,
                #[cfg(feature = "mpu-usb-hid")]
                last_poll,
                #[cfg(feature = "usb-ccid")]
                ccid_cursor,
                #[cfg(feature = "usb-ccid")]
                ccid_poll,
            } = &mut *$state;
            let io = &mut *$io;
            #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
            let _ = frontend.poll_cancel(arbiter);
            #[cfg(feature = "mpu-usb-hid")]
            {
                let current = syscall::<10>(0, 0);
                if current != *generation {
                    io.hid.on_link_lost(arbiter, *ingress);
                    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
                    {
                        $ccid.disconnect(arbiter);
                        $request.reset();
                        ccid_cursor.reset_and_clear(&mut *$response);
                    }
                    *generation = current;
                }
                io.hid.service_turn(
                    arbiter, *ingress, io.report, last_poll,
                    |report| syscall::<8>(report.as_mut_ptr() as u32, *generation) == 64,
                    || syscall::<5>(0, 0),
                    |report| syscall::<9>(report.as_ptr() as u32, *generation) == trusted_status::OK,
                );
            }
            #[cfg(all(feature = "usb-ccid", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
            {
                let abort = syscall::<13>(0, 0);
                if abort != u32::MAX {
                    $ccid.begin_abort(arbiter, abort as u8, (abort >> 8) as u8);
                    ccid_cursor.reset_and_clear(&mut *$response);
                    $request.reset();
                }
                if !ccid_cursor.is_pending() {
                    let len = syscall::<11>(core::ptr::addr_of_mut!(*io.ccid_packet) as u32, *generation);
                    if len > 0 && len <= 65 {
                        if let Ok(Some(message)) = $request.push(&io.ccid_packet.data[..(len - 1) as usize]) {
                            let response_len = $ccid.handle_message(arbiter, message, $response).unwrap_or(0);
                            let _ = ccid_cursor.start(response_len, $response.len());
                            $request.reset();
                        }
                    } else {
                        let now = syscall::<5>(0, 0);
                        if now.wrapping_sub(*ccid_poll) >= 100 {
                            let response_len = $ccid.poll(arbiter, $response).ok().flatten().unwrap_or(0);
                            let _ = ccid_cursor.start(response_len, $response.len());
                            *ccid_poll = now;
                        }
                    }
                    zeroize::Zeroize::zeroize(&mut io.ccid_packet.data);
                    io.ccid_packet.len = 0;
                }
                if let Some(range) = ccid_cursor.next() {
                    let len = range.len();
                    io.ccid_packet.len = len as u32;
                    io.ccid_packet.data[..len].copy_from_slice(&$response[range]);
                    if syscall::<12>(core::ptr::addr_of!(*io.ccid_packet) as u32, *generation) == trusted_status::OK {
                        ccid_cursor.accepted_and_clear(&mut *$response);
                    }
                    zeroize::Zeroize::zeroize(&mut io.ccid_packet.data);
                    io.ccid_packet.len = 0;
                }
            }
            #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
            {
            let byte = syscall::<1>(0, 0);
            if byte == u32::MAX { break 'turn; }
            match frontend.push_byte(arbiter, byte as u8, io.response) {
                Ok(Some(InterconnectCtap2Outcome::Response { len })) => {
                    let _ = syscall::<2>(io.response.as_ptr() as u32, len as u32);
                }
                Err(_) => frontend.disconnect(arbiter),
                _ => {}
            }
            }
        }
    }};
}

#[cfg(feature = "mpu-composite-static-frontend-link-probe")]
unsafe fn static_frontend_turn() {

    let workspace = core::ptr::addr_of_mut!(WORKSPACE);
    let state = unsafe { &mut *(*core::ptr::addr_of_mut!(STATIC_FRONTEND)).as_mut_ptr() };
    let mut io = FrontendIo {
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        response: unsafe { &mut *core::ptr::addr_of_mut!((*workspace).response) },
        hid: unsafe { &mut *core::ptr::addr_of_mut!((*workspace).hid) },
        report: unsafe { &mut *core::ptr::addr_of_mut!((*workspace).report) },
        ccid_packet: unsafe { &mut *core::ptr::addr_of_mut!((*workspace).ccid_packet) },
    };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let ccid = unsafe { &mut *(*core::ptr::addr_of_mut!(CCID_ROUTER_PROBE)).as_mut_ptr() };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let ccid_request = unsafe { &mut *core::ptr::addr_of_mut!(CCID_REQUEST_PROBE) };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let ccid_response = unsafe { &mut *core::ptr::addr_of_mut!(CCID_RESPONSE_PROBE) };
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    let (ccid, ccid_request, ccid_response) = (&mut (), &mut (), &mut ());
    frontend_turn!(state, &mut io, ccid, ccid_request, ccid_response);
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
fn cooperative_user_turn(entry: unsafe extern "C" fn(u32, u32) -> !) {
    let (primask, basepri, faultmask): (u32, u32, u32);
    unsafe {
        core::arch::asm!("mrs {p}, primask", "mrs {b}, basepri", "mrs {f}, faultmask",
            p = out(reg) primask, b = out(reg) basepri, f = out(reg) faultmask,
            options(nomem, nostack));
    }
    if primask != 0 || basepri != 0 || faultmask != 0 { fail(); }
    if TURN_ACTIVE.swap(true, Ordering::AcqRel) { fail(); }

    unsafe { manekey::boundary::arm_m_thread_once::run(entry, PSP_END, 0, 0); }
    if TURN_ACTIVE.load(Ordering::Acquire) { fail(); }
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    privileged_uart_step();
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    privileged_ccid_step();
}

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
struct PrivilegedUart {
    frontend: InterconnectCtap2Frontend<{ TRUSTED_RESPONSE_MAX + 32 }>,
    response: [u8; TRUSTED_RESPONSE_MAX + 32],
    len: usize,
    sent: usize,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    auto_initialized: bool,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    deadline: Option<u32>,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    control_deadline: Option<u32>,
}
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
static mut PRIVILEGED_UART: PrivilegedUart = PrivilegedUart {
    frontend: InterconnectCtap2Frontend::new(0),
    response: [0; TRUSTED_RESPONSE_MAX + 32],
    len: 0,
    sent: 0,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    auto_initialized: false,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    deadline: None,
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    control_deadline: None,
};
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
static UART_TURN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
static UART_RX: critical_section::Mutex<core::cell::RefCell<privileged_uart_rx::RxQueue<512>>> =
    critical_section::Mutex::new(core::cell::RefCell::new(privileged_uart_rx::RxQueue::new()));

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
#[embassy_stm32::pac::interrupt]
fn USART2() {
    let regs = embassy_stm32::pac::USART2;
    critical_section::with(|cs| {
        let mut rx = UART_RX.borrow(cs).borrow_mut();
        let status = regs.sr().read();
        if status.rxne() || status.ore() || status.fe() || status.ne() || status.pe() {

            let data = regs.dr().read().dr();
            if status.ore() || status.fe() || status.ne() || status.pe() {
                rx.lose();
            } else {
                rx.push(data as u8);
            }
        }
    });
}

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
fn start_privileged_uart_rx() {
    let regs = embassy_stm32::pac::USART2;
    let _ = regs.sr().read();
    let _ = regs.dr().read();
    cortex_m::peripheral::NVIC::unpend(embassy_stm32::pac::Interrupt::USART2);
    regs.cr1().modify(|r| r.set_rxneie(true));
    unsafe { cortex_m::peripheral::NVIC::unmask(embassy_stm32::pac::Interrupt::USART2); }
}

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
fn privileged_uart_step() {
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if critical_section::with(|cs| UART_RX.borrow(cs).borrow().pending()) {
        IDLE_MEDIA_INVALIDATE.store(true, Ordering::Release);
    }
    if UART_TURN.swap(true, Ordering::AcqRel) { return; }
    struct Turn;
    impl Drop for Turn {
        fn drop(&mut self) { UART_TURN.store(false, Ordering::Release); }
    }
    let _turn = Turn;

    let uart = unsafe { &mut *core::ptr::addr_of_mut!(PRIVILEGED_UART) };
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if !uart.auto_initialized {
        uart.frontend.enable_auto_poll();
        uart.auto_initialized = true;
    }
    let regs = embassy_stm32::pac::USART2;
    #[cfg(not(feature = "mpu-fido-worker-link-probe"))]
    if uart.sent < uart.len && regs.sr().read().txe() {
        regs.dr().write(|w| w.set_dr(u16::from(uart.response[uart.sent])));
        uart.response[uart.sent] = 0;
        uart.sent += 1;
        if uart.sent == uart.len { uart.sent = 0; uart.len = 0; }
    }
    let Some(gate) = TRUSTED_OWNER.try_enter() else { return; };
    if APDU_WORKER_STATE.fault() { gate.finish(); return; }
    let owner = unsafe { &mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr() };
    let arbiter = owner.context_mut();
    let _ = uart.frontend.poll_cancel(arbiter);
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if uart.sent < uart.len {
        use manekey::frontend::internal::{queued_control_prefix, QueuedControl};
        let mut control = [0u8; 11];
        let mut cancel_queued = false;
        critical_section::with(|cs| {
            let mut rx = UART_RX.borrow(cs).borrow_mut();
            let len = rx.prefix(&mut control);
            let decision = if uart.sent == 0 && !uart.frontend.is_receiving() {
                queued_control_prefix(&control[..len], uart.frontend.channel())
            } else { QueuedControl::Other };
            let hold = match decision {
                QueuedControl::Complete => {
                    for byte in &mut control {
                        if let privileged_uart_rx::RxEvent::Byte(value) = rx.pop() { *byte = value; }
                    }
                    cancel_queued = true;
                    uart.control_deadline = None;
                    true
                }
                QueuedControl::Partial => {
                    let now = mailbox_clock();
                    let until = *uart.control_deadline.get_or_insert(now.wrapping_add(100));
                    now.wrapping_sub(until) >= 0x8000_0000
                }
                QueuedControl::Other => { uart.control_deadline = None; false }
            };
            let status = regs.sr().read();

            if !hold && !status.rxne() && status.txe() {
                regs.dr().write(|w| w.set_dr(u16::from(uart.response[uart.sent])));
                uart.response[uart.sent] = 0;
                uart.sent += 1;
                if uart.sent == uart.len { uart.sent = 0; uart.len = 0; uart.control_deadline = None; }
            }
        });
        if cancel_queued {
            if uart.frontend.consume_queued_control(arbiter, &control, &mut uart.response) {
                uart.len = 0;
                uart.sent = 0;
                uart.deadline = None;
            }
        }
        zeroize::Zeroize::zeroize(&mut control);
    }
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    let mut rx_idle = false;
    for _ in 0..64 {
        if uart.len != 0 { break; }
        let event = critical_section::with(|cs| UART_RX.borrow(cs).borrow_mut().pop());
        match event {
            privileged_uart_rx::RxEvent::Lost => {
                uart.frontend.discard_partial_frame();
                #[cfg(feature = "mpu-fido-worker-link-probe")]
                uart.frontend.disconnect(arbiter);
            },
            privileged_uart_rx::RxEvent::Empty => {
                #[cfg(feature = "mpu-fido-worker-link-probe")]
                { rx_idle = true; }
                break;
            },
            privileged_uart_rx::RxEvent::Byte(data) => {
                #[cfg(feature = "mpu-fido-worker-link-probe")]
                let was_pending = uart.frontend.auto_pending();
                match uart.frontend.push_byte(arbiter, data, &mut uart.response) {
                    Ok(Some(InterconnectCtap2Outcome::Response { len })) => uart.len = len,
                    Err(_) => {
                        zeroize::Zeroize::zeroize(&mut uart.response);
                        uart.frontend.discard_partial_frame();
                    }
                    _ => {}
                }
                #[cfg(feature = "mpu-fido-worker-link-probe")]
                if was_pending != uart.frontend.auto_pending() { uart.deadline = None; }
            }
        }
    }
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    {
        const UART_OPERATION_TIMEOUT_MS: u32 = 120_000;
        if uart.frontend.auto_pending() {
            let now = mailbox_clock();
            let deadline = *uart.deadline.get_or_insert(now.wrapping_add(UART_OPERATION_TIMEOUT_MS));
            if now.wrapping_sub(deadline) < 0x8000_0000 {
                uart.frontend.expire_auto(arbiter);
                uart.deadline = None;
            } else if uart.len == 0 && rx_idle && !uart.frontend.is_receiving() {
                match uart.frontend.poll_auto(arbiter, &mut uart.response) {
                    Ok(Some(len)) => uart.len = len,
                    Ok(None) => {},
                    Err(_) => {
                        zeroize::Zeroize::zeroize(&mut uart.response);
                        uart.frontend.expire_auto(arbiter);
                    }
                }
            }
        } else {
            uart.deadline = None;
        }
    }
    gate.finish();
}

#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
fn privileged_ccid_step() {
    manekey_stm32f411::mpu_usb::pump();
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if manekey::transport::usb::embassy::privileged_pump::ccid_input_pending() {
        IDLE_MEDIA_INVALIDATE.store(true, Ordering::Release);
    }
    let Some(gate) = TRUSTED_OWNER.try_enter() else { return; };
    if APDU_WORKER_STATE.fault() { gate.finish(); return; }
    let owner = unsafe { &mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr() };
    let context = owner.context_mut();
    let admit = APDU_WORKER_STATE.active() || !context.is_busy() || context.is_owned_by(IngressId::new(IngressKind::UsbCcid, 0));
    owner.step(&mut manekey_stm32f411::mpu_usb::PrivilegedCcidIo, mailbox_clock(), admit);
    gate.finish();
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
fn cooperative_yield() -> ! {
    unsafe { core::arch::asm!("svc #15"); }
    fail()
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[inline(never)]
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
fn initialize_privileged_ccid_owner() {
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if FIDO_OWNER_INITIALIZED.swap(true, Ordering::AcqRel) { fail(); }
    unsafe {
        #[cfg(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe"))]
        let selector = manekey_stm32f411::composite_shared::cooperative_generation_timeout;
        #[cfg(not(any(feature = "mpu-composite-cooperative-rsa-link-probe", feature = "mpu-composite-restartable-rsa-link-probe")))]
        let selector = manekey_stm32f411::composite_shared::openpgp_generation_timeout;
        let frontend = manekey::boundary::apdu_mailbox::FrontendInto::new(
            &APDU_PRIVATE_MAILBOX, mailbox_clock, 20_000,
        ).expect("APDU frontend").with_timeout_selector(selector);
        let router = manekey::frontend::ingress::external_apdu::ccid_three_app_router::<_, 1024>(frontend);
        #[cfg(not(feature = "mpu-fido-worker-link-probe"))]
        let backend = PrivilegedFido((*core::ptr::addr_of_mut!(COMPACT_DISPATCHER_BUDGET)).as_mut_ptr());
        #[cfg(feature = "mpu-fido-worker-link-probe")]
        let backend = PrivilegedFido::new(manekey::boundary::mailbox::CompactMailboxTransport::new(&FIDO_ENDPOINT))
            .with_cancellation_signal(&FIDO_CANCEL);
        let arbiter = IngressArbiter::new(manekey::frontend::ingress::external_apdu::FidoGate::new(backend, &PRIVILEGED_APDU_RESERVED));
        let owner = PrivilegedCcidOwner::with_handler(router, arbiter, manekey_stm32f411::mpu_usb::generation(), mailbox_clock());
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let owner = owner.with_extension_multiplier(core::num::NonZeroU8::new(2).unwrap());
        (*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).write(
            owner,
        );
    }
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[inline(never)]
fn cooperative_initialize_frontend() {
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    initialize_privileged_ccid_owner();
    initialize_cooperative_frontend_state();
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[inline(never)]
fn initialize_cooperative_frontend_state() {
    let workspace = unsafe { &mut *core::ptr::addr_of_mut!(WORKSPACE) };
    let backend = unsafe {
        SharedTrustedCallBackend::with_gate(
            &mut workspace.call,
            manekey::boundary::armv7_m_mpu::SvcTrustedCallGate,
        ).with_async_status(cfg!(feature = "mpu-fido-worker-link-probe"))
    };
    let arbiter = IngressArbiter::new(
        manekey::frontend::ingress::external_apdu::FidoGate::new(backend, &APDU_RESERVED_PROBE),
    );
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    unsafe { init_apdu_probe(&mut *core::ptr::addr_of_mut!(APDU_SHARED_PROBE)); }
    let state = FrontendState {
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        frontend: InterconnectCtap2Frontend::new(0),
        arbiter,
        ingress: IngressId::new(IngressKind::UsbHid, 0),
        generation: manekey_stm32f411::mpu_usb::generation(),
        last_poll: mailbox_clock(),
        ccid_cursor: CcidBulkResponseCursor::new(),
        ccid_poll: mailbox_clock(),
    };
    unsafe { (*core::ptr::addr_of_mut!(STATIC_FRONTEND)).write(state); }
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
unsafe extern "C" fn cooperative_frontend_turn(_: u32, _: u32) -> ! {
    unsafe { static_frontend_turn(); }
    cooperative_yield()
}







#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
fn cooperative_flash_turn(action: &mut dyn FnMut()) -> bool {
    let ticket = critical_section::with(|cs| *FLASH_REQUEST.borrow(cs).borrow());
    if let Some(ticket) = ticket {
        if !manekey_stm32f411::mpu_usb::ccid_flash_require_fresh_extension() { return false; }
        let deadline = mailbox_clock().wrapping_add(200);
        return manekey_stm32f411::ccid_flash_candidate::wait_fresh(
            ticket,
            deadline,
            mailbox_clock,
            || cooperative_user_turn(cooperative_frontend_turn),
            manekey_stm32f411::mpu_usb::ccid_flash_candidate_ticket,
            |ticket| manekey_stm32f411::mpu_usb::ccid_flash_candidate_start(ticket, || action()).is_some(),
        );
    }
    false
}

#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-privileged-ccid-owner-link-probe"))]
fn flash_owner_identity() -> Option<manekey_stm32f411::ccid_flash_candidate::OwnerIdentity> {
    let owner = unsafe { &*(*core::ptr::addr_of!(PRIVILEGED_CCID)).as_ptr() };
    owner.exchange().map(|e| manekey_stm32f411::ccid_flash_candidate::OwnerIdentity {
        generation: e.generation, slot: e.slot, sequence: e.sequence, incarnation: e.incarnation,
    })
}










#[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-privileged-ccid-owner-link-probe"))]
fn cooperative_flash_turn(action: &mut dyn FnMut()) -> bool {
    #[cfg(feature = "f411-idle-physical-erase-contract")]
    if IDLE_FLASH_TURN.load(Ordering::Acquire) {
        manekey_stm32f411::mpu_usb::pump();
        let Some(gate) = TRUSTED_OWNER.try_enter() else { return false; };
        let owner = unsafe { &mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr() };
        let busy = owner.context_mut().is_busy();
        let allowed = critical_section::with(|cs| {
            let frontend = unsafe { &*(*core::ptr::addr_of!(STATIC_FRONTEND)).as_ptr() };
            let uart = unsafe { &*core::ptr::addr_of!(PRIVILEGED_UART) };
            let status = embassy_stm32::pac::USART2.sr().read();
            let allowed = IDLE_FLASH_TURN.load(Ordering::Acquire) && !busy
                && !FIDO_WORKER_STATE.active() && !FIDO_WORKER_STATE.fault()
                && !APDU_WORKER_STATE.active() && !APDU_WORKER_STATE.fault()
                && !FIDO_CANCEL.load(Ordering::Acquire) && !IDLE_MEDIA_INVALIDATE.load(Ordering::Acquire)
                && !UART_RX.borrow(cs).borrow().pending() && !uart.frontend.is_receiving()
                && !status.rxne() && !status.ore() && !status.fe() && !status.ne() && !status.pe()
                && !manekey::transport::usb::embassy::privileged_pump::fido_input_pending()
                && !manekey::transport::usb::embassy::privileged_pump::ccid_input_pending()
                && !manekey_stm32f411::mpu_usb::fido_bus_pending()
                && frontend.generation == manekey_stm32f411::mpu_usb::generation();
            if allowed { action(); }
            allowed
        });
        gate.finish();
        return allowed;
    }
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    if FIDO_WORKER_STATE.active() {
        let bound = critical_section::with(|cs| *FIDO_FLASH_REQUEST.borrow(cs).borrow());
        let deadline = mailbox_clock().wrapping_add(200);
        return manekey_stm32f411::fido_flash_turn::turn(
            bound,
            || FIDO_WORKER_STATE.active() && !FIDO_CANCEL.load(Ordering::Acquire)
                && !IDLE_MEDIA_INVALIDATE.load(Ordering::Acquire)
                && (deadline.wrapping_sub(mailbox_clock()) as i32) > 0,
            || cooperative_user_turn(cooperative_frontend_turn),
            |bound, action| {
                let Some(gate) = TRUSTED_OWNER.try_enter() else { return false; };
                let current = unsafe { (&mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr()).context_mut().request() };
                manekey_stm32f411::mpu_usb::pump();
                let allowed = critical_section::with(|cs| {


                    let frontend = unsafe { &*(*core::ptr::addr_of!(STATIC_FRONTEND)).as_ptr() };
                    let uart = unsafe { &*core::ptr::addr_of!(PRIVILEGED_UART) };
                    let status = embassy_stm32::pac::USART2.sr().read();
                    let pending = manekey::transport::usb::embassy::privileged_pump::fido_input_pending()
                        || manekey_stm32f411::mpu_usb::fido_bus_pending()
                        || frontend.generation != manekey_stm32f411::mpu_usb::generation()
                        || UART_RX.borrow(cs).borrow().pending() || uart.frontend.is_receiving()
                        || status.rxne() || status.ore() || status.fe() || status.ne() || status.pe();
                    let allowed = !pending && current == Some(bound) && FIDO_WORKER_STATE.active()
                        && !FIDO_CANCEL.load(Ordering::Acquire)
                        && !IDLE_MEDIA_INVALIDATE.load(Ordering::Acquire)
                        && (deadline.wrapping_sub(mailbox_clock()) as i32) > 0;
                    if allowed { action(); }
                    allowed
                });
                gate.finish();
                allowed
            },
            action,
        );
    }
    let bound = critical_section::with(|cs| *FLASH_REQUEST.borrow(cs).borrow());
    if let Some(bound) = bound {
        let deadline = mailbox_clock().wrapping_add(200);
        record_flash_turn(2);
        let admitted = manekey_stm32f411::ccid_flash_candidate::wait_idle_then_fresh(
            bound.ticket(), deadline, mailbox_clock,
            manekey_stm32f411::mpu_usb::pump,
            || cooperative_user_turn(cooperative_frontend_turn),
            || {
                let ticket = manekey_stm32f411::mpu_usb::ccid_flash_candidate_ticket();
                let owner = flash_owner_identity();






                bound.matches(ticket, owner).then_some(bound.ticket())
            },
            || {
                let idle = manekey_stm32f411::mpu_usb::ccid_flash_require_fresh_extension();
                if idle { record_flash_turn(3); }
                idle
            },
            |ticket| {
                if !bound.matches(Some(ticket), flash_owner_identity()) { return false; }
                manekey_stm32f411::mpu_usb::ccid_flash_candidate_start(ticket, || action()).is_some()
            },
        );
        use manekey_stm32f411::ccid_flash_candidate::WaitFailure;
        let code = match admitted {
            Ok(()) => 4,
            Err((phase, failure)) => 10 + (phase as u32) * 3 + match failure {
                WaitFailure::Deadline => 0,
                WaitFailure::RequestChanged => 1,
                WaitFailure::IterationLimit => 2,
            },
        };
        record_flash_turn(code);




        return admitted.is_ok();
    }
    record_flash_turn(1);


    false
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[inline(never)]
fn cooperative_finish_worker() {

    let apps = unsafe { (*core::ptr::addr_of!(MAILBOX_APPS_STAGING)).assume_init_read() };
    let staging = core::ptr::addr_of_mut!(MAILBOX_APPS_STAGING).cast::<u8>();
    for offset in 0..core::mem::size_of::<manekey_stm32f411::composite_runtime::MailboxApps>() {
        unsafe { staging.add(offset).write_volatile(0); }
    }
    unsafe { retain_build_real_worker(&mut *core::ptr::addr_of_mut!(MAILBOX_WORKER_BUDGET), apps); }
}

#[cfg(feature = "mpu-composite-cooperative-link-probe")]
fn cooperative_main() -> ! {
    let ipsr: u32;
    unsafe { core::arch::asm!("mrs {value}, ipsr", value = out(reg) ipsr, options(nomem, nostack)); }
    if ipsr != 0 || cortex_m::register::control::read().bits() != 0 {
        fail();
    }

    let cpacr = 0xe000_ed88 as *mut u32;
    unsafe {
        let value = cpacr.read_volatile();
        cpacr.write_volatile((value & !(0xf << 20)) | (0x5 << 20));
    }
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
    cooperative_finish_worker();
    #[cfg(feature = "mpu-fido-worker-link-probe")]
    unsafe {
        let dispatcher = &mut *(*core::ptr::addr_of_mut!(COMPACT_DISPATCHER_BUDGET)).as_mut_ptr();
        (*core::ptr::addr_of_mut!(FIDO_WORKER)).write(
            manekey::boundary::copied_mailbox::CopiedBackendWorker::with_borrowed_request(dispatcher)
                .with_cancellation_signal(&FIDO_CANCEL),
        );
    }

    cooperative_initialize_frontend();


    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    manekey_stm32f411::composite_runtime::install_flash_turn(cooperative_flash_turn);
    COMPOSITE_READY.store(true, Ordering::Release);


    #[cfg(feature = "mpu-fido-worker-link-probe")]
    let mut idle_generation = manekey_stm32f411::mpu_usb::generation();
    loop {
        cooperative_user_turn(cooperative_frontend_turn);

















        #[cfg(feature = "mpu-fido-worker-link-probe")]
        let idle_request = {
            let generation = manekey_stm32f411::mpu_usb::generation();
            if manekey_stm32f411::storage::idle_frontend(
                generation != idle_generation,
                FIDO_CANCEL.load(Ordering::Acquire),
                IDLE_MEDIA_INVALIDATE.swap(false, Ordering::AcqRel),
            ).is_err() { fail_reason(1); }
            idle_generation = generation;
            let Some(gate) = TRUSTED_OWNER.try_enter() else {
                if manekey_stm32f411::storage::idle_preerase(false, mailbox_clock()).is_err() { fail_reason(2); }
                continue;
            };
            let owner = unsafe { &mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr() };
            let request = owner.context_mut().request().is_some();
            gate.finish();
            request
        };
        #[cfg(feature = "mpu-fido-worker-link-probe")]
        if !matches!(pump_fido_worker(), trusted_status::OK | trusted_status::BUSY) { fail_reason(3); }
        #[cfg(feature = "mpu-fido-worker-link-probe")]
        if manekey_stm32f411::storage::idle_worker_finished(idle_request).is_err() { fail_reason(4); }
        let result = unsafe {
            retain_pump_real_worker(
                (*core::ptr::addr_of_mut!(MAILBOX_WORKER_BUDGET)).as_mut_ptr(),
                (*core::ptr::addr_of!(COMPACT_DISPATCHER_BUDGET)).as_ptr(),
            )
        };
        if result != trusted_status::OK && result != trusted_status::BUSY { fail_reason(5); }
        #[cfg(feature = "mpu-fido-worker-link-probe")]
        if !idle_request && !FIDO_WORKER_STATE.active() && !FIDO_WORKER_STATE.fault()
            && !APDU_WORKER_STATE.active() && !APDU_WORKER_STATE.fault()
            && !FIDO_CANCEL.load(Ordering::Acquire)
        {
            manekey_stm32f411::mpu_usb::pump();
            let Some(gate) = TRUSTED_OWNER.try_enter() else {
                if manekey_stm32f411::storage::idle_preerase(false, mailbox_clock()).is_err() { fail_reason(6); }
                continue;
            };
            let owner = unsafe { &mut *(*core::ptr::addr_of_mut!(PRIVILEGED_CCID)).as_mut_ptr() };
            let busy = owner.context_mut().is_busy();
            let pending = critical_section::with(|cs| {
                let uart = unsafe { &*core::ptr::addr_of!(PRIVILEGED_UART) };
                let status = embassy_stm32::pac::USART2.sr().read();
                busy || UART_RX.borrow(cs).borrow().pending() || uart.frontend.is_receiving()
                    || status.rxne() || status.ore() || status.fe() || status.ne() || status.pe()
                    || manekey::transport::usb::embassy::privileged_pump::fido_input_pending()
                    || manekey::transport::usb::embassy::privileged_pump::ccid_input_pending()
                    || manekey_stm32f411::mpu_usb::fido_bus_pending()
                    || idle_generation != manekey_stm32f411::mpu_usb::generation()
            });
            gate.finish();
            #[cfg(feature = "f411-idle-physical-erase-contract")]
            let result = {
                if IDLE_FLASH_TURN.swap(true, Ordering::AcqRel) { fail_reason(7); }
                let result = manekey_stm32f411::storage::idle_preerase(!pending, mailbox_clock());
                IDLE_FLASH_TURN.store(false, Ordering::Release);
                result
            };
            #[cfg(not(feature = "f411-idle-physical-erase-contract"))]
            let result = manekey_stm32f411::storage::idle_preerase(!pending, mailbox_clock());
            if result.is_err() { fail_reason(8); }
        } else {
            if manekey_stm32f411::storage::idle_preerase(false, mailbox_clock()).is_err() { fail_reason(9); }
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn user_loop() -> ! {


    let workspace = unsafe { &mut *core::ptr::addr_of_mut!(WORKSPACE) };
    #[cfg(not(feature = "mpu-composite-rtos-svc-link-probe"))]
    let trusted_gate = manekey::boundary::armv7_m_mpu::SvcTrustedCallGate;
    #[cfg(feature = "mpu-composite-rtos-svc-link-probe")]
    let trusted_gate = unsafe { manekey::boundary::arm_m_mpu::SvcNumberedTrustedCallGate::<128>::new() };
    let backend = unsafe {
        SharedTrustedCallBackend::with_gate(
            &mut workspace.call,
            trusted_gate,
        )
    };
    #[cfg(not(feature = "mpu-apdu-layout-probe"))]
    let arbiter = IngressArbiter::new(backend);
    #[cfg(feature = "mpu-apdu-layout-probe")]
    let arbiter = IngressArbiter::new(manekey::frontend::ingress::external_apdu::FidoGate::new(backend, &APDU_RESERVED_PROBE));
    #[cfg(all(feature = "usb-ccid", not(feature = "mpu-apdu-layout-probe")))]
    let (ccid, ccid_request, ccid_response) = (&mut workspace.ccid, &mut workspace.ccid_request, &mut workspace.ccid_response);
    #[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-composite-static-frontend-link-probe")))]
    let (ccid, ccid_request, ccid_response) = unsafe {
        (init_apdu_probe(&mut *core::ptr::addr_of_mut!(APDU_SHARED_PROBE)),
         &mut *core::ptr::addr_of_mut!(CCID_REQUEST_PROBE),
         &mut *core::ptr::addr_of_mut!(CCID_RESPONSE_PROBE))
    };
    #[cfg(all(feature = "mpu-composite-static-frontend-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
    unsafe { init_apdu_probe(&mut *core::ptr::addr_of_mut!(APDU_SHARED_PROBE)); }
    let state = FrontendState {
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        frontend: InterconnectCtap2Frontend::new(0),
        arbiter,
        #[cfg(feature = "mpu-usb-hid")]
        ingress: IngressId::new(IngressKind::UsbHid, 0),
        #[cfg(feature = "mpu-usb-hid")]
        generation: syscall::<10>(0, 0),
        #[cfg(feature = "mpu-usb-hid")]
        last_poll: syscall::<5>(0, 0),
        #[cfg(feature = "usb-ccid")]
        ccid_cursor: CcidBulkResponseCursor::new(),
        #[cfg(feature = "usb-ccid")]
        ccid_poll: syscall::<5>(0, 0),
    };
    #[cfg(not(feature = "mpu-composite-static-frontend-link-probe"))]
    let mut state = state;
    #[cfg(not(feature = "mpu-composite-static-frontend-link-probe"))]
    let state = &mut state;
    #[cfg(feature = "mpu-composite-static-frontend-link-probe")]
    unsafe { (*core::ptr::addr_of_mut!(STATIC_FRONTEND)).write(state); }
    #[cfg(not(feature = "mpu-composite-static-frontend-link-probe"))]
    let mut io = FrontendIo {
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        response: &mut workspace.response,
        #[cfg(feature = "mpu-usb-hid")]
        hid: &mut workspace.hid,
        #[cfg(feature = "mpu-usb-hid")]
        report: &mut workspace.report,
        #[cfg(feature = "usb-ccid")]
        ccid_packet: &mut workspace.ccid_packet,
    };
    #[cfg(not(feature = "mpu-composite-static-frontend-link-probe"))]
    loop {
        frontend_turn!(state, &mut io, ccid, ccid_request, ccid_response);
    }
    #[cfg(feature = "mpu-composite-static-frontend-link-probe")]
    loop {
        unsafe { static_frontend_turn(); }
    }
}
#[cfg(not(feature = "mpu-composite-cooperative-link-probe"))]
#[unsafe(naked)]
#[unsafe(no_mangle)]


unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!("mrs r0, psp", "mov r1, lr", "b svc_handler");
}
#[cfg(feature = "mpu-composite-cooperative-link-probe")]
#[unsafe(naked)]
#[unsafe(no_mangle)]


unsafe extern "C" fn SVCall() {
    core::arch::naked_asm!(
        "mrs r0, psp", "mov r1, lr", "push {{r3,lr}}", "bl svc_handler", "pop {{r3,lr}}",
        "ldr r1, =0xfffffff9", "cmp r0, r1", "bne 2f", "movs r1, #0",
        "msr control, r1", "isb", "2:", "mov lr, r0", "bx lr"
    );
}
#[unsafe(no_mangle)]
extern "C" fn svc_handler(stack: u32, exception_return: u32) -> u32 {
    #[cfg(feature = "mpu-composite-cooperative-link-probe")]
    if exception_return != manekey::boundary::arm_m_thread_once::UNPRIVILEGED_PSP_RETURN
        || !TURN_ACTIVE.load(Ordering::Acquire)
    {
        fail();
    }
    let frame = manekey::boundary::armv7_m_mpu::checked_psp_frame(
        stack,
        exception_return,
        PSP_START,
        PSP_END,
    )
    .unwrap_or_else(|| fail());
    let frame = frame as *mut u32;
    let pc = unsafe { frame.add(6).read() };
    let xpsr = unsafe { frame.add(7).read() };
    if !manekey::boundary::armv7_m_mpu::valid_thread_xpsr(frame as u32, PSP_END, xpsr) {
        fail();
    }
    if pc & 1 != 0 || !(0x08040002..0x08080000).contains(&pc) {
        fail();
    }
    let instruction = unsafe { ((pc - 2) as *const u16).read() };
    let Some(svc) = manekey::boundary::arm_m_mpu::svc_number(instruction) else {
        fail();
    };
    #[cfg(feature = "mpu-composite-rtos-svc-link-probe")]
    let svc = manekey_stm32f411::composite_shared::rtos_application_svc(svc)
        .unwrap_or_else(|| fail());
    #[cfg(feature = "mpu-composite-cooperative-link-probe")]
    if svc == 15 {
        if !TURN_ACTIVE.swap(false, Ordering::AcqRel) { fail(); }
        return manekey::boundary::arm_m_thread_once::PRIVILEGED_MSP_RETURN;
    }
    let arg0 = unsafe { frame.read() };
    let arg1 = unsafe { frame.add(1).read() };
    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
    let kernel = unsafe { &mut *KERNEL_PTR };
    #[cfg(feature = "mpu-usb-hid")]
    if svc == 10 {

        manekey_stm32f411::mpu_usb::pump();
    }
    let result = match svc {
        #[cfg(not(feature = "mpu-apdu-layout-probe"))]
        0 => unsafe { dispatch_trusted_call_from_shared(SHARED, arg0, &mut kernel.dispatcher) },
        #[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-composite-runtime-link-probe")))]
        0 => unsafe {
            manekey::security::dispatch_trusted_call_from_shared_with_admission(
                SHARED, arg0, &mut kernel.dispatcher,
                |operation| !matches!(operation, manekey::security::trusted_operation::SUBMIT_CBOR | manekey::security::trusted_operation::SUBMIT_U2F)
                    || !(*core::ptr::addr_of!(APDU_HANDLER_PROBE)).pending,
            )
        },
        #[cfg(feature = "mpu-composite-runtime-link-probe")]
        0 => unsafe {
            if COMPOSITE_READY.load(Ordering::Acquire) {
                retain_compact_admission(
                    (*core::ptr::addr_of_mut!(COMPACT_DISPATCHER_BUDGET)).as_mut_ptr(),
                    #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
                    (*core::ptr::addr_of!(MAILBOX_FRONTEND_BUDGET)).as_ptr(), arg0,
                )
            } else {
                manekey::security::reject_shared_busy(SHARED, arg0, manekey::security::SharedCallKind::Trusted)
            }
        },
        #[cfg(all(feature = "mpu-apdu-layout-probe", not(feature = "mpu-composite-runtime-link-probe")))]
        14 => unsafe {
            manekey::boundary::apdu_gateway::dispatch_from_shared_with_admission(
                SHARED, arg0, &mut *core::ptr::addr_of_mut!(APDU_HANDLER_PROBE), &mut (), &mut *core::ptr::addr_of_mut!(APDU_PRIVATE_PROBE),
                |operation| operation != manekey::security::trusted_operation::APDU_SUBMIT
                    || !manekey::ctaphid::trusted::TrustedBackend::is_busy(&kernel.dispatcher),
            )
        },
        #[cfg(all(feature = "mpu-composite-runtime-link-probe", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
        14 => unsafe {
            if COMPOSITE_READY.load(Ordering::Acquire) {
                retain_real_mailbox_paths(
                    (*core::ptr::addr_of_mut!(MAILBOX_FRONTEND_BUDGET)).as_mut_ptr(),
                    (*core::ptr::addr_of!(COMPACT_DISPATCHER_BUDGET)).as_ptr(), arg0,
                    core::ptr::addr_of_mut!(APDU_PRIVATE_PROBE),
                )
            } else {
                manekey::security::reject_shared_busy(SHARED, arg0, manekey::security::SharedCallKind::Apdu)
            }
        },
        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        14 => trusted_status::INVALID_OPERATION,
        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        1 => u32::MAX,
        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        2 => trusted_status::INVALID_OPERATION,
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        1 => {

            let regs = embassy_stm32::pac::USART2;
            let sr = regs.sr().read();
            if sr.rxne() || sr.ore() {
                let data = regs.dr().read().dr();


                if sr.ore() || sr.fe() || sr.ne() || sr.pe() {


                    u32::MAX
                } else {
                    u32::from(data)
                }
            } else {
                u32::MAX
            }
        }
        #[cfg(not(feature = "mpu-privileged-ccid-owner-link-probe"))]
        2 => {
            if arg1 <= (TRUSTED_RESPONSE_MAX + 32) as u32
                && arg0 >= SHARED.start
                && arg0.checked_add(arg1).is_some_and(|end| end <= SHARED.end)
            {
                let bytes =
                    unsafe { core::slice::from_raw_parts(arg0 as *const u8, arg1 as usize) };
                kernel
                    .uart
                    .blocking_write(bytes)
                    .map_or(trusted_status::INVALID_REQUEST, |_| trusted_status::OK)
            } else {
                trusted_status::INVALID_REQUEST
            }
        }
        5 => embassy_time::Instant::now().as_millis() as u32,
        #[cfg(feature = "mpu-usb-hid")]
        8 | 9 => {
            if arg0 < SHARED.start || arg0.checked_add(64).is_none_or(|end| end > SHARED.end) {
                trusted_status::INVALID_REQUEST
            } else if arg1 != manekey_stm32f411::mpu_usb::generation() {
                trusted_status::BUSY
            } else if svc == 8 {
                if let Some(report) = manekey_stm32f411::mpu_usb::receive() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(report.as_ptr(), arg0 as *mut u8, 64);
                    }
                    64
                } else {
                    0
                }
            } else {
                let mut report = [0; 64];
                unsafe {
                    core::ptr::copy_nonoverlapping(arg0 as *const u8, report.as_mut_ptr(), 64);
                }
                if manekey_stm32f411::mpu_usb::send(report) {
                    trusted_status::OK
                } else {
                    trusted_status::BUSY
                }
            }
        }
        #[cfg(feature = "mpu-usb-hid")]
        10 => manekey_stm32f411::mpu_usb::generation(),
        #[cfg(all(feature = "usb-ccid", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
        11 | 12 => {
            if arg0 < SHARED.start
                || arg0 % core::mem::align_of::<BulkPacket>() as u32 != 0
                || arg0
                    .checked_add(core::mem::size_of::<BulkPacket>() as u32)
                    .is_none_or(|end| end > SHARED.end)
            {
                trusted_status::INVALID_REQUEST
            } else if arg1 != manekey_stm32f411::mpu_usb::generation() {
                trusted_status::BUSY
            } else if svc == 11 {

                if let Some(packet) = manekey_stm32f411::mpu_usb::receive_ccid() {
                    unsafe {
                        (arg0 as *mut BulkPacket).write(packet);
                    }

                    packet.len + 1
                } else {
                    0
                }
            } else {
                let packet = unsafe { (arg0 as *const BulkPacket).read() };
                manekey_stm32f411::mpu_usb::send_ccid(packet)
            }
        }
        #[cfg(all(feature = "usb-ccid", not(feature = "mpu-privileged-ccid-owner-link-probe")))]
        13 => manekey_stm32f411::mpu_usb::take_abort(),
        #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
        11 | 12 | 13 => trusted_status::INVALID_OPERATION,








































        _ => trusted_status::INVALID_OPERATION,
    };
    #[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
    let kernel = unsafe { &mut *KERNEL_PTR };
    if STATUS.get() == PresenceUiHint::TouchRequired {
        kernel.led.set_high();
    } else {
        kernel.led.set_low();
    }




    unsafe {
        frame.write(result);
    }
    exception_return
}














































































































#[unsafe(naked)]
#[unsafe(no_mangle)]




unsafe extern "C" fn MemoryManagement() {
    core::arch::naked_asm!("mrs r0, psp", "mov r1, lr", "b memory_fault");
}
#[unsafe(no_mangle)]
extern "C" fn memory_fault(stack: u32, exception_return: u32) {
    let frame = manekey::boundary::armv7_m_mpu::checked_psp_frame(
        stack,
        exception_return,
        PSP_START,
        PSP_END,
    )
    .unwrap_or_else(|| fail()) as *mut u32;



    {
        let _ = frame;
        fail();
    }
}



































#[inline(always)]
fn record_flash_turn(reason: u32) {



    let _ = reason;
}

#[inline(always)]
fn fail_reason(reason: u32) -> ! {



    let _ = reason;
    fail()
}

fn fail() -> ! {
    MPU_STAGE.store(0xdead, Ordering::Relaxed);
    cortex_m::interrupt::disable();
    loop {
        cortex_m::asm::nop();
    }
}
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {


    fail()
}
