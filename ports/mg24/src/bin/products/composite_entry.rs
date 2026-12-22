
#[cfg(feature = "composite-tz-secure-layout-offline")]
compile_error!("the Direct/Task entry cannot start a TrustZone layout; use a dedicated Secure entry");




#[cfg(all(feature = "composite-ecc-setup-offline", feature = "composite-ecc-hse-offline"))]
compile_error!("ECC setup and HSE runtime are separate images");
#[cfg(all(feature = "composite-setup-entry-core", not(any(any()                                      , feature = "composite-ecc-setup-offline"))))]
compile_error!("setup entry core requires an explicit RSA or ECC-only profile");








#[cfg(all(any(any()                                       , feature = "composite-ecc-hse-product-offline"), any(any()                                    , feature = "composite-setup-entry-core", any()                                , any()                                       )))]
compile_error!("ECC-only hardware trial cannot include other trial or diagnostic modes");
#[cfg(not(feature = "up-physical"))]
compile_error!("MG24 requires physical user presence");














use core::{mem::MaybeUninit, pin::Pin, sync::atomic::{AtomicBool, AtomicU8, Ordering}};
use manekey::authorization::AuthorizationClock;
use manekey_mg24::{composite_boot, storage_access::CriticalPlatform, storage_epoch::Gate};


core::arch::global_asm!(".global __ManeKeyCompositeLinkOnly", ".equ __ManeKeyCompositeLinkOnly, 1");














#[cfg(feature = "composite-ecc-hse-product-offline")]
core::arch::global_asm!(".global __ManeKeyProductOfflineRuntime", ".equ __ManeKeyProductOfflineRuntime, 1");
#[cfg(feature = "composite-ecc-setup-product-offline")]
core::arch::global_asm!(".global __ManeKeyProductOfflineSetup", ".equ __ManeKeyProductOfflineSetup, 1");







#[global_allocator]

static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();


























#[repr(align(8))]
struct Heap([u8; 32768]);
#[unsafe(link_section = ".composite_heap")]
static mut HEAP_BYTES: Heap = Heap([0; 32768]);
type Fido = composite_boot::Fido<'static, CriticalPlatform, super::BlePresence, super::BleEntropy, super::BleObserver>;



type Rsa = manekey::crypto_service::rsa::NoRsa;
#[cfg(not(feature = "composite-rtos-entry-offline"))]
type Apps = composite_boot::Apps<'static, CriticalPlatform, super::BleEntropy, Clock, Rsa>;
#[cfg(feature = "composite-rtos-entry-offline")]
type Apps = composite_boot::MailboxApps<'static, CriticalPlatform, super::BleEntropy, Clock>;
#[cfg(feature = "composite-rtos-entry-offline")]
static TASK_CHANNELS: manekey_mg24::composite_task_owner::Channels =
    manekey_mg24::composite_task_owner::Channels::new();
static PHASE: AtomicU8 = AtomicU8::new(0);
static RESERVATION: AtomicBool = AtomicBool::new(false);
#[unsafe(link_section = ".ble_context")]
static mut GATE: MaybeUninit<Gate<fn() -> u32>> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut MEDIA: MaybeUninit<composite_boot::StateSlot<CriticalPlatform>> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut FIDO: MaybeUninit<Fido> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut APPS: MaybeUninit<Apps> = MaybeUninit::uninit();
#[cfg(feature = "composite-setup-entry-core")]
#[unsafe(link_section = ".ble_context")]
static mut SETUP_MEDIA: MaybeUninit<manekey_mg24::composite_flash::Candidate<
    composite_boot::Raw<'static, CriticalPlatform>>> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut HID_REQ: [u8; manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX] = [0; manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX];
static mut HID_RESP: [u8; manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX] = [0; manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX];
static mut CCID_REQ: [u8; manekey_mg24::composite_uart::CCID_BUFFER_BYTES] = [0; manekey_mg24::composite_uart::CCID_BUFFER_BYTES];
static mut CCID_RESP: [u8; manekey_mg24::composite_uart::CCID_BUFFER_BYTES] = [0; manekey_mg24::composite_uart::CCID_BUFFER_BYTES];

unsafe extern "C" {
    fn sl_sleeptimer_get_tick_count64() -> u64;
    fn manekey_mg24_ui_millis() -> u64;
    fn sl_bt_gatt_server_send_notification(connection: u8, characteristic: u16, len: usize, data: *const u8) -> u32;
    #[cfg(feature = "composite-setup-entry-core")]
    fn manekey_mg24_setup_clock_start(stage: *mut u32) -> u32;
    #[cfg(feature = "composite-setup-entry-core")]
    fn sl_sleeptimer_get_timer_frequency() -> u32;
}
struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 { unsafe { manekey_mg24_ui_millis() } }
}
fn ms() -> u64 { unsafe { manekey_mg24_ui_millis() } }
#[cfg(feature = "composite-rtos-entry-offline")]
fn mailbox_ms() -> u32 { ms() as u32 }
fn ticks() -> u64 { unsafe { sl_sleeptimer_get_tick_count64() } }
fn cycles() -> u32 { unsafe { core::ptr::read_volatile(0xe0001004 as *const u32) } }
fn notify(connection: u8, characteristic: u16, bytes: &[u8]) -> Result<bool, u32> {
    let result = unsafe { sl_bt_gatt_server_send_notification(connection, characteristic, bytes.len(), bytes.as_ptr()) };
    manekey_mg24::ble_session::notification_result(result)
}
pub(super) unsafe fn initialize_heap() {



                                                                                              ;

    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES.0).cast::<u8>() as usize, 32768) };
}
pub(super) unsafe fn boot(msc: efr32mg24_hal::pac::MscS, cmu: efr32mg24_hal::pac::CmuS) -> bool {
    if PHASE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() { return false; }
    let Some(platform) = (unsafe { CriticalPlatform::try_new() }) else { return false };
    let presence = manekey_mg24::ui::presence();
    let observer = manekey::user_interface::UiPresenceObserver::new(manekey::presence::NoPresenceObserver, manekey_mg24::ui::led());
    let gate = unsafe { (&mut *core::ptr::addr_of_mut!(GATE)).write(Gate::new(cycles as fn() -> u32)) };








    #[cfg(all(not(feature = "composite-setup-entry-core"), not(any()                                      ), not(feature = "composite-rtos-entry-offline")))]
    let result = unsafe { composite_boot::initialize(
        gate, &mut *core::ptr::addr_of_mut!(MEDIA), &mut *core::ptr::addr_of_mut!(FIDO),
        msc, cmu, 100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
        presence, super::BleEntropy, super::BleEntropy, super::BleEntropy, Clock, observer,
        platform,
    ) };
    #[cfg(feature = "composite-rtos-entry-offline")]
    let result = unsafe { composite_boot::initialize_mailbox(
        gate, &mut *core::ptr::addr_of_mut!(MEDIA), &mut *core::ptr::addr_of_mut!(FIDO),
        msc, cmu, 100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
        presence, super::BleEntropy, super::BleEntropy, super::BleEntropy, Clock, observer,
        platform,
    ) };
    #[cfg(not(feature = "composite-setup-entry-core"))]
    {
        let Ok((_fido, apps)) = result else { return false };
        unsafe { (&mut *core::ptr::addr_of_mut!(APPS)).write(apps) };
    }
    #[cfg(feature = "composite-setup-entry-core")]
    {
        let result = unsafe { composite_boot::initialize_setup(
            gate, &mut *core::ptr::addr_of_mut!(MEDIA), &mut *core::ptr::addr_of_mut!(FIDO),
            msc, cmu, 100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
            presence, super::BleEntropy, observer, platform,
        ) };
        let Ok((_fido, candidate)) = result else { return false };
        unsafe { (&mut *core::ptr::addr_of_mut!(SETUP_MEDIA)).write(candidate) };
    }
    PHASE.store(2, Ordering::Release);
    true
}
#[cfg(not(feature = "composite-rtos-entry-offline"))]
pub(super) unsafe fn run() -> ! {
    if PHASE.compare_exchange(2, 3, Ordering::AcqRel, Ordering::Acquire).is_err() { super::stop() }
    #[cfg(feature = "composite-setup-entry-core")]
    unsafe { run_setup() }
    #[cfg(not(feature = "composite-setup-entry-core"))]
    {
    let fido = unsafe { (&mut *core::ptr::addr_of_mut!(FIDO)).assume_init_mut() };
    let apps = unsafe { (&*core::ptr::addr_of!(APPS)).assume_init_read() };
    unsafe { manekey_mg24::composite_run::run(
        Pin::new_unchecked(fido), apps, &RESERVATION,
        &mut *core::ptr::addr_of_mut!(HID_REQ), &mut *core::ptr::addr_of_mut!(HID_RESP),
        &mut *core::ptr::addr_of_mut!(CCID_REQ), &mut *core::ptr::addr_of_mut!(CCID_RESP),
        manekey_mg24::composite_uart_pump::hardware::Usart0::new(),
        0, 1, 64, 4, ticks, ms, manekey_mg24::composite_uart_init::started_clock_matches,
        notify, super::manekey_mg24_ble_ram_run, super::stop,
    ) }
    }
}

#[cfg(feature = "composite-rtos-entry-offline")]
pub(super) unsafe fn run() -> ! { super::stop() }


#[cfg(feature = "composite-rtos-entry-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_task_crypto_init(owner: *mut core::ffi::c_void) -> u32 {
    use zeroize::Zeroize;
    unsafe extern "C" {
        static mut sli_radioaes_mask: u32;
        fn sli_aes_seed_mask();
    }
    if owner.is_null() || unsafe { super::psa_crypto_init() } != 0 { return 0x21; }
    let mut first = [0u8; 64];
    let mut second = [0u8; 64];
    let valid = super::random(&mut first) == 0 && super::random(&mut second) == 0
        && first.iter().any(|b| *b != 0) && first != second;
    first.zeroize();
    second.zeroize();
    if !valid || !manekey_mg24::se_es256_candidate::offline_public_self_test()
        || unsafe { core::ptr::read_volatile(core::ptr::addr_of!(sli_radioaes_mask)) } != 0 { return 0x21; }
    unsafe { sli_aes_seed_mask() };
    if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(sli_radioaes_mask)) } == 0 { return 0x21; }
    0
}


#[cfg(feature = "composite-rtos-entry-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_task_entry() -> ! {
    if PHASE.compare_exchange(2, 3, Ordering::AcqRel, Ordering::Acquire).is_err() { super::stop() }
    unsafe extern "C" {
        fn manekey_mg24_rtos_schedule_run(table: *mut core::ffi::c_void,
            turn: unsafe extern "C" fn(*mut core::ffi::c_void) -> u32,
            owner: *mut core::ffi::c_void) -> u32;
    }
    let fido = unsafe { (&mut *core::ptr::addr_of_mut!(FIDO)).assume_init_mut() };
    let apps = unsafe { (&*core::ptr::addr_of!(APPS)).assume_init_read() };
    unsafe { manekey_mg24::composite_task_run::run(
        Pin::new_unchecked(fido), apps, &TASK_CHANNELS, mailbox_ms, 100_000,
        &mut *core::ptr::addr_of_mut!(HID_REQ), &mut *core::ptr::addr_of_mut!(HID_RESP),
        &mut *core::ptr::addr_of_mut!(CCID_REQ), &mut *core::ptr::addr_of_mut!(CCID_RESP),
        manekey_mg24::composite_uart_pump::hardware::Usart0::new(),
        0, 1, 64, 4, ticks, ms, manekey_mg24::composite_uart_init::started_clock_matches,
        manekey_mg24_rtos_schedule_run, super::stop,
    ) }
}

#[cfg(feature = "composite-setup-entry-core")]
unsafe fn run_setup() -> ! {
    let mut stage = 0u32;
    unsafe { cortex_m::interrupt::enable() };
    if unsafe { manekey_mg24_setup_clock_start(&mut stage) } != 0
        || !manekey_mg24::ui::start() { super::stop() }
    unsafe {
        let core = &*cortex_m::peripheral::DWT::PTR;
        let demcr = 0xe000_edfc as *mut u32;
        core::ptr::write_volatile(demcr, core::ptr::read_volatile(demcr) | (1 << 24));
        if core.ctrl.read() & (1 << 25) != 0 { super::stop() }
        core.cyccnt.write(0);
        core.ctrl.modify(|value| value | 1);
        if core.ctrl.read() & 1 == 0 { super::stop() }
    }
    if unsafe { manekey_mg24::composite_uart_init::manekey_mg24_composite_start() } != 0 {
        super::stop()
    }
    let frequency = unsafe { sl_sleeptimer_get_timer_frequency() };
    let Some(mut watch) = manekey_mg24::composite_setup::ClockWatch::new(ticks(), cycles(), frequency)
        else { super::stop() };
    let candidate = unsafe { (&*core::ptr::addr_of!(SETUP_MEDIA)).assume_init_read() };



    let (presence, fixture_only) = (manekey_mg24::ui::setup_presence(), false);
    let mut engine = manekey_mg24::composite_setup::Engine::<_,
        embassy_sync::blocking_mutex::raw::NoopRawMutex, _, _, _>::new(
        presence, fixture_only,
        unsafe { manekey_mg24::composite_uart_pump::hardware::Usart0::new() }, candidate, super::BleEntropy);



    let rsa = || manekey::crypto_service::rsa::NoRsa;
    loop {
        if !manekey_mg24::composite_uart_init::started_clock_matches() {
            engine.stop();
            super::stop()
        }
        let result = unsafe { engine.turn_observed(&mut watch, ticks(), cycles(),
            sl_sleeptimer_get_timer_frequency(), Clock,
            rsa(), rsa()) };
        if result.is_err() { super::stop() }
    }
}
