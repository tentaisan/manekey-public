
use core::{cell::RefCell, mem::MaybeUninit};
use manekey_mg24::{composite_boot, composite_tz_clock::SecureClock, storage_epoch::Gate};

core::arch::global_asm!(
    ".global __ManeKeyCompositeLinkOnly", ".equ __ManeKeyCompositeLinkOnly, 1",
    ".global __ManeKeyTrustZoneUnqualified", ".equ __ManeKeyTrustZoneUnqualified, 1",
);






#[global_allocator]
static HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[repr(align(8))]
struct Heap([u8; 32768]);
#[unsafe(link_section = ".composite_heap")]
static mut HEAP_BYTES: Heap = Heap([0; 32768]);

type Failure = fn(manekey_mg24::dma_fence::Error);
type State = composite_boot::TzHardwareState<Failure>;
type Fido = composite_boot::TzHardwareFido<'static, Failure, super::BleEntropy, super::BleObserver>;
#[unsafe(link_section = ".ble_context")]
static mut GATE: MaybeUninit<Gate<fn() -> u32>> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut STATE: MaybeUninit<State> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut FIDO: MaybeUninit<Fido> = MaybeUninit::uninit();
#[unsafe(link_section = ".ble_context")]
static mut CLOCK: MaybeUninit<RefCell<SecureClock>> = MaybeUninit::uninit();
static mut MSC: MaybeUninit<efr32mg24_hal::pac::MscS> = MaybeUninit::uninit();
static mut CMU: MaybeUninit<efr32mg24_hal::pac::CmuS> = MaybeUninit::uninit();

unsafe extern "C" {
    static __ManeKeyNsReset: u8;
    static __ManeKeyNsException: u8;
    fn manekey_mg24_ble_scope_outside_sdk() -> u32;
    #[cfg(feature = "composite-tz-burtc-clock-offline")]
    fn manekey_mg24_tz_secure_clock_boot_candidate() -> u32;
}

// Generated only for a specific unqualified NS ELF. Its hash and vector
// self-consistency are not image authentication or hardware qualification.
#[cfg(feature = "composite-tz-relocated-manifest-offline")]
mod relocated_manifest {
    include!(env!("MANEKEY_MG24_TZ_NS_VECTOR_MANIFEST"));
}



#[cfg(feature = "composite-tz-relocated-manifest-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_manifest_check_link_only() -> u32 {
    if core::ptr::addr_of!(__ManeKeyNsReset) as u32 != relocated_manifest::NS_RESET
        || core::ptr::addr_of!(__ManeKeyNsException) as u32 != relocated_manifest::NS_EXCEPTION {
        return 0;
    }
    u32::from(unsafe { manekey_mg24::composite_tz_mpu::verify_staged_relocated_candidate(
        &relocated_manifest::NS_IRQ_HANDLERS,
    ) })
}

fn ticks() -> u32 { unsafe { core::ptr::read_volatile(0xe000_1004 as *const u32) } }
fn outside_sdk() -> bool { unsafe { manekey_mg24_ble_scope_outside_sdk() == 1 } }
fn fail(_: manekey_mg24::dma_fence::Error) { super::stop() }

pub(super) unsafe fn initialize_heap() {
    unsafe { HEAP.init(core::ptr::addr_of_mut!(HEAP_BYTES.0).cast::<u8>() as usize, 32768) };
}

pub(super) unsafe fn boot(msc: efr32mg24_hal::pac::MscS, cmu: efr32mg24_hal::pac::CmuS) -> bool {
    // Observe the same pre-SDK engines as Direct before changing TZ attributes.
    cmu.clken0().modify(|_, w| w.ldma().set_bit().radioaes().set_bit());
    cmu.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
    cmu.radioclkctrl().modify(|r, w| unsafe { w.bits(r.bits() | 1) });
    cortex_m::asm::dsb();
    if unsafe { manekey_mg24::storage_observation::Observation::current() }.is_err() {
        return false;
    }
    unsafe {
        core::ptr::addr_of_mut!(MSC).write(MaybeUninit::new(msc));
        core::ptr::addr_of_mut!(CMU).write(MaybeUninit::new(cmu));
    }
    true
}

#[cfg(not(feature = "composite-tz-burtc-clock-offline"))]
pub(super) unsafe fn run() -> ! {
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.DCB.enable_trace();
    core.DWT.enable_cycle_counter();
    let gate = unsafe { (&mut *core::ptr::addr_of_mut!(GATE)).write(Gate::new(ticks as fn() -> u32)) };
    let mut pause = manekey_mg24::radio_pause::Pause::new(unsafe {
        manekey_mg24::radio_pause::SdkControl::new(outside_sdk, ticks)
    });
    let executor = unsafe { manekey_mg24::sdk_storage::Executor::new(
        gate, &mut pause, 10_000_000, super::storage_completion::observe_completion as fn() -> bool,
    ) };
    let Some(shared) = manekey::security::SharedMemoryRegion::new(
        manekey_mg24::composite_tz_mpu::NS_RAM_START, 0x2004_0000,
    ) else { super::stop() };
    let observer = manekey::user_interface::UiPresenceObserver::new(
        manekey::presence::NoPresenceObserver, manekey_mg24::ui::led(),
    );
    let reset = core::ptr::addr_of!(__ManeKeyNsReset) as u32;
    let exception = core::ptr::addr_of!(__ManeKeyNsException) as u32;
    unsafe { composite_boot::boot_and_run_tz_scoped(
        gate, &mut *core::ptr::addr_of_mut!(STATE), &mut *core::ptr::addr_of_mut!(FIDO),
        &mut *core::ptr::addr_of_mut!(CLOCK),
        (&*core::ptr::addr_of!(MSC)).assume_init_read(),
        (&*core::ptr::addr_of!(CMU)).assume_init_read(),
        100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
        super::BleEntropy, super::BleEntropy, super::BleEntropy, observer, fail as Failure,
        reset, exception, shared, &executor, 1, super::stop,
    ) }
}

// The separate NS-radio composition has no qualified boot path yet. Avoid
// retaining the old Secure-radio runtime in the corresponding size probe.
#[cfg(all(feature = "composite-tz-burtc-clock-offline", not(feature = "composite-tz-relocated-runtime-offline")))]
pub(super) unsafe fn run() -> ! { super::stop() }

// Explicitly unqualified integration candidate. Existing `boot` must have
// retained MSC/CMU; image provenance, secure media provisioning, interrupt
// quiescence, physical UP, clocks, DMA, debug and recovery are not qualified.
// Product finalizers reject the link-only and unqualified markers.
#[cfg(all(feature = "composite-tz-relocated-runtime-offline", not(any(any()                                                , any()                                              ))))]
pub(super) unsafe fn run() -> ! {
    let gate = unsafe { (&mut *core::ptr::addr_of_mut!(GATE)).write(Gate::new(ticks as fn() -> u32)) };
    let msc = unsafe { (&*core::ptr::addr_of!(MSC)).assume_init_read() };
    let cmu = unsafe { (&*core::ptr::addr_of!(CMU)).assume_init_read() };
    unsafe { manekey_mg24_relocated_attributed_link_only(
        gate, core::ptr::addr_of_mut!(RELOCATED_STATE_SLOT), core::ptr::addr_of_mut!(RELOCATED_FIDO_SLOT),
        &msc, &cmu,
    ) }
}






















// Link-only root for sizing the distinct-clock owner with the existing Secure
// composition. Never called by this entry, and never qualifies hardware.
#[cfg(feature = "composite-tz-burtc-clock-offline")]
#[unsafe(link_section = ".ble_context")]
static mut BURTC_CLOCK: MaybeUninit<RefCell<manekey_mg24::secure_counter_candidate::ProtectedCounterClock<manekey_mg24::secure_counter_candidate::BurtcProtectedSource>>> = MaybeUninit::uninit();

#[cfg(feature = "composite-tz-burtc-clock-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_burtc_clock_link_only() -> u32 {
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(BURTC_CLOCK) };
    u32::from(unsafe { manekey_mg24::secure_counter_candidate::initialize_shared_burtc_candidate(slot, 100_000) }.is_some())
}



#[cfg(feature = "composite-tz-burtc-clock-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_burtc_attributed_link_only(
    registers: *mut manekey_mg24::storage_access::TzRegisters,
) -> u32 {
    let Some(registers) = (unsafe { registers.as_mut() }) else { return 0 };
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(BURTC_CLOCK) };
    u32::from(unsafe {
        manekey_mg24::secure_counter_candidate::initialize_attributed_shared_burtc_candidate(registers, slot, 100_000)
    }.is_some())
}

#[cfg(feature = "composite-tz-burtc-clock-offline")]
type RelocatedClock = manekey_mg24::secure_counter_candidate::ProtectedCounterClock<manekey_mg24::secure_counter_candidate::BurtcProtectedSource>;
#[cfg(feature = "composite-tz-burtc-clock-offline")]
type RelocatedPresence = manekey_mg24::composite_tz_presence::CheckedPresence<manekey_mg24::ui::TzButtonCandidate, manekey_mg24::composite_tz_presence::SharedCheckedClock<'static, RelocatedClock>>;
#[cfg(feature = "composite-tz-burtc-clock-offline")]
type RelocatedState = composite_boot::TzRelocatedState<manekey_mg24::storage_access::TzPlatform, manekey_mg24::storage_access::TzRegisters, Failure>;
#[cfg(feature = "composite-tz-burtc-clock-offline")]
type RelocatedFido = composite_boot::TzRelocatedFido<'static, manekey_mg24::storage_access::TzPlatform, manekey_mg24::storage_access::TzRegisters, Failure, RelocatedPresence, super::BleEntropy, super::BleObserver>;



#[cfg(feature = "composite-tz-burtc-clock-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_3ap_link_only(
    gate: *const Gate<fn() -> u32>, state: *mut MaybeUninit<RelocatedState>,
    fido: *mut MaybeUninit<RelocatedFido>, clock: *const RefCell<RelocatedClock>,
    msc: *const efr32mg24_hal::pac::MscS, cmu: *const efr32mg24_hal::pac::CmuS,
) -> u32 {
    let Some((platform, registers)) = (unsafe { manekey_mg24::storage_access::TzPlatform::try_new_relocated() }) else { return 0 };
    let observer = manekey::user_interface::UiPresenceObserver::new(
        manekey::presence::NoPresenceObserver, manekey_mg24::ui::led(),
    );
    let result = unsafe { composite_boot::initialize_tz_relocated_with_shared_clock(
        &*gate, &mut *state, &mut *fido, &*clock, core::ptr::read(msc), core::ptr::read(cmu),
        100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
        super::BleEntropy, super::BleEntropy, super::BleEntropy, observer, fail as Failure,
        platform, registers, |address| Ok(core::ptr::read_volatile(address as *const u32)),
    ) };
    match result { Ok((_, apps)) => { core::mem::forget(apps); 1 }, Err(_) => 0 }
}








#[cfg(feature = "composite-tz-burtc-clock-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_root_setup_link_only(
    gate: *const Gate<fn() -> u32>, state: *mut MaybeUninit<RelocatedState>,
    msc: *const efr32mg24_hal::pac::MscS, cmu: *const efr32mg24_hal::pac::CmuS,
    platform: *const manekey_mg24::storage_access::TzPlatform,
    registers: *const manekey_mg24::storage_access::TzRegisters,
) -> u32 {
    if gate.is_null() || state.is_null() || msc.is_null() || cmu.is_null()
        || platform.is_null() || registers.is_null() { return 0; }
    let mut entropy = super::BleEntropy;
    u32::from(unsafe { composite_boot::provision_tz_relocated_root(
        &*gate, &mut *state, core::ptr::read(msc), core::ptr::read(cmu), 100_000,
        core::ptr::read(platform), core::ptr::read(registers), fail as Failure, &mut entropy,
        |address| Ok(core::ptr::read_volatile(address as *const u32)),
    ) }.is_ok())
}





































































#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
type RelocatedApps = composite_boot::TzRelocatedApps<'static, manekey_mg24::storage_access::TzPlatform,
    manekey_mg24::storage_access::TzRegisters, Failure, super::BleEntropy,
    manekey_mg24::composite_tz_presence::SharedCheckedClock<'static, RelocatedClock>>;

#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
unsafe extern "C" {
    fn manekey_mg24_tz_bind_pskey(owner: *const core::ffi::c_void, cb: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32) -> i32;
    fn manekey_mg24_tz_bind_rng(owner: *const core::ffi::c_void, cb: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32) -> i32;








    fn manekey_mg24_tz_bind_completion(owner: *const core::ffi::c_void, cb: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32) -> i32;
    fn manekey_mg24_tz_publish(owner: *const core::ffi::c_void,
        ctap: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        apdu: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        event: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        pump: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        notify: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        uart: unsafe extern "C" fn(*const core::ffi::c_void, u32) -> u32,
        clock: unsafe extern "C" fn(*const core::ffi::c_void) -> u64,
        receipt: unsafe extern "C" fn(*const core::ffi::c_void, u32, u32, u32, u32) -> u32) -> !;
}



#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_owner_link_only(
    fido: *mut RelocatedFido, apps: *const RelocatedApps,
    clock: *const RefCell<RelocatedClock>, uart: *const manekey_mg24::composite_tz_owner::SecureUartBinding,
) -> ! {
    let Some(shared) = manekey::security::SharedMemoryRegion::new(
        manekey_mg24::composite_tz_mpu::NS_RAM_START, 0x2004_0000,
    ) else { super::stop() };
    let clock_binding = unsafe { manekey_mg24::composite_tz_presence::protected_shared_binding(&*clock) };
    let range = manekey::boundary::arm_trustzone::NonsecureMemoryRange {
        start: manekey_mg24::composite_tz_mpu::NS_RAM_START, end: 0x2004_0000,
    };
    unsafe { manekey_mg24::composite_tz_run::run_local_ble_candidate(
        core::pin::Pin::new_unchecked(&mut *fido), core::ptr::read(apps), shared, range,
        &super::OWNER, core::ptr::read(uart), clock_binding, manekey_mg24_tz_bind_pskey,
        manekey_mg24_tz_bind_rng, manekey_mg24_tz_bind_completion,




        manekey_mg24_tz_publish,
        super::stop,
    ) }
}



#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[unsafe(no_mangle)]
pub static MANEKEY_MG24_RELOCATED_SLOT_BYTES: [u32; 5] = [
    core::mem::size_of::<RelocatedState>() as u32,
    core::mem::size_of::<RelocatedFido>() as u32,
    core::mem::size_of::<RefCell<RelocatedClock>>() as u32,
    core::mem::size_of::<RelocatedApps>() as u32,
    core::mem::size_of::<manekey_mg24::tz_pskey_request::Staging>() as u32,
];

// Reservations are only for the offline Secure layout experiment. They are
// not initialized and the probe must never be used as a bootable image.
#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[used]
#[unsafe(link_section = ".ble_context")]
static mut RELOCATED_STATE_SLOT: MaybeUninit<RelocatedState> = MaybeUninit::uninit();
#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[used]
#[unsafe(link_section = ".ble_context")]
static mut RELOCATED_FIDO_SLOT: MaybeUninit<RelocatedFido> = MaybeUninit::uninit();



#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_integrated_link_only(
    gate: *const Gate<fn() -> u32>, state: *mut MaybeUninit<RelocatedState>,
    fido: *mut MaybeUninit<RelocatedFido>, clock: *const RefCell<RelocatedClock>,
    msc: *const efr32mg24_hal::pac::MscS, cmu: *const efr32mg24_hal::pac::CmuS,
    uart: *const manekey_mg24::composite_tz_owner::SecureUartBinding,
) -> ! {
    let Some((platform, registers)) = (unsafe { manekey_mg24::storage_access::TzPlatform::try_new_relocated() }) else { super::stop() };
    unsafe { run_relocated_link_only(gate, state, fido, clock, msc, cmu, uart, platform, registers) }
}





#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_relocated_attributed_link_only(
    gate: *const Gate<fn() -> u32>, state: *mut MaybeUninit<RelocatedState>,
    fido: *mut MaybeUninit<RelocatedFido>,
    msc: *const efr32mg24_hal::pac::MscS, cmu: *const efr32mg24_hal::pac::CmuS,
) -> ! {
    let Some((platform, registers, clock)) = (unsafe { prepare_relocated_link_only() }) else { super::stop() };
    if unsafe { manekey_mg24::composite_uart_init::manekey_mg24_composite_start() } != 0 { super::stop() }
    let io = unsafe { manekey_mg24::composite_uart_pump::hardware::Usart0::new() };
    let mut uart = core::pin::pin!(manekey_mg24::composite_tz_uart::SecureUart::new(
        io, manekey_mg24::composite_uart_init::started_clock_matches,
        || manekey_mg24::composite_tz_presence::sample_shared(clock),
    ));
    let uart_binding = unsafe { uart.as_mut().binding() };
    unsafe { run_relocated_link_only(gate, state, fido, clock, msc, cmu, &uart_binding, platform, registers) }
}



#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
unsafe fn prepare_relocated_link_only() -> Option<(
    manekey_mg24::storage_access::TzPlatform,
    manekey_mg24::storage_access::TzRegisters,
    &'static RefCell<RelocatedClock>,
)> {
    // BurtcProtectedSource checks DWT progress as well as the LF counter.
    // This only enables observation; debug ownership and timing are unqualified.
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.DCB.enable_trace();
    core.DWT.enable_cycle_counter();
    if unsafe { manekey_mg24_tz_secure_clock_boot_candidate() } != 0 { return None }
    let (platform, mut registers) = unsafe { manekey_mg24::storage_access::TzPlatform::try_new_relocated() }?;
    // The first protected clock sample reads NS-attributed CMU. Configure the
    // relocated SAU/PPU and verify the old media is blank before that access,
    // while NS and radio remain stopped. Neither static order nor readback
    // qualifies DMA/debug exclusion or recovery.
    let layout = unsafe { composite_boot::prepare_relocated_layout_candidate(
        &mut registers, |address| Ok(core::ptr::read_volatile(address as *const u32)),
        core::ptr::addr_of!(__ManeKeyNsReset) as u32,
        core::ptr::addr_of!(__ManeKeyNsException) as u32,
    ) };
    layout?;
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(BURTC_CLOCK) };
    let clock = unsafe { manekey_mg24::secure_counter_candidate::initialize_attributed_shared_burtc_candidate(&mut registers, slot, 100_000) }?;
    Some((platform, registers, clock))
}








































#[cfg(all(feature = "composite-tz-burtc-clock-offline", feature = "shared-entropy-owner"))]
unsafe fn run_relocated_link_only(
    gate: *const Gate<fn() -> u32>, state: *mut MaybeUninit<RelocatedState>,
    fido: *mut MaybeUninit<RelocatedFido>, clock: *const RefCell<RelocatedClock>,
    msc: *const efr32mg24_hal::pac::MscS, cmu: *const efr32mg24_hal::pac::CmuS,
    uart: *const manekey_mg24::composite_tz_owner::SecureUartBinding,
    platform: manekey_mg24::storage_access::TzPlatform,
    registers: manekey_mg24::storage_access::TzRegisters,
) -> ! {
    let observer = manekey::user_interface::UiPresenceObserver::new(
        manekey::presence::NoPresenceObserver, manekey_mg24::ui::led(),
    );
    let (context, apps) = match unsafe { composite_boot::initialize_tz_relocated_with_shared_clock(
        &*gate, &mut *state, &mut *fido, &*clock, core::ptr::read(msc), core::ptr::read(cmu),
        100_000, manekey_mg24::runtime_provision::ROOT_DOMAIN,
        super::BleEntropy, super::BleEntropy, super::BleEntropy, observer, fail as Failure,
        platform, registers, |address| Ok(core::ptr::read_volatile(address as *const u32)),
    ) } { Ok(pair) => pair, Err(_) => super::stop() };
    let Some(shared) = manekey::security::SharedMemoryRegion::new(
        manekey_mg24::composite_tz_mpu::NS_RAM_START, 0x2004_0000,
    ) else { super::stop() };
    let range = manekey::boundary::arm_trustzone::NonsecureMemoryRange {
        start: manekey_mg24::composite_tz_mpu::NS_RAM_START, end: 0x2004_0000,
    };
    let clock_binding = unsafe { manekey_mg24::composite_tz_presence::protected_shared_binding(&*clock) };
    unsafe { manekey_mg24::composite_tz_run::run_local_ble_candidate(
        core::pin::Pin::new_unchecked(context), apps, shared, range, &super::OWNER,
        core::ptr::read(uart), clock_binding, manekey_mg24_tz_bind_pskey,
        manekey_mg24_tz_bind_rng, manekey_mg24_tz_bind_completion,




        manekey_mg24_tz_publish,
        super::stop,
    ) }
}
