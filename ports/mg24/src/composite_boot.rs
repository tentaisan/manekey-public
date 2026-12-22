
use crate::{
    boot_media::Failure,
    composite_existing,
    composite_flash::{Candidate, Legacy},
    flash_media::{Flash, State},
    persistent_runtime::Context,
    runtime_msc::CompositeGuarded,
    storage_access::Platform,
    storage_epoch::Gate,
};
use core::{cell::RefCell, mem::MaybeUninit};
use efr32mg24_hal::pac;
use manekey::{
    application::ObjectError,
    authorization::AuthorizationClock,
    crypto_service::entropy::EntropySource,
    presence::{PresenceObserver, UserPresence},
};

pub type StateSlot<A> = RefCell<State<(), CompositeGuarded<A>>>;
pub type Raw<'a, A> = Flash<'a, (), CompositeGuarded<A>>;
pub type Fido<'a, A, P, E, O> = Context<Legacy<Raw<'a, A>>, P, E, O>;
pub type Apps<'a, A, E, C, R = manekey::crypto_service::rsa::NoRsa> =
    composite_existing::Existing<Candidate<Raw<'a, A>>, E, C, R>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzStateSlot<A, R, F> = RefCell<State<(), crate::runtime_msc::TzCompositeGuarded<A, R, F>>>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzRaw<'a, A, R, F> = Flash<'a, (), crate::runtime_msc::TzCompositeGuarded<A, R, F>>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzFido<'a, A, R, F, P, E, O> = Context<Legacy<TzRaw<'a, A, R, F>>, P, E, O>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzApps<'a, A, R, F, E, C> = composite_existing::Existing<Candidate<TzRaw<'a, A, R, F>>, E, C>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzRelocatedState<A, R, F> = RefCell<State<(), crate::runtime_msc::TzRelocatedGuarded<A, R, F>>>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzRelocatedRaw<'a, A, R, F> = Flash<'a, (), crate::runtime_msc::TzRelocatedGuarded<A, R, F>>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzRelocatedFido<'a, A, R, F, P, E, O> = Context<Legacy<TzRelocatedRaw<'a, A, R, F>>, P, E, O>;
#[cfg(feature = "composite-tz-owner-offline")]
pub type TzRelocatedApps<'a, A, R, F, E, C> = composite_existing::Existing<Candidate<TzRelocatedRaw<'a, A, R, F>>, E, C>;
#[cfg(feature = "composite-tz-secure-layout-offline")]
pub type TzHardwareClock<'a> = crate::composite_tz_presence::SharedCheckedClock<'a, crate::composite_tz_clock::SecureClock>;
#[cfg(feature = "composite-tz-secure-layout-offline")]
pub type TzHardwarePresence<'a> = crate::composite_tz_presence::CheckedPresence<crate::ui::TzButtonCandidate, TzHardwareClock<'a>>;
#[cfg(feature = "composite-tz-secure-layout-offline")]
pub type TzHardwareState<F> = TzStateSlot<crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F>;
#[cfg(feature = "composite-tz-secure-layout-offline")]
pub type TzHardwareFido<'a, F, E, O> = TzFido<'a, crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F, TzHardwarePresence<'a>, E, O>;
#[cfg(feature = "composite-tz-secure-layout-offline")]
pub type TzHardwareApps<'a, F, E> = TzApps<'a, crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F, E, TzHardwareClock<'a>>;
pub type MailboxApps<'a, A, E, C> = manekey::boundary::apdu_mailbox::Worker<
    composite_existing::ExistingRouter<Candidate<Raw<'a, A>>, E, C>,
    composite_existing::ExistingApplications<Candidate<Raw<'a, A>>, E, C>,
    { crate::composite_uart::BOUNDARY_APDU_REQUEST_BYTES },
    { crate::composite_uart::BOUNDARY_APDU_RESPONSE_BYTES },
>;








#[cfg(feature = "composite-tz-owner-offline")]
#[inline(never)]
pub unsafe fn initialize_tz<'a, T, A, R, F, P, E, O, C>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzStateSlot<A, R, F>>,
    fido_slot: &'a mut MaybeUninit<TzFido<'a, A, R, F, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    observer: O,
    platform: A,
    registers: R,
    fail_stop: F,
) -> Result<(&'a mut TzFido<'a, A, R, F, P, E, O>, TzApps<'a, A, R, F, E, C>), Failure>
where
    T: Fn() -> u32,
    A: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
    P: crate::composite_tz_run::SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: crate::composite_tz_run::SecureAuthorizationClock,
{
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() || polls == 0 {
        return Err(Failure { error: ObjectError::Denied, controller_initialized: false });
    }
    let mut controller_initialized = false;
    let result = unsafe {
        gate.cold(|| {

            let _ = cmu;
            let cmu_ns = &*(0x5000_8000 as *const pac::cmu_s::RegisterBlock);
            cmu_ns.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
            cortex_m::asm::dsb();
            let controller = crate::runtime_msc::TzCompositeGuarded::from_peripheral(
                msc, polls, platform, registers, fail_stop,
            );
            let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
            controller_initialized = true;
            let raw = Flash::new(state);
            let legacy = Legacy::new(raw)?;
            let candidate = Candidate::new(raw)?;
            let apps = composite_existing::open_existing(candidate, piv_entropy, pgp_entropy, clock)?;
            let fido = Context::initialize(fido_slot, legacy, root_domain, presence, fido_entropy, observer)?;
            Ok::<_, ObjectError>((fido, apps))
        })
    };
    match result {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(error)) => Err(Failure { error, controller_initialized }),
        Err(_) => Err(Failure { error: ObjectError::Denied, controller_initialized }),
    }
}










#[cfg(feature = "composite-tz-owner-offline")]
#[inline(never)]
pub unsafe fn initialize_tz_relocated<'a, T, A, R, F, P, E, O, C, L>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzRelocatedState<A, R, F>>,
    fido_slot: &'a mut MaybeUninit<TzRelocatedFido<'a, A, R, F, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    observer: O,
    platform: A,
    registers: R,
    fail_stop: F,
    read_old: L,
) -> Result<(&'a mut TzRelocatedFido<'a, A, R, F, P, E, O>, TzRelocatedApps<'a, A, R, F, E, C>), Failure>
where
    T: Fn() -> u32,
    A: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
    P: crate::composite_tz_run::SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: crate::composite_tz_run::SecureAuthorizationClock,
    L: FnMut(u32) -> Result<u32, ()>,
{
    unsafe { initialize_tz_relocated_using(gate, state_slot, fido_slot, msc, cmu, polls,
        root_domain, presence, fido_entropy, observer, platform, registers, fail_stop, read_old,
        |candidate| composite_existing::open_existing(candidate, piv_entropy, pgp_entropy, clock)) }
}



#[cfg(feature = "composite-tz-owner-offline")]
unsafe fn initialize_tz_relocated_using<'a, T, A, R, F, P, E, O, L, X>(
    gate: &'a Gate<T>, state_slot: &'a mut MaybeUninit<TzRelocatedState<A, R, F>>,
    fido_slot: &'a mut MaybeUninit<TzRelocatedFido<'a, A, R, F, P, E, O>>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32, root_domain: [u8; 8],
    presence: P, fido_entropy: E, observer: O, platform: A, registers: R,
    fail_stop: F, read_old: L,
    open: impl FnOnce(Candidate<TzRelocatedRaw<'a, A, R, F>>) -> Result<X, ObjectError>,
) -> Result<(&'a mut TzRelocatedFido<'a, A, R, F, P, E, O>, X), Failure>
where
    T: Fn() -> u32, A: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers, F: FnMut(crate::dma_fence::Error),
    P: crate::composite_tz_run::SecurePresence, E: EntropySource,
    O: PresenceObserver, L: FnMut(u32) -> Result<u32, ()>,
{
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() || polls == 0 {
        return Err(Failure { error: ObjectError::Denied, controller_initialized: false });
    }
    let mut controller_initialized = false;
    let result = unsafe {
        gate.cold(|| {
            crate::composite_layout::legacy_media_blank(read_old).map_err(|_| ObjectError::Denied)?;
            let _ = cmu;
            let cmu_ns = &*(0x5000_8000 as *const pac::cmu_s::RegisterBlock);
            cmu_ns.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
            cortex_m::asm::dsb();
            let controller = crate::runtime_msc::TzRelocatedGuarded::from_peripheral(
                msc, polls, platform, registers, fail_stop,
            );
            let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
            controller_initialized = true;
            let raw = Flash::new(state);
            let legacy = Legacy::new(raw)?;
            let candidate = Candidate::new(raw)?;
            let apps = open(candidate)?;
            let fido = Context::initialize(fido_slot, legacy, root_domain, presence, fido_entropy, observer)?;
            Ok::<_, ObjectError>((fido, apps))
        })
    };
    match result {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(error)) => Err(Failure { error, controller_initialized }),
        Err(_) => Err(Failure { error: ObjectError::Denied, controller_initialized }),
    }
}









#[cfg(all(feature = "composite-tz-owner-offline", feature = "composite-setup-candidate"))]
pub unsafe fn initialize_tz_relocated_setup<'a, T, A, R, F, P, E, O, L>(
    gate: &'a Gate<T>, state_slot: &'a mut MaybeUninit<TzRelocatedState<A, R, F>>,
    fido_slot: &'a mut MaybeUninit<TzRelocatedFido<'a, A, R, F, P, E, O>>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32, root_domain: [u8; 8],
    presence: P, fido_entropy: E, observer: O, platform: A, registers: R,
    fail_stop: F, read_old: L,
) -> Result<(&'a mut TzRelocatedFido<'a, A, R, F, P, E, O>, Candidate<TzRelocatedRaw<'a, A, R, F>>), Failure>
where
    T: Fn() -> u32, A: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers, F: FnMut(crate::dma_fence::Error),
    P: crate::composite_tz_run::SecurePresence, E: EntropySource,
    O: PresenceObserver, L: FnMut(u32) -> Result<u32, ()>,
{
    unsafe { initialize_tz_relocated_using(gate, state_slot, fido_slot, msc, cmu, polls,
        root_domain, presence, fido_entropy, observer, platform, registers, fail_stop, read_old,
        |candidate| { crate::composite_setup::preflight(candidate.clone())?; Ok(candidate) }) }
}









#[cfg(all(feature = "composite-tz-owner-offline", feature = "composite-setup-candidate"))]
pub unsafe fn preflight_tz_relocated_ap_setup<'a, T, A, R, F, L>(
    gate: &'a Gate<T>, state_slot: &'a mut MaybeUninit<TzRelocatedState<A, R, F>>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32, root_domain: [u8; 8],
    platform: A, registers: R, fail_stop: F, read_old: L,
) -> Result<Candidate<TzRelocatedRaw<'a, A, R, F>>, Failure>
where
    T: Fn() -> u32, A: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers, F: FnMut(crate::dma_fence::Error),
    L: FnMut(u32) -> Result<u32, ()>,
{
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() || polls == 0 {
        return Err(Failure { error: ObjectError::Denied, controller_initialized: false });
    }
    let mut controller_initialized = false;
    let result = unsafe { gate.cold(|| {
        crate::composite_layout::legacy_media_blank(read_old).map_err(|_| ObjectError::Denied)?;
        let _ = cmu;
        let cmu_ns = &*(0x5000_8000 as *const pac::cmu_s::RegisterBlock);
        cmu_ns.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
        cortex_m::asm::dsb();
        let controller = crate::runtime_msc::TzRelocatedGuarded::from_peripheral(
            msc, polls, platform, registers, fail_stop,
        );
        let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
        controller_initialized = true;
        let raw = Flash::new(state);
        let legacy = Legacy::new(raw)?;
        let logical = manekey_platform_support::object_media::page_stride::PageSlots::<_, 8192, 4096>::new(legacy)?;
        drop(manekey_platform_support::object_media::load_existing_root(
            logical, crate::media_layout::logical_region(crate::media_layout::Domain::Root), root_domain,
        )?);
        let candidate = Candidate::new(raw)?;
        crate::composite_setup::preflight(candidate.clone())?;
        Ok::<_, ObjectError>(candidate)
    }) };
    match result {
        Ok(Ok(candidate)) => Ok(candidate),
        Ok(Err(error)) => Err(Failure { error, controller_initialized }),
        Err(_) => Err(Failure { error: ObjectError::Denied, controller_initialized }),
    }
}






#[cfg(all(feature = "composite-tz-secure-layout-offline", feature = "composite-tz-burtc-clock-offline"))]
pub unsafe fn prepare_relocated_layout_candidate(
    registers: &mut impl crate::dma_fence::Registers,
    read_old: impl FnMut(u32) -> Result<u32, ()>,
    reset: u32, exception: u32,
) -> Option<crate::composite_tz_mpu::ProtectionSnapshot> {
    let previous = crate::tz_interrupt::mask();
    if !crate::tz_interrupt::active() { return None; }
    unsafe { crate::dma_fence::RelocatedTzLayoutInstaller::new().install(registers, read_old).ok()?; }
    unsafe { crate::composite_tz_mpu::configure_rail_peripheral_candidate(registers)?; }
    unsafe { crate::composite_tz_mpu::configure_up_privilege_candidate(registers)?; }
    let mut irq = unsafe { crate::composite_tz_mpu::RelocatedIrqMmio::new() };
    if !unsafe { crate::composite_tz_mpu::route_relocated_radio_candidate(&mut irq) } { return None; }
    let before = unsafe { crate::composite_tz_mpu::install_relocated_lfrco_candidate(reset, exception)? };
    if !unsafe { crate::composite_tz_mpu::prepare_relocated_handoff_candidate(before, reset, exception) } {
        return None;
    }
    unsafe { crate::tz_interrupt::restore(previous) };
    Some(before)
}












#[cfg(feature = "composite-tz-secure-layout-offline")]
pub unsafe fn provision_tz_relocated_root<'a, T, F, E, L>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzRelocatedState<crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F>>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32,
    platform: crate::storage_access::TzPlatform, registers: crate::storage_access::TzRegisters,
    fail_stop: F, entropy: &mut E, mut read_old: L,
) -> Result<(), Failure>
where
    T: Fn() -> u32, F: FnMut(crate::dma_fence::Error), E: EntropySource,
    L: FnMut(u32) -> Result<u32, ()>,
{
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() || polls == 0 {
        return Err(Failure { error: ObjectError::Denied, controller_initialized: false });
    }
    let mut controller_initialized = false;
    let result = unsafe { gate.cold(|| {
        crate::composite_layout::legacy_media_blank(&mut read_old).map_err(|_| ObjectError::Denied)?;
        let _ = cmu;
        let cmu_ns = &*(0x5000_8000 as *const pac::cmu_s::RegisterBlock);
        cmu_ns.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
        cortex_m::asm::dsb();
        let controller = crate::runtime_msc::TzRelocatedGuarded::from_peripheral(
            msc, polls, platform, registers, fail_stop,
        );
        let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
        controller_initialized = true;
        crate::media_bootstrap::provision_relocated_blank_root(
            Flash::new(state), read_old, entropy, crate::runtime_provision::PROFILE,
        )
    }) };
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(Failure { error, controller_initialized }),
        Err(_) => Err(Failure { error: ObjectError::Denied, controller_initialized }),
    }
}











#[cfg(all(feature = "composite-tz-secure-layout-offline", feature = "composite-tz-burtc-clock-offline"))]
#[inline(never)]
pub unsafe fn initialize_tz_relocated_with_shared_clock<'a, T, F, E, O, C, L>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzRelocatedState<crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F>>,
    fido_slot: &'a mut MaybeUninit<TzRelocatedFido<'a, crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F,
        crate::composite_tz_presence::CheckedPresence<crate::ui::TzButtonCandidate, crate::composite_tz_presence::SharedCheckedClock<'a, C>>, E, O>>,
    shared_clock: &'a RefCell<C>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32, root_domain: [u8; 8],
    fido_entropy: E, piv_entropy: E, pgp_entropy: E, observer: O, fail_stop: F,
    platform: crate::storage_access::TzPlatform, registers: crate::storage_access::TzRegisters,
    read_old: L,
) -> Result<(&'a mut TzRelocatedFido<'a, crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F,
    crate::composite_tz_presence::CheckedPresence<crate::ui::TzButtonCandidate, crate::composite_tz_presence::SharedCheckedClock<'a, C>>, E, O>,
    TzRelocatedApps<'a, crate::storage_access::TzPlatform, crate::storage_access::TzRegisters, F, E,
        crate::composite_tz_presence::SharedCheckedClock<'a, C>>), Failure>
where
    T: Fn() -> u32, F: FnMut(crate::dma_fence::Error), E: EntropySource,
    O: PresenceObserver, C: crate::composite_tz_presence::ProtectedCheckedMillis,
    L: FnMut(u32) -> Result<u32, ()>,
{
    let button = unsafe { crate::ui::TzButtonCandidate::try_new() }
        .ok_or(Failure { error: ObjectError::Denied, controller_initialized: false })?;
    let clock = crate::composite_tz_presence::SharedCheckedClock::new(shared_clock);
    let presence = crate::composite_tz_presence::CheckedPresence::new(
        button, clock.clone(), manekey::presence::TimedPresenceConfig::low_active_button("D2 / PC2", 30, 60_000),
    );
    unsafe { initialize_tz_relocated(gate, state_slot, fido_slot, msc, cmu, polls, root_domain,
        presence, fido_entropy, piv_entropy, pgp_entropy, clock, observer, platform, registers, fail_stop, read_old) }
}










#[cfg(feature = "composite-tz-secure-layout-offline")]
#[inline(never)]
pub unsafe fn initialize_tz_hardware<'a, T, F, E, O>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzHardwareState<F>>,
    fido_slot: &'a mut MaybeUninit<TzHardwareFido<'a, F, E, O>>,
    shared_clock: &'a RefCell<crate::composite_tz_clock::SecureClock>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    observer: O,
    fail_stop: F,
) -> Result<(&'a mut TzHardwareFido<'a, F, E, O>, TzHardwareApps<'a, F, E>), Failure>
where
    T: Fn() -> u32,
    F: FnMut(crate::dma_fence::Error),
    E: EntropySource,
    O: PresenceObserver,
{
    let denied = || Failure { error: ObjectError::Denied, controller_initialized: false };
    let (platform, registers) = unsafe { crate::storage_access::TzPlatform::try_new() }.ok_or_else(denied)?;
    unsafe { initialize_tz_hardware_with_platform(
        gate, state_slot, fido_slot, shared_clock, msc, cmu, polls, root_domain,
        fido_entropy, piv_entropy, pgp_entropy, observer, fail_stop, platform, registers,
    ) }
}











#[cfg(feature = "composite-tz-secure-layout-offline")]
pub unsafe fn prepare_tz_profile_for_boot(reset: u32, exception: u32, stop: fn() -> !) -> (crate::storage_access::TzPlatform, crate::storage_access::TzRegisters) {
    if !crate::composite_tz_mpu::valid_entrypoints(reset, exception) {
        stop();
    }
    let previous_mask = crate::tz_interrupt::mask();
    if !crate::tz_interrupt::active() {
        stop();
    }
    let Some((platform, mut registers)) = (unsafe { crate::storage_access::TzPlatform::try_new_for_boot() }) else { stop() };
    if unsafe { crate::dma_fence::TzLayoutInstaller::new().install(&mut registers) }.is_err() {
        stop();
    }
    if unsafe { crate::composite_tz_mpu::configure_rail_peripheral_candidate(&mut registers) }.is_none() {
        stop();
    }
    if unsafe { crate::composite_tz_mpu::configure_up_privilege_candidate(&mut registers) }.is_none() {
        stop();
    }
    if !unsafe { crate::composite_tz_mpu::install_cpu_candidate(reset, exception) } {
        stop();
    }
    unsafe { crate::tz_interrupt::restore(previous_mask) };
    (platform, registers)
}







#[cfg(feature = "composite-tz-secure-layout-offline")]
#[inline(never)]
pub unsafe fn initialize_tz_hardware_with_platform<'a, T, F, E, O>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<TzHardwareState<F>>,
    fido_slot: &'a mut MaybeUninit<TzHardwareFido<'a, F, E, O>>,
    shared_clock: &'a RefCell<crate::composite_tz_clock::SecureClock>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    observer: O,
    fail_stop: F,
    platform: crate::storage_access::TzPlatform,
    registers: crate::storage_access::TzRegisters,
) -> Result<(&'a mut TzHardwareFido<'a, F, E, O>, TzHardwareApps<'a, F, E>), Failure>
where
    T: Fn() -> u32,
    F: FnMut(crate::dma_fence::Error),
    E: EntropySource,
    O: PresenceObserver,
{
    let denied = || Failure { error: ObjectError::Denied, controller_initialized: false };
    let button = unsafe { crate::ui::TzButtonCandidate::try_new() }.ok_or_else(denied)?;
    let clock = crate::composite_tz_presence::SharedCheckedClock::new(shared_clock);
    let presence = crate::composite_tz_presence::CheckedPresence::new(
        button, clock.clone(), manekey::presence::TimedPresenceConfig::low_active_button("D2 / PC2", 30, 60_000),
    );
    unsafe { initialize_tz(gate, state_slot, fido_slot, msc, cmu, polls, root_domain,
        presence, fido_entropy, piv_entropy, pgp_entropy, clock, observer, platform, registers, fail_stop) }
}

#[cfg(feature = "composite-tz-secure-layout-offline")]
unsafe extern "C" {
    fn manekey_mg24_tz_board_start(context: *mut core::ffi::c_void) -> u32;
    fn manekey_mg24_tz_clock_prepare() -> u32;
    fn manekey_mg24_tz_board_owner() -> *mut core::ffi::c_void;
    fn manekey_mg24_tz_ble_owner() -> *mut core::ffi::c_void;
}













#[cfg(feature = "composite-tz-secure-layout-offline")]
pub unsafe fn boot_and_run_tz_scoped<'a, T, F, E, O, RC, Done>(
    gate: &'a Gate<T>,
    state: &'a mut MaybeUninit<TzHardwareState<F>>,
    fido: &'a mut MaybeUninit<TzHardwareFido<'a, F, E, O>>,
    clock: &'a mut MaybeUninit<RefCell<crate::composite_tz_clock::SecureClock>>,
    msc: pac::MscS, cmu: pac::CmuS, polls: u32, root_domain: [u8; 8],
    fido_entropy: E, piv_entropy: E, pgp_entropy: E, observer: O, fail_stop: F,
    reset: u32, exception: u32, shared: manekey::security::SharedMemoryRegion,
    executor: &crate::sdk_storage::Executor<'_, RC, T, Done>,
    generation: u32,
    stop: fn() -> !,
) -> !
where
    T: Fn() -> u32, F: FnMut(crate::dma_fence::Error), E: EntropySource,
    O: PresenceObserver, RC: crate::radio_pause::Control, Done: FnMut() -> bool,
{
    let ble_adapter = unsafe { manekey_mg24_tz_ble_owner() };
    let ble_runtime = unsafe { manekey_mg24_tz_board_owner() };
    if ble_adapter.is_null() || ble_runtime.is_null() { stop(); }
    let (platform, registers) = unsafe { prepare_tz_profile_for_boot(reset, exception, stop) };

    if unsafe { manekey_mg24_tz_clock_prepare() } != 0 { stop(); }
    let Some(source) = (unsafe { crate::composite_tz_clock::SecureClock::new() }) else { stop() };
    let shared_clock = clock.write(RefCell::new(source));
    if unsafe { crate::composite_uart_init::manekey_mg24_composite_start() } != 0 { stop(); }
    let io = unsafe { crate::composite_uart_pump::hardware::Usart0::new() };
    let uart_clock = &*shared_clock;
    let mut uart = core::pin::pin!(crate::composite_tz_uart::SecureUart::new(
        io, crate::composite_uart_init::started_clock_matches,
        || crate::composite_tz_presence::sample_shared(uart_clock),
    ));
    let uart_binding = unsafe { uart.as_mut().binding() };
    let (fido, apps) = match unsafe { initialize_tz_hardware_with_platform(
        gate, state, fido, shared_clock, msc, cmu, polls, root_domain, fido_entropy,
        piv_entropy, pgp_entropy, observer, fail_stop, platform, registers,
    ) } { Ok(value) => value, Err(_) => stop() };
    unsafe { crate::composite_tz_run::run_tz_existing_scoped(
        core::pin::Pin::new_unchecked(fido), apps, shared, executor, ble_adapter,
        ble_runtime, generation, uart_binding, shared_clock, manekey_mg24_tz_board_start,
        crate::composite_tz_run::manekey_mg24_tz_publish, stop,
    ) }
}








#[inline(never)]
pub unsafe fn initialize_mailbox<'a, T, A, P, E, O, C>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<StateSlot<A>>,
    fido_slot: &'a mut MaybeUninit<Fido<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    observer: O,
    platform: A,
) -> Result<(&'a mut Fido<'a, A, P, E, O>, MailboxApps<'a, A, E, C>), Failure>
where
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
    C: AuthorizationClock,
{
    unsafe {
        initialize_using(
            gate, state_slot, fido_slot, msc, cmu, polls, root_domain,
            presence, fido_entropy, observer, platform, |candidate| {
                composite_existing::open_existing_worker(candidate, piv_entropy, pgp_entropy, clock)
            },
        )
    }
}











#[inline(never)]
pub unsafe fn initialize<'a, T, A, P, E, O, C>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<StateSlot<A>>,
    fido_slot: &'a mut MaybeUninit<Fido<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    observer: O,
    platform: A,
) -> Result<(&'a mut Fido<'a, A, P, E, O>, Apps<'a, A, E, C>), Failure>
where
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
    C: AuthorizationClock,
{
    unsafe {
        initialize_using(
            gate,
            state_slot,
            fido_slot,
            msc,
            cmu,
            polls,
            root_domain,
            presence,
            fido_entropy,
            observer,
            platform,
            |candidate| {
                composite_existing::open_existing(candidate, piv_entropy, pgp_entropy, clock)
            },
        )
    }
}







#[cfg(feature = "composite-rsa-candidate")]
#[inline(never)]
pub unsafe fn initialize_with_rsa<'a, T, A, P, E, O, C, R>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<StateSlot<A>>,
    fido_slot: &'a mut MaybeUninit<Fido<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    observer: O,
    platform: A,
    piv_rsa: R,
    pgp_rsa: R,
) -> Result<(&'a mut Fido<'a, A, P, E, O>, Apps<'a, A, E, C, R>), Failure>
where
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
    C: AuthorizationClock,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    unsafe {
        initialize_using(
            gate,
            state_slot,
            fido_slot,
            msc,
            cmu,
            polls,
            root_domain,
            presence,
            fido_entropy,
            observer,
            platform,
            |candidate| {
                crate::composite_rsa::open_existing(
                    candidate,
                    piv_entropy,
                    pgp_entropy,
                    clock,
                    piv_rsa,
                    pgp_rsa,
                )
            },
        )
    }
}








#[cfg(feature = "composite-setup-candidate")]
#[inline(never)]
pub unsafe fn initialize_setup<'a, T, A, P, E, O>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<StateSlot<A>>,
    fido_slot: &'a mut MaybeUninit<Fido<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    observer: O,
    platform: A,
) -> Result<(&'a mut Fido<'a, A, P, E, O>, Candidate<Raw<'a, A>>), Failure>
where
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
{
    unsafe {
        initialize_using(gate, state_slot, fido_slot, msc, cmu, polls, root_domain,
            presence, fido_entropy, observer, platform, |candidate| {
                crate::composite_setup::preflight(candidate.clone())?;
                Ok(candidate)
            })
    }
}

unsafe fn initialize_using<'a, T, A, P, E, O, X>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<StateSlot<A>>,
    fido_slot: &'a mut MaybeUninit<Fido<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    fido_entropy: E,
    observer: O,
    platform: A,
    open: impl FnOnce(Candidate<Raw<'a, A>>) -> Result<X, ObjectError>,
) -> Result<(&'a mut Fido<'a, A, P, E, O>, X), Failure>
where
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
{
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() || polls == 0 {
        return Err(Failure {
            error: ObjectError::Denied,
            controller_initialized: false,
        });
    }
    let mut controller_initialized = false;
    let result = unsafe {
        gate.cold(|| {
            cmu.clken1()
                .modify(|_, w| w.msc().set_bit().smu().set_bit());
            cortex_m::asm::dsb();
            let controller = CompositeGuarded::from_peripheral(msc, polls, platform);
            let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
            controller_initialized = true;
            let raw = Flash::new(state);
            let legacy = Legacy::new(raw)?;
            let candidate = Candidate::new(raw)?;
            let apps = open(candidate)?;
            let fido = Context::initialize(
                fido_slot,
                legacy,
                root_domain,
                presence,
                fido_entropy,
                observer,
            )?;
            Ok::<_, ObjectError>((fido, apps))
        })
    };
    match result {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(error)) => Err(Failure {
            error,
            controller_initialized,
        }),
        Err(_) => Err(Failure {
            error: ObjectError::Denied,
            controller_initialized,
        }),
    }
}
