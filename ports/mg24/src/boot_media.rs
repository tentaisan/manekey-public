

use crate::{
    flash_media::{Flash, State},
    persistent_runtime::Context,
    runtime_msc::Guarded,
    storage_access::Platform,
    storage_epoch::{Gate, PausedPlatform},
};
use core::{cell::RefCell, mem::MaybeUninit};
use efr32mg24_hal::pac;
use manekey::{
    application::ObjectError,
    crypto_service::entropy::EntropySource,
    presence::{PresenceObserver, UserPresence},
};

pub type Controller<'a, T> = Guarded<PausedPlatform<'a, T>, true>;
pub type MediumState<'a, T> = RefCell<State<(), Controller<'a, T>>>;
pub type Medium<'a, T> = Flash<'a, (), Controller<'a, T>>;
pub type Runtime<'a, T, P, E, O> = Context<Medium<'a, T>, P, E, O>;
pub type PlatformState<A> = RefCell<State<(), Guarded<A, true>>>;
pub type PlatformRuntime<'a, A, P, E, O> = Context<Flash<'a, (), Guarded<A, true>>, P, E, O>;

#[derive(Debug)]
pub struct Failure {
    pub error: ObjectError,


    pub controller_initialized: bool,
}











#[inline(never)]
pub unsafe fn initialize<
    'a,
    T: Fn() -> u32,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<MediumState<'a, T>>,
    context_slot: &'a mut MaybeUninit<Runtime<'a, T, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    entropy: E,
    observer: O,
) -> Result<&'a mut Runtime<'a, T, P, E, O>, Failure> {
    unsafe {
        initialize_with_platform(
            gate,
            state_slot,
            context_slot,
            msc,
            cmu,
            polls,
            root_domain,
            presence,
            entropy,
            observer,
            PausedPlatform::new(gate),
        )
    }
}












#[inline(never)]
pub unsafe fn initialize_with_platform<
    'a,
    T: Fn() -> u32,
    A: Platform,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
>(
    gate: &'a Gate<T>,
    state_slot: &'a mut MaybeUninit<PlatformState<A>>,
    context_slot: &'a mut MaybeUninit<PlatformRuntime<'a, A, P, E, O>>,
    msc: pac::MscS,
    cmu: pac::CmuS,
    polls: u32,
    root_domain: [u8; 8],
    presence: P,
    entropy: E,
    observer: O,
    platform: A,
) -> Result<&'a mut PlatformRuntime<'a, A, P, E, O>, Failure> {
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
            let controller = Guarded::from_peripheral(msc, polls, platform);
            let state = state_slot.write(RefCell::new(State::with_controller((), controller)));
            controller_initialized = true;
            Context::initialize(
                context_slot,
                Flash::new(state),
                root_domain,
                presence,
                entropy,
                observer,
            )
        })
    };
    match result {
        Ok(Ok(context)) => Ok(context),
        Ok(Err(error)) => Err(Failure {
            error,
            controller_initialized: true,
        }),
        Err(_) => Err(Failure {
            error: ObjectError::Denied,
            controller_initialized,
        }),
    }
}
