
use core::{ffi::c_void, pin::Pin};
use manekey::{
    authorization::AuthorizationClock,
    crypto_service::entropy::EntropySource,
    ctaphid::trusted::TrustedBackend,
    frontend::apdu::ApduHandler,
    presence::{PresenceObserver, UserPresence},
    security::{SharedMemoryRegion, trusted_status},
};
use manekey_platform_support::object_media::Flash;

use crate::{
    composite_tz_owner::SecureOwner, persistent_ctap::Dispatcher, persistent_runtime::Context,
};

type Entry = unsafe extern "C" fn(*const c_void, u32) -> u32;
type Clock = unsafe extern "C" fn(*const c_void) -> u64;
type Receipt = unsafe extern "C" fn(*const c_void, u32, u32, u32, u32) -> u32;
pub type Publish = unsafe extern "C" fn(*const c_void, Entry, Entry, Entry, Entry, Entry, Entry, Clock, Receipt) -> !;












#[cfg(feature = "shared-entropy-owner")]
pub unsafe fn run_local_ble_candidate<F, P, E, O, H, S>(
    context: Pin<&mut Context<F, P, E, O>>,
    apps: H,
    shared: SharedMemoryRegion,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
    random: &crate::random_owner::RandomOwner<S>,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    clock_binding: crate::composite_tz_owner::SecureClockBinding,
    bind_pskey: unsafe extern "C" fn(*const c_void, Entry) -> i32,
    bind_rng: unsafe extern "C" fn(*const c_void, Entry) -> i32,
    bind_completion: unsafe extern "C" fn(*const c_void, Entry) -> i32,




    publish: Publish,
    stop: fn() -> !,
) -> !
where
    F: Flash + Clone,
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    H: ApduHandler<()>,
    S: EntropySource,
{

    let mut bound = match unsafe { context.parts().bind() } {
        Ok(value) => value,
        Err(_) => stop(),
    };

    let (dispatcher, pskeys) = bound.dispatcher_and_pskeys();



































    let mut pskey_gateway = core::pin::pin!(crate::tz_pskey_request::BoundGateway {
        binding: pskeys,
        staging: crate::tz_pskey_request::Staging::new(),
        gate: crate::tz_pskey_request::EnumerationGate::new(),
        range,
    });



























































    let rng_gateway = core::pin::pin!(crate::tz_rng_request::Gateway { owner: random, range });
    let owner = SecureOwner::new(shared, dispatcher, apps, ());
    if unsafe { owner.bind_uart(uart_binding) }.is_err()
        || unsafe { owner.bind_clock(clock_binding) }.is_err()
    {
        stop();
    }
    let pskey_ptr = unsafe { pskey_gateway.as_mut().get_unchecked_mut() } as *mut _ as *const c_void;
    let rng_ptr = core::ptr::from_ref(rng_gateway.as_ref().get_ref()).cast();

    let pskey_entry = crate::tz_pskey_request::bound_gateway_entry::<crate::persistent_runtime::Snapshot<F>>;


    if unsafe { bind_pskey(pskey_ptr, pskey_entry) } != 1
        || unsafe { bind_rng(rng_ptr, crate::tz_rng_request::gateway_entry::<S>) } != 1
        || unsafe { bind_completion(core::ptr::from_ref(&owner).cast(), crate::storage_observation::tz_completion_candidate) } != 1
    {
        stop();
    }
    unsafe {
        publish(
            core::ptr::from_ref(&owner).cast(),
            ctap::<&mut Dispatcher<F, P, E, O>, H>,
            apdu::<&mut Dispatcher<F, P, E, O>, H>,
            event::<&mut Dispatcher<F, P, E, O>, H>,
            pump::<&mut Dispatcher<F, P, E, O>, H>,
            notify::<&mut Dispatcher<F, P, E, O>, H>,
            uart::<&mut Dispatcher<F, P, E, O>, H>,
            clock::<&mut Dispatcher<F, P, E, O>, H>,
            receipt::<&mut Dispatcher<F, P, E, O>, H>,
        )
    }
}

pub use crate::storage_access::SecureStoragePlatform;









pub unsafe trait SecurePresence: UserPresence {}









pub unsafe trait SecureAuthorizationClock: AuthorizationClock {}

unsafe extern "C" {

    pub fn manekey_mg24_tz_publish(
        owner: *const c_void,
        ctap: Entry,
        apdu: Entry,
        event: Entry,
        pump: Entry,
        notify: Entry,
        uart: Entry,
        clock: Clock,
        receipt: Receipt,
    ) -> !;
}

unsafe extern "C" fn clock<T: TrustedBackend, H: ApduHandler<()>>(owner: *const c_void) -> u64 {
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else { return u64::MAX; };
    unsafe { owner.clock_millis() }
}

unsafe extern "C" fn uart<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    command: u32,
) -> u32 {
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return crate::composite_tz_owner::UART_FAULT;
    };
    unsafe { owner.uart_operation(command) }
}

unsafe extern "C" fn notify<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    descriptor: u32,
) -> u32 {
    use crate::composite_tz_owner::EventOwnerError;
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    match unsafe { owner.notify_ns(descriptor) } {
        Ok(true) => trusted_status::OK,
        Ok(false) => trusted_status::PROCESSING,
        Err(EventOwnerError::Busy) => trusted_status::BUSY,
        Err(EventOwnerError::InvalidDestination) => trusted_status::INVALID_DESCRIPTOR,
        Err(_) => trusted_status::INVALID_RESPONSE,
    }
}

unsafe extern "C" fn pump<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    reserved: u32,
) -> u32 {
    use crate::composite_tz_owner::{EventOwnerError, EventPump};
    if reserved != 0 {
        return trusted_status::INVALID_DESCRIPTOR;
    }
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    match unsafe { owner.pump_ble() } {
        Ok(EventPump::Idle | EventPump::Pending) => trusted_status::PROCESSING,
        Ok(EventPump::Progress) => trusted_status::OK,
        Err(EventOwnerError::Busy) => trusted_status::BUSY,
        Err(_) => trusted_status::INVALID_RESPONSE,
    }
}

unsafe extern "C" fn ctap<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    descriptor: u32,
) -> u32 {
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    unsafe { owner.ctap(descriptor) }
}

unsafe extern "C" fn apdu<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    descriptor: u32,
) -> u32 {
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    unsafe { owner.apdu(descriptor) }
}

unsafe extern "C" fn event<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    destination: u32,
) -> u32 {
    use crate::composite_tz_owner::EventOwnerError;
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    match unsafe {
        owner.event_deliver_ns(destination, crate::composite_tz_owner::EVENT_OUTPUT_BYTES)
    } {
        Ok(true) => trusted_status::OK,
        Ok(false) => trusted_status::PROCESSING,
        Err(EventOwnerError::Busy) => trusted_status::BUSY,
        Err(EventOwnerError::InvalidDestination) => trusted_status::INVALID_DESCRIPTOR,
        Err(EventOwnerError::Event(crate::composite_tz_event::Error::Busy)) => trusted_status::BUSY,
        Err(EventOwnerError::Event(_)) => trusted_status::INVALID_RESPONSE,
    }
}

unsafe extern "C" fn receipt<T: TrustedBackend, H: ApduHandler<()>>(
    owner: *const c_void,
    generation: u32,
    low: u32,
    high: u32,
    result: u32,
) -> u32 {
    use crate::composite_tz_owner::{EventDisposition, EventOwnerError};
    let Some(owner) = (unsafe { owner.cast::<SecureOwner<T, H, ()>>().as_ref() }) else {
        return trusted_status::BUSY;
    };
    let disposition = match result {
        0 => EventDisposition::Accepted,
        1 => EventDisposition::Rejected,
        2 => EventDisposition::Handled,
        _ => return trusted_status::INVALID_DESCRIPTOR,
    };
    let ticket = crate::composite_tz_event::Ticket::from_words(generation, low, high);
    match owner.event_acknowledge(ticket, disposition) {
        Ok(()) => trusted_status::OK,
        Err(
            EventOwnerError::Busy | EventOwnerError::Event(crate::composite_tz_event::Error::Busy),
        ) => trusted_status::BUSY,
        Err(_) => trusted_status::INVALID_RESPONSE,
    }
}













pub unsafe fn run<F, P, E, O, H>(
    context: Pin<&mut Context<F, P, E, O>>,
    apps: H,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    clock_binding: crate::composite_tz_owner::SecureClockBinding,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    F: Flash + Clone,
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    H: ApduHandler<()>,
{
    unsafe { run_with_start(context, apps, shared, ble, uart_binding, clock_binding, || true, publish, stop) }
}







unsafe fn run_with_start<F, P, E, O, H, S>(
    context: Pin<&mut Context<F, P, E, O>>,
    apps: H,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    clock_binding: crate::composite_tz_owner::SecureClockBinding,
    start: S,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    F: Flash + Clone,
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    H: ApduHandler<()>,
    S: FnOnce() -> bool,
{
    let bound = match unsafe { context.parts().bind() } {
        Ok(value) => value,
        Err(_) => stop(),
    };
    if !start() { stop(); }
    let owner = SecureOwner::new(shared, &mut *bound.dispatcher, apps, ());
    if unsafe { owner.bind_ble(ble) }.is_err() || unsafe { owner.bind_uart(uart_binding) }.is_err()
        || unsafe { owner.bind_clock(clock_binding) }.is_err() {
        stop();
    }
    unsafe {
        publish(
            core::ptr::from_ref(&owner).cast(),
            ctap::<&mut Dispatcher<F, P, E, O>, H>,
            apdu::<&mut Dispatcher<F, P, E, O>, H>,
            event::<&mut Dispatcher<F, P, E, O>, H>,
            pump::<&mut Dispatcher<F, P, E, O>, H>,
            notify::<&mut Dispatcher<F, P, E, O>, H>,
            uart::<&mut Dispatcher<F, P, E, O>, H>,
            clock::<&mut Dispatcher<F, P, E, O>, H>,
            receipt::<&mut Dispatcher<F, P, E, O>, H>,
        )
    }
}






pub unsafe fn run_existing<'a, A, P, E, O, C>(
    context: Pin<&mut crate::composite_boot::Fido<'a, A, P, E, O>>,
    apps: crate::composite_boot::Apps<'a, A, E, C>,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    clock_binding: crate::composite_tz_owner::SecureClockBinding,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    A: SecureStoragePlatform,
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: SecureAuthorizationClock,
{
    unsafe { run(context, apps, shared, ble, uart_binding, clock_binding, publish, stop) }
}






pub unsafe fn run_tz_existing<'a, A, R, F, P, E, O, C>(
    context: Pin<&mut crate::composite_boot::TzFido<'a, A, R, F, P, E, O>>,
    apps: crate::composite_boot::TzApps<'a, A, R, F, E, C>,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    clock_binding: crate::composite_tz_owner::SecureClockBinding,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    A: SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: SecureAuthorizationClock,
{
    unsafe { run(context, apps, shared, ble, uart_binding, clock_binding, publish, stop) }
}








pub unsafe fn run_tz_existing_with_clock<'a, A, R, F, P, E, O, C>(
    context: Pin<&mut crate::composite_boot::TzFido<'a, A, R, F, P, E, O>>,
    apps: crate::composite_boot::TzApps<'a, A, R, F, E, C>,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    A: SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: SecureAuthorizationClock,
{
    let Some(clock) = (unsafe { crate::composite_tz_clock::SecureClock::new() }) else {
        stop();
    };
    let mut clock = core::pin::pin!(clock);
    let binding = unsafe { clock.as_mut().binding() };
    unsafe { run_tz_existing(context, apps, shared, ble, uart_binding, binding, publish, stop) }
}













pub unsafe fn run_tz_existing_scoped<'a, A, R, F, P, E, O, C, RC, T, Done>(
    context: Pin<&mut crate::composite_boot::TzFido<'a, A, R, F, P, E, O>>,
    apps: crate::composite_boot::TzApps<'a, A, R, F, E, C>,
    shared: SharedMemoryRegion,
    executor: &crate::sdk_storage::Executor<'_, RC, T, Done>,
    ble_adapter: *mut c_void,
    ble_runtime: *mut c_void,
    generation: u32,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    shared_clock: &'a core::cell::RefCell<crate::composite_tz_clock::SecureClock>,
    start_ble: unsafe extern "C" fn(*mut c_void) -> u32,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    A: SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: SecureAuthorizationClock,
    RC: crate::radio_pause::Control,
    T: Fn() -> u32,
    Done: FnMut() -> bool,
{
    unsafe {
        executor.with_callback(|execute, owner| {
            let Some(ble) = crate::composite_tz_owner::SecureBleBinding::scoped(
                ble_adapter, ble_runtime, execute, owner, generation,
            ) else { stop() };
            let clock_binding = crate::composite_tz_clock::SecureClock::shared_binding(shared_clock);
            run_with_start(context, apps, shared, ble, uart_binding, clock_binding,
                || start_ble(ble_runtime) == 0, publish, stop)
        })
    }
}












pub unsafe fn run_existing_with_clock<'a, A, P, E, O, C>(
    context: Pin<&mut crate::composite_boot::Fido<'a, A, P, E, O>>,
    apps: crate::composite_boot::Apps<'a, A, E, C>,
    shared: SharedMemoryRegion,
    ble: crate::composite_tz_owner::SecureBleBinding,
    uart_binding: crate::composite_tz_owner::SecureUartBinding,
    publish: Publish,
    stop: fn() -> !,
) -> !
where
    A: SecureStoragePlatform,
    P: SecurePresence,
    E: EntropySource,
    O: PresenceObserver,
    C: SecureAuthorizationClock,
{
    let Some(clock) = (unsafe { crate::composite_tz_clock::SecureClock::new() }) else {
        stop();
    };
    let mut clock = core::pin::pin!(clock);
    let binding = unsafe { clock.as_mut().binding() };
    unsafe { run_existing(context, apps, shared, ble, uart_binding, binding, publish, stop) }
}
