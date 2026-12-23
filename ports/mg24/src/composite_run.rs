

use core::{ffi::c_void, pin::Pin, sync::atomic::AtomicBool};
use manekey::{
    authorization::AuthorizationClock,
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
    presence::{PresenceObserver, UserPresence},
};
use manekey_platform_support::object_media::Flash;













#[allow(clippy::too_many_arguments)]
pub unsafe fn run<F, A, P, E, O, C, R, I>(
    context: Pin<&mut crate::persistent_runtime::Context<F, P, E, O>>,
    apps: crate::composite_existing::Existing<A, E, C, R>,
    reservation: &AtomicBool,
    hid_request: &mut [u8],
    hid_response: &mut [u8],
    ccid_request: &mut [u8],
    ccid_response: &mut [u8],
    io: I,
    now: u64,
    minimum: u64,
    heartbeat: u64,
    idle_ticks: u64,
    clock: fn() -> u64,
    report_clock_ms: fn() -> u64,
    clock_valid: fn() -> bool,
    notify: fn(u8, u16, &[u8]) -> Result<bool, u32>,
    sdk: unsafe extern "C" fn(*mut c_void) -> u32,
    stop: fn() -> !,
) -> !
where
    F: Flash + Clone,
    A: Flash + Clone,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
    C: AuthorizationClock,
    R: RsaPrivateOperations,
    I: crate::composite_uart_pump::Io
        + crate::composite_drain::DrainIo<Error = <I as crate::composite_uart_pump::Io>::Error>,
{
    let bound = match unsafe { context.parts().bind() } {
        Ok(bound) => bound,
        Err(_) => stop(),
    };
    let session = crate::composite_uart::Session::new(
        &mut *bound.dispatcher, reservation, apps, hid_request, hid_response,
        ccid_request, ccid_response, report_clock_ms,
    );
    let runtime = match unsafe {
        crate::composite_direct::Runtime::new(session, io, now, minimum, heartbeat, idle_ticks)
    } {
        Ok(runtime) => runtime,
        Err(_) => stop(),
    };
    let mut direct = crate::composite_sdk_ffi::Direct::new(runtime, clock, report_clock_ms, clock_valid, notify);
    let mut table = unsafe { direct.table() };
    let _ = unsafe { sdk(core::ptr::from_mut(&mut table).cast()) };
    stop()
}
