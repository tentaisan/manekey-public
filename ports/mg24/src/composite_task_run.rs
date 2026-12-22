
use core::{ffi::c_void, pin::Pin};
use manekey::{
    boundary::apdu_mailbox::{ApduContext, Worker},
    crypto_service::entropy::EntropySource,
    frontend::apdu::ApduHandler,
    presence::{PresenceObserver, UserPresence},
};
use manekey_platform_support::object_media::Flash;

type WorkerTurn = unsafe extern "C" fn(*mut c_void) -> u32;
type Scheduler = unsafe extern "C" fn(*mut c_void, WorkerTurn, *mut c_void) -> u32;

fn no_direct_notification(_: u8, _: u16, _: &[u8]) -> Result<bool, u32> {
    Err(0x21)
}

#[cfg(target_arch = "arm")]
fn running_privileged_task() -> bool {
    unsafe extern "C" {
        fn osKernelGetState() -> i32;
        fn osThreadGetId() -> *mut c_void;
    }
    let ipsr: u32;
    let control: u32;
    unsafe {
        core::arch::asm!("mrs {}, IPSR", out(reg) ipsr, options(nomem, nostack));
        core::arch::asm!("mrs {}, CONTROL", out(reg) control, options(nomem, nostack));
        ipsr == 0 && control & 3 == 2 && osKernelGetState() == 2 && !osThreadGetId().is_null()
    }
}

#[cfg(not(target_arch = "arm"))]
fn running_privileged_task() -> bool {
    false
}















#[allow(clippy::too_many_arguments)]
pub unsafe fn run<F, P, E, O, A, C, I>(
    context: Pin<&mut crate::persistent_runtime::Context<F, P, E, O>>,
    apps: Worker<A, C, { crate::composite_uart::BOUNDARY_APDU_REQUEST_BYTES }, { crate::composite_uart::BOUNDARY_APDU_RESPONSE_BYTES }>,
    channels: &'static crate::composite_task_owner::Channels,
    mailbox_clock: fn() -> u32,
    mailbox_timeout: u32,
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
    scheduler: Scheduler,
    stop: fn() -> !,
) -> !
where
    F: Flash + Clone,
    P: UserPresence,
    E: EntropySource,
    O: PresenceObserver,
    A: ApduHandler<C>,
    C: ApduContext,
    I: crate::composite_uart_pump::Io
        + crate::composite_drain::DrainIo<Error = <I as crate::composite_uart_pump::Io>::Error>,
{
    if !running_privileged_task() {
        stop()
    }
    let bound = match unsafe { context.parts().bind() } {
        Ok(bound) => bound,
        Err(_) => stop(),
    };
    let split = match channels.split(&mut *bound.dispatcher, apps, mailbox_clock, mailbox_timeout) {
        Ok(split) => split,
        Err(_) => stop(),
    };
    let crate::composite_task_owner::Split {
        fido,
        apdu,
        reservation,
        mut owner,
    } = split;
    let session = crate::composite_uart::BackendSession::<_, _, 514>::with_backend(
        fido,
        reservation,
        apdu,
        hid_request,
        hid_response,
        ccid_request,
        ccid_response,
        report_clock_ms,
    );
    let runtime = match unsafe {
        crate::composite_direct::BackendRuntime::new(
            session, io, now, minimum, heartbeat, idle_ticks,
        )
    } {
        Ok(runtime) => runtime,
        Err(_) => stop(),
    };
    let mut frontend = crate::composite_sdk_ffi::BackendOwner::new(
        runtime,
        clock,
        report_clock_ms,
        clock_valid,
        no_direct_notification,
    );
    let mut table = unsafe { frontend.rtos_table() };
    let (turn, worker) = unsafe { owner.callback_parts() };
    let _ = unsafe { scheduler(core::ptr::from_mut(&mut table).cast(), turn, worker) };
    stop()
}
