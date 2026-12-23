
use super::{CardHandler, Dispatcher};
use manekey::{
    application::ObjectError,
    authorization::{
        AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
        VerificationStatus, request_queue::Status,
    },
    presence::{
        PresenceCondition, PresenceEvent, PresenceObserver, PresenceReason, PresenceStatus,
        PresenceUiHint, UserPresence,
    },
};
use manekey_platform_support::composite_maintenance::{self, Command, NativeRequest};
use static_cell::StaticCell;

static NATIVE: composite_maintenance::Shared = composite_maintenance::Shared::new();
static HANDLER: StaticCell<
    composite_maintenance::UsbHandler<&'static composite_maintenance::Shared>,
> = StaticCell::new();
// Only the non-reentrant privileged SVC handler accesses this state.
static mut PENDING: Option<Pending> = None;

struct Pending {
    request: NativeRequest,
    started: u64,
}

pub fn handler() -> &'static mut dyn embassy_usb::Handler {
    HANDLER.init(composite_maintenance::UsbHandler::new(&NATIVE))
}

pub fn busy() -> bool {
    NATIVE.is_busy() || unsafe { (*core::ptr::addr_of!(PENDING)).is_some() }
}

struct Approved;
impl VerificationProvider for Approved {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }
    fn cancel(&mut self) {}
}

fn execute(
    apps: &mut manekey_rp::platform::rp::composite::Applications,
    request: &NativeRequest,
) -> Result<(), ObjectError> {
    let session = AuthorizationSession::new(request.owner, 1);
    let scope = session
        .begin(
            if matches!(request.command, Command::Reset) {
                Operation::Reset
            } else {
                Operation::Write
            },
            None,
        )
        .map_err(|_| ObjectError::Denied)?;
    let time = embassy_time::Instant::now().as_millis();
    let mut flow = VerificationFlow::new(Approved);
    flow.begin(scope, time, 1000)
        .map_err(|_| ObjectError::Denied)?;
    let grant = flow
        .poll(scope, time)
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    manekey_platform_support::composite::native::execute_mixed(apps, request, &session, grant, time)
}


pub fn pump(dispatcher: &mut Dispatcher, cards: &mut CardHandler) {
    {
        let pending = unsafe { &mut *core::ptr::addr_of_mut!(PENDING) };
        if pending.is_none() {
            if let Some(request) = NATIVE.take() {
                let available = !dispatcher.is_busy()
                    && !manekey::frontend::apdu::ApduHandler::owns_pending(cards, &());
                let condition = if matches!(request.command, Command::Reset) {
                    PresenceCondition::HoldMillis(5000)
                } else {
                    PresenceCondition::Touch
                };
                let supported = available
                    && dispatcher
                        .with_idle_presence(|presence, observer| {
                            if !presence.begin_confirmation(condition) {
                                return false;
                            }
                            observer.on_presence_event(PresenceEvent::WaitStarted {
                                reason: PresenceReason::Other,
                                ui_hint: PresenceUiHint::TouchRequired,
                            });
                            true
                        })
                        .unwrap_or(false);
                if supported {
                    *pending = Some(Pending {
                        request,
                        started: embassy_time::Instant::now().as_millis(),
                    });
                } else {
                    NATIVE.complete(request.owner, request.ticket, Status::Denied);
                }
            }
        }
        let Some(current) = pending.as_ref() else {
            return;
        };
        let live = NATIVE.is_live(current.request.owner, current.request.ticket);
        let expired = embassy_time::Instant::now()
            .as_millis()
            .wrapping_sub(current.started)
            >= 60_000;
        let confirmed = live
            && !expired
            && dispatcher
                .with_idle_presence(|presence, _| presence.poll() == PresenceStatus::Confirmed)
                .unwrap_or(false);
        if !live || expired || confirmed {
            let status = if confirmed {
                match NATIVE.commit_if_live(current.request.owner, current.request.ticket, || {
                    cards
                        .with_idle_context(|apps| execute(apps, &current.request))
                        .unwrap_or(Err(ObjectError::Denied))
                }) {
                    Some(Ok(())) => Status::Success,
                    None | Some(Err(ObjectError::Denied)) => Status::Denied,
                    Some(Err(_)) => Status::Failed,
                }
            } else {
                Status::Denied
            };
            let _ = dispatcher.with_idle_presence(|presence, observer| {
                presence.cancel();
                observer.on_presence_event(if confirmed {
                    PresenceEvent::Confirmed {
                        reason: PresenceReason::Other,
                        ui_hint: PresenceUiHint::TouchConfirmed,
                    }
                } else {
                    PresenceEvent::Cancelled {
                        reason: PresenceReason::Other,
                        ui_hint: PresenceUiHint::Attention,
                    }
                });
            });
            let completed = pending.take().unwrap();
            NATIVE.complete(completed.request.owner, completed.request.ticket, status);
        }
    }
}
