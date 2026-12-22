use super::*;
use manekey::{
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    presence::{PresenceStatus, UserPresence},
};
use manekey_platform_support::{
    composite_maintenance::{Command, ManagementFrontend, NativeRequest, Shared},
    maintenance_polling_usb::UsbHandler,
};

static REQUESTS: Shared = Shared::new();
#[cfg(feature = "card-piv")]
const OWNER: u16 = 1;
#[cfg(feature = "card-openpgp")]
const OWNER: u16 = 2;

pub(super) struct SetupFrontend;

impl ManagementFrontend for SetupFrontend {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        operation == (OWNER << 8 | 1) && (&REQUESTS).enqueue(operation, data)
    }

    fn cancel(&self) {
        REQUESTS.cancel();
    }

    fn status(&self, owner: u16) -> Option<Status> {
        if owner != OWNER {
            return None;
        }
        (&REQUESTS).status(owner)
    }
}

pub(super) const fn handler() -> UsbHandler<SetupFrontend> {
    UsbHandler::new(SetupFrontend)
}

struct Confirmed;

impl VerificationProvider for Confirmed {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }

    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }

    fn cancel(&mut self) {}
}

pub(super) fn run(
    mut usb: UsbDevice<'_, Bus>,
    handler: &mut UsbHandler<SetupFrontend>,
    mut presence: impl UserPresence,
    media: MediaFlash,
    binding: Binding<BANK, OBJECTS>,
    entropy: HmacDrbgEntropy<Source>,
) -> ! {
    let mut pending: Option<NativeRequest> = None;
    let mut entropy = Some(entropy);
    let mut was_configured = false;
    loop {
        usb.poll(&mut [handler]);
        let configured = usb.state() == UsbDeviceState::Configured;
        if was_configured && !configured {
            handler.disconnect();
        }
        was_configured = configured;
        if let Some(request) = pending.take() {
            if !REQUESTS.is_live(request.owner, request.ticket) {
                presence.cancel();
                continue;
            }
            match presence.poll() {
                PresenceStatus::Pending => pending = Some(request),
                PresenceStatus::TimedOut => {
                    presence.cancel();
                    REQUESTS.complete(request.owner, request.ticket, Status::Denied);
                }
                PresenceStatus::Confirmed => {
                    presence.cancel();


                    let result = REQUESTS.commit_if_live(request.owner, request.ticket, || {
                        entropy.take().is_some_and(|source| {
                            initialize(&request.command, media.clone(), binding, source)
                        })
                    });
                    match result {
                        Some(true) => {
                            REQUESTS.seal_after_success(request.owner, request.ticket);
                        }
                        Some(false) => {
                            REQUESTS.complete(request.owner, request.ticket, Status::Failed);
                        }
                        None => {}
                    }
                }
            }
        } else if let Some(request) = REQUESTS.take() {
            if request.owner != PROFILE.owner || presence.is_present() || entropy.is_none() {
                REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            } else {
                presence.begin_wait();
                pending = Some(request);
            }
        }
    }
}

#[inline(never)]
fn initialize(
    command: &Command,
    media: MediaFlash,
    binding: Binding<BANK, OBJECTS>,
    entropy: HmacDrbgEntropy<Source>,
) -> bool {
    let Command::Initialize { bytes, length } = command else {
        return false;
    };
    let session = AuthorizationSession::new(PROFILE.owner, 1);
    let Ok(scope) = session.begin(Operation::Write, None) else {
        return false;
    };
    let now = Clock.now_ms();
    let mut flow = VerificationFlow::new(Confirmed);
    let Ok(Some(grant)) = flow
        .begin(scope, now, 1000)
        .and_then(|_| flow.poll(scope, now))
    else {
        return false;
    };
    #[cfg(feature = "card-piv")]
    {
        *length == 48
            && applications::initialize_blank_piv(
                media,
                binding,
                entropy,
                Clock,
                manekey::crypto_service::rsa::NoRsa,
                bytes[..8].try_into().unwrap(),
                bytes[8..16].try_into().unwrap(),
                bytes[16..48].try_into().unwrap(),
                &session,
                grant,
                now,
            )
            .is_ok()
    }
    #[cfg(feature = "card-openpgp")]
    {
        let split = 2 + usize::from(bytes[0]);
        split + usize::from(bytes[1]) == *length
            && *length <= bytes.len()
            && applications::initialize_blank_openpgp_ecc(
                media,
                binding,
                entropy,
                &bytes[2..split],
                &bytes[split..*length],
                &session,
                grant,
                now,
            )
            .is_ok()
    }
}
