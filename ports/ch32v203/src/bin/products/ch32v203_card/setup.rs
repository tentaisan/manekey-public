use super::*;
use embassy_time::Timer;
use manekey::{
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    presence::{PresenceStatus, UserPresence},
};
use manekey_platform_support::{
    composite_maintenance::{Command, ManagementFrontend, Shared},
    maintenance_usb::UsbHandler,
};

static REQUESTS: Shared = Shared::new();
#[cfg(feature = "card-piv")]
const OWNER: u16 = 1;
#[cfg(feature = "card-openpgp")]
const OWNER: u16 = 2;

pub struct SetupFrontend;
impl ManagementFrontend for SetupFrontend {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        operation == (OWNER << 8 | 1) && (&REQUESTS).enqueue(operation, data)
    }
    fn cancel(&self) {
        REQUESTS.cancel();
    }
    fn status(&self, owner: u16) -> Option<Status> {
        if owner == OWNER {
            (&REQUESTS).status(owner)
        } else {
            None
        }
    }
}

pub const fn handler() -> UsbHandler<SetupFrontend> {
    UsbHandler::new(SetupFrontend)
}

pub fn add_interface<'a>(
    builder: &mut embassy_usb::Builder<'a, Usb<'a>>,
    handler: &'a mut UsbHandler<SetupFrontend>,
) {
    {
        let mut function = builder.function(0xff, 0, 0);
        let mut interface = function.interface();
        let _setting = interface.alt_setting(0xff, 0, 0, None);
    }
    builder.handler(handler);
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

pub async fn run(uart: &mut Uart) -> ! {
    let mut presence = manekey_ch32v203::user_presence::selected_user_presence();
    loop {
        let Some(request) = REQUESTS.take() else {
            Timer::after_millis(5).await;
            continue;
        };
        if request.owner != PROFILE.owner || presence.is_present() {
            REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        presence.begin_wait();
        let _ = uart.blocking_write(b"CH32V203 card setup waiting for PA0\r\n");
        let mut confirmed = false;
        while REQUESTS.is_live(request.owner, request.ticket) {
            match presence.poll() {
                PresenceStatus::Pending => Timer::after_millis(5).await,
                PresenceStatus::Confirmed => {
                    confirmed = true;
                    break;
                }
                PresenceStatus::TimedOut => break,
            }
        }
        presence.cancel();
        if !confirmed {
            REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        let status = match REQUESTS.commit_if_live(request.owner, request.ticket, || {
            initialize(&request.command)
        }) {
            Some(true) => {
                REQUESTS.seal_after_success(request.owner, request.ticket);
                let _ = uart.blocking_write(b"CH32V203 card setup succeeded\r\n");
                continue;
            }
            Some(false) => Status::Failed,
            None => Status::Denied,
        };
        REQUESTS.complete(request.owner, request.ticket, status);
    }
}

#[inline(never)]
fn initialize(command: &Command) -> bool {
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
    let flash = Media::new();
    let layout = binding(PROFILE);
    let entropy = SelectedEntropy::new();
    #[cfg(feature = "card-piv")]
    {
        if *length != 48 {
            return false;
        }
        applications::initialize_blank_piv(
            flash,
            layout,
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
        if !(2..=bytes.len()).contains(length) {
            return false;
        }
        let split = 2 + usize::from(bytes[0]);
        if split + usize::from(bytes[1]) != *length {
            return false;
        }
        applications::initialize_blank_openpgp_ecc(
            flash,
            layout,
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
