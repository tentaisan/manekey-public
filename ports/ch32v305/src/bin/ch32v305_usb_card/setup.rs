use super::*;
use embassy_time::Timer;
use manekey::{
    application::ApplicationId,
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    crypto_service::entropy::SharedDrbg,
    presence::{PresenceStatus, UserPresence},
};
use manekey_platform_support::{
    composite_maintenance::{Command, ManagementFrontend, Shared},
    maintenance_usb::UsbHandler,
};

static REQUESTS: Shared = Shared::new();

pub struct Media {
    piv: manekey_ch32v305::media::PivMedia,
    openpgp: manekey_ch32v305::media::OpenPgpMedia,
}

impl Media {
    pub fn new(flash: hal::Peri<'static, peripherals::FLASH>) -> Self {
        let (piv, openpgp) = manekey_ch32v305::media::split_card_media(flash);
        Self { piv, openpgp }
    }
}

pub struct SetupFrontend;
impl ManagementFrontend for SetupFrontend {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        operation & 0xff == 1
            && self
                .status(operation >> 8)
                .is_some_and(|status| status != Status::Success)
            && (&REQUESTS).enqueue(operation, data)
    }
    fn cancel(&self) {
        REQUESTS.cancel();
    }
    fn status(&self, owner: u16) -> Option<Status> {
        match owner {
            1 => (&REQUESTS).status(owner),
            2 => (&REQUESTS).status(owner),
            _ => None,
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

pub async fn run(
    flash: Media,
    entropy: &SharedDrbg<RngEntropy>,
    mut presence: manekey_ch32v305::fido::PhysicalPresence,
    uart: &mut Uart,
) -> ! {
    loop {
        let Some(request) = REQUESTS.take() else {
            Timer::after_millis(5).await;
            continue;
        };
        if presence.is_present() {
            REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            continue;
        }
        presence.begin_wait();
        let _ = uart.write(b"CH32V305 card setup waiting for PB12\r\n");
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
            initialize(request.owner, &request.command, &flash, entropy)
        }) {
            Some(true) => {
                REQUESTS.complete(request.owner, request.ticket, Status::Success);
                let _ = uart.write(b"CH32V305 card setup succeeded\r\n");
                continue;
            }
            Some(false) => Status::Failed,
            None => Status::Denied,
        };
        REQUESTS.complete(request.owner, request.ticket, status);
    }
}

#[inline(never)]
fn initialize(
    owner: ApplicationId,
    command: &Command,
    flash: &Media,
    entropy: &SharedDrbg<RngEntropy>,
) -> bool {
    let Command::Initialize { bytes, length } = command else {
        return false;
    };
    let session = AuthorizationSession::new(owner, 1);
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
    match owner {
        ApplicationId::Piv if *length == 48 => applications::initialize_blank_piv(
            flash.piv.clone(),
            binding(profiles::PIV),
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
        .is_ok(),
        ApplicationId::OpenPgp if (2..=bytes.len()).contains(length) => {
            let split = 2 + usize::from(bytes[0]);
            if split + usize::from(bytes[1]) != *length {
                return false;
            }
            applications::initialize_blank_openpgp_ecc(
                flash.openpgp.clone(),
                binding(profiles::OPENPGP),
                entropy,
                &bytes[2..split],
                &bytes[split..*length],
                &session,
                grant,
                now,
            )
            .is_ok()
        }
        _ => false,
    }
}
