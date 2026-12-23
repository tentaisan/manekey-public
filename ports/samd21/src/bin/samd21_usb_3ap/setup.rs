
use super::{binding, fido, media, record_stack, usb_device, Clock, SAMD21_3AP_STAGE};
use core::{cell::RefCell, sync::atomic::Ordering};
use manekey::{
    application::ApplicationId,
    authorization::{
        request_queue::Status, AuthorizationClock, AuthorizationSession, Operation, RequestScope,
        VerificationFlow, VerificationProvider, VerificationStatus,
    },
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
    presence::{PresenceStatus, UserPresence},
};
use manekey_platform_support::{
    composite_maintenance::{Command, NativeRequest, Shared},
    maintenance_polling_usb::UsbHandler,
    object_media::{applications, profiles},
};
use usb_device::{bus::UsbBusAllocator, device::UsbDeviceState};
use xiao_m0::hal::usb::UsbBus;

static REQUESTS: Shared = Shared::new();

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

#[inline(never)]
pub fn run<E: EntropySource + Copy>(
    bus: &UsbBusAllocator<UsbBus>,
    nvm: &RefCell<media::Device>,
    entropy: E,
    mut presence: fido::Presence,
) -> ! {
    let (pid, product) = (0x4047, "SAMD21 ADC 3AP Setup");
    let (piv, pgp) = media::cards(nvm);
    let fido = media::Media::fido(nvm);
    let mut handler = UsbHandler::new(&REQUESTS);
    let mut device = usb_device(bus, pid, product);
    let mut configured = false;
    let mut pending: Option<NativeRequest> = None;
    let mut good = true;
    SAMD21_3AP_STAGE.store(2, Ordering::Release);
    loop {
        device.poll(&mut [&mut handler]);
        let current = device.state() == UsbDeviceState::Configured;
        if configured && !current {
            handler.disconnect();
        }
        configured = current;
        if let Some(request) = pending.take() {
            if !REQUESTS.is_live(request.owner, request.ticket) {
                presence.cancel();
                continue;
            }
            let status = if cfg!(any()                      ) {
                PresenceStatus::Confirmed
            } else {
                presence.poll()
            };
            match status {
                PresenceStatus::Pending => pending = Some(request),
                PresenceStatus::TimedOut => {
                    presence.cancel();
                    REQUESTS.complete(request.owner, request.ticket, Status::Denied);
                }
                PresenceStatus::Confirmed => {
                    presence.cancel();
                    let result = REQUESTS.commit_if_live(request.owner, request.ticket, || {
                        initialize(&request, entropy, fido, piv, pgp)
                    });
                    if let Some(success) = result {

                        record_stack();
                        good = success;
                        REQUESTS.complete(
                            request.owner,
                            request.ticket,
                            if success {
                                Status::Success
                            } else {
                                Status::Failed
                            },
                        );
                    }
                }
            }
        } else if let Some(request) = REQUESTS.take() {
            if !configured
                || !good
                || !matches!(request.command, Command::Initialize { .. })
                || (cfg!(any()                      ) && !is_fixture(&request))
                || (!cfg!(any()                      ) && presence.is_present())
            {
                REQUESTS.complete(request.owner, request.ticket, Status::Denied);
            } else {
                presence.begin_wait();
                pending = Some(request);
            }
        }
    }
}

fn is_fixture(request: &NativeRequest) -> bool {
    let Command::Initialize { bytes, length } = &request.command else {
        return false;
    };
    match request.owner {
        ApplicationId::Piv => {
            *length == 48
                && bytes[..16] == *b"1234567812345678"
                && bytes[16..48].iter().all(|&byte| byte == 7)
        }
        ApplicationId::OpenPgp => *length == 16 && bytes[..16] == *b"\x06\x0812345612345678",
        _ => false,
    }
}

#[inline(never)]
fn initialize(
    request: &NativeRequest,
    entropy: impl EntropySource + Copy,
    fido_media: media::Media<'_>,
    piv_media: media::Piv<'_>,
    pgp_media: media::OpenPgp<'_>,
) -> bool {
    let Command::Initialize { bytes, length } = &request.command else {
        return false;
    };
    let session = AuthorizationSession::new(request.owner, 1);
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
    match request.owner {
        ApplicationId::Piv if *length == 48 => {
            let binding = binding(profiles::PIV);


            applications::preflight_blank_piv(&piv_media, binding).is_ok()
                && fido::initialize_root(fido_media, entropy).is_ok()
                && applications::initialize_blank_piv(
                    piv_media,
                    binding,
                    entropy,
                    Clock,
                    NoRsa,
                    bytes[..8].try_into().unwrap(),
                    bytes[8..16].try_into().unwrap(),
                    bytes[16..48].try_into().unwrap(),
                    &session,
                    grant,
                    now,
                )
                .is_ok()
        }
        ApplicationId::OpenPgp if (2..=bytes.len()).contains(length) => {
            let split = 2 + usize::from(bytes[0]);
            split + usize::from(bytes[1]) == *length
                && applications::initialize_blank_openpgp_ecc(
                    pgp_media,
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
