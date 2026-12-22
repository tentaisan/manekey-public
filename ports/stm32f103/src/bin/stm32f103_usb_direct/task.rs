#[cfg(feature = "fido")]
use core::sync::atomic::AtomicBool;
#[cfg(feature = "fido")]
use manekey::{
    boundary::{
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedBackend},
    frontend::ingress::IngressArbiter,
};

#[cfg(any(feature = "piv", feature = "openpgp"))]
use manekey::{
    boundary::{
        apdu_mailbox::{ApduContext, ApduEndpoint, Frontend, Shared, Worker},
        mailbox::CompactMailboxEndpoint,
    },
    frontend::apdu::ApduHandler,
    transport::usb::ccid_polling_session::Session,
};
#[cfg(any(feature = "piv", feature = "openpgp"))]
use manekey_platform_support::composition::CardParts;

#[cfg(feature = "fido")]
const FIDO_BYTES: usize = if TRUSTED_REQUEST_MAX > TRUSTED_RESPONSE_MAX {
    TRUSTED_REQUEST_MAX
} else {
    TRUSTED_RESPONSE_MAX
};
#[cfg(feature = "fido")]
type FidoEndpoint = CompactMailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
#[cfg(feature = "fido")]
type FidoTransport =
    CompactMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
#[cfg(feature = "fido")]
static FIDO: FidoEndpoint = FidoEndpoint::new();
#[cfg(feature = "fido")]
static CANCEL_FIDO: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "fido")]
pub(super) fn fido_frontend() -> IngressArbiter<MailboxTrustedBackend<FidoTransport>> {
    IngressArbiter::new(
        MailboxTrustedBackend::new(FidoTransport::new(&FIDO))
            .with_cancellation_signal(&CANCEL_FIDO),
    )
}

#[cfg(feature = "fido")]
#[inline(never)]
pub(super) fn pump_fido(backend: &mut impl TrustedBackend) {
    let mut request = [0; TRUSTED_REQUEST_MAX];
    CopiedBackendWorker::<_, 0>::pump_borrowed(backend, Some(&CANCEL_FIDO), &mut request, &FIDO)
        .expect("FIDO mailbox transition");
}

#[cfg(any(feature = "piv", feature = "openpgp"))]
const CARD_BYTES: usize = super::APDU + 2;
#[cfg(any(feature = "piv", feature = "openpgp"))]
type CardEndpoint = CompactMailboxEndpoint<CARD_BYTES, CARD_BYTES, CARD_BYTES>;
#[cfg(any(feature = "piv", feature = "openpgp"))]
type CardFrontend = Frontend<'static, CARD_BYTES, CARD_BYTES, CardEndpoint>;
#[cfg(any(feature = "piv", feature = "openpgp"))]
type CardWorker<A, C> =
    Worker<A, C, CARD_BYTES, CARD_BYTES, <CardEndpoint as ApduEndpoint>::Session<'static>, 0>;
#[cfg(any(feature = "piv", feature = "openpgp"))]
static CARD: Shared<CARD_BYTES, CARD_BYTES, CardEndpoint> =
    Shared::with_endpoint(CardEndpoint::new());

#[cfg(any(feature = "piv", feature = "openpgp"))]
fn now() -> u32 {
    crate::time::now_ms() as u32
}

#[cfg(any(feature = "piv", feature = "openpgp"))]
pub(super) fn card_frontend() -> Session<CardFrontend, { super::MESSAGE }> {
    Session::new(Frontend::new(&CARD, now, 20_000).expect("card mailbox configuration"))
}

#[cfg(any(feature = "piv", feature = "openpgp"))]
pub(super) fn card_worker<A: ApduHandler<C>, C: ApduContext>(
    parts: CardParts<A, C>,
) -> CardWorker<A, C> {
    Worker::with_response_storage(parts.handler, parts.context)
}

#[cfg(any(feature = "piv", feature = "openpgp"))]
#[inline(never)]
pub(super) fn pump_card<A: ApduHandler<C>, C: ApduContext>(worker: &mut CardWorker<A, C>) {

    let _ = worker.pump(&CARD, now);
}
