
use alloc::boxed::Box;
use core::{cell::RefCell, sync::atomic::AtomicBool};

use manekey::{
    boundary::{
        apdu_mailbox::{ApduEndpoint, Frontend, Shared, Worker},
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport, MailboxState},
        mailbox_backend::MailboxTrustedBackend,
    },
    crypto_service::entropy::EntropySource,
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
    frontend::ingress::IngressArbiter,
    transport::usb::ccid_polling_session::Session,
};
use manekey_platform_support::composite::init_router;

use super::{
    fido, media,
    runtime::{open_card_apps, CardApplications, CardRouter, APDU, MESSAGE},
    stopped, time,
};

const FIDO_BYTES: usize = if TRUSTED_REQUEST_MAX > TRUSTED_RESPONSE_MAX {
    TRUSTED_REQUEST_MAX
} else {
    TRUSTED_RESPONSE_MAX
};
type FidoEndpoint = CompactMailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
type FidoTransport =
    CompactMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
type Dispatcher<'a, E> = fido::Dispatcher<media::Media<'a>, fido::Presence, E>;
static FIDO: FidoEndpoint = FidoEndpoint::new();
static CANCEL_FIDO: AtomicBool = AtomicBool::new(false);

const CARD_BYTES: usize = APDU + 2;
type CardEndpoint = CompactMailboxEndpoint<CARD_BYTES, CARD_BYTES, CARD_BYTES>;
type CardFrontend = Frontend<'static, CARD_BYTES, CARD_BYTES, CardEndpoint>;
type CardWorker<'a, E> = Worker<
    CardRouter<'a, E>,
    CardApplications<'a, E>,
    CARD_BYTES,
    CARD_BYTES,
    <CardEndpoint as ApduEndpoint>::Session<'static>,
    0,
>;
static CARDS: Shared<CARD_BYTES, CARD_BYTES, CardEndpoint> =
    Shared::with_endpoint(CardEndpoint::new());

pub(super) struct Owners<'a, E: EntropySource + Copy> {
    fido: CopiedBackendWorker<Dispatcher<'a, E>, 0>,
    cards: Box<CardWorker<'a, E>>,
}

pub(super) fn fido_frontend() -> IngressArbiter<MailboxTrustedBackend<FidoTransport>> {
    IngressArbiter::new(
        MailboxTrustedBackend::new(FidoTransport::new(&FIDO))
            .with_cancellation_signal(&CANCEL_FIDO),
    )
}

fn now() -> u32 {
    time::now_ms() as u32
}

#[inline(never)]
pub(super) fn open<E: EntropySource + Copy>(
    nvm: &RefCell<media::Device>,
    entropy: E,
    presence: fido::Presence,
) -> (Box<Session<CardFrontend, MESSAGE>>, Owners<'_, E>) {
    let mut cards = Box::<CardWorker<'_, E>>::new_uninit();
    let apps = open_card_apps(nvm, entropy);
    CardWorker::init_handler_in_place(&mut cards, init_router, apps);

    let cards = unsafe { cards.assume_init() };

    let fido = fido::open_with_entropy(media::Media::fido(nvm), presence, entropy)
        .unwrap_or_else(|_| stopped(0xe3));
    let fido =
        CopiedBackendWorker::with_borrowed_request(fido).with_cancellation_signal(&CANCEL_FIDO);
    let mut session = Box::<Session<CardFrontend, MESSAGE>>::new_uninit();
    Session::initialize_in_place(&mut session, |slot| {
        slot.write(Frontend::new(&CARDS, now, 60_000).unwrap_or_else(|_| stopped(0xe6)))
    });

    (unsafe { session.assume_init() }, Owners { fido, cards })
}

impl<E: EntropySource + Copy> Owners<'_, E> {
    #[inline(never)]
    pub(super) fn pump(&mut self) {
        match FIDO.state() {
            Ok(MailboxState::RequestReady) => self.pump_fido(),
            Ok(_) => {}
            Err(_) => stopped(0xe7),
        }

        let _ = self.cards.pump(&CARDS, now);
    }

    fn pump_fido(&mut self) {

        let scratch = self.cards.idle_request_scratch(&CARDS);
        if self.fido.pump_with_optional_scratch(&FIDO, scratch).is_err() {
            stopped(0xe7);
        }
    }
}
