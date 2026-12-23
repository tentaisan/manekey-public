
use alloc::boxed::Box;
use core::{mem::MaybeUninit, sync::atomic::AtomicBool};

use manekey::{
    boundary::{
        apdu_mailbox::{ApduEndpoint, Frontend, Shared, Worker},
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
    frontend::ingress::IngressArbiter,
    transport::usb::ccid_polling_session::Session,
};
use manekey_platform_support::{composite::init_router, object_media::applications};
use static_cell::StaticCell;

use super::{
    APDU, CardApplications, CardRouter, Entropy, FidoDispatcher, MESSAGE, binding, boot, media,
    open_fido, profiles,
};

const FIDO_BYTES: usize = if TRUSTED_REQUEST_MAX > TRUSTED_RESPONSE_MAX {
    TRUSTED_REQUEST_MAX
} else {
    TRUSTED_RESPONSE_MAX
};
type FidoEndpoint = CompactMailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
type FidoTransport =
    CompactMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_BYTES>;
type FidoFrontend = IngressArbiter<MailboxTrustedBackend<FidoTransport>>;
static FIDO: FidoEndpoint = FidoEndpoint::new();
static CANCEL: AtomicBool = AtomicBool::new(false);

const APDU_WIRE: usize = APDU + 2;
type CardEndpoint = CompactMailboxEndpoint<APDU_WIRE, APDU_WIRE, APDU_WIRE>;
type CardFrontend = Frontend<'static, APDU_WIRE, APDU_WIRE, CardEndpoint>;
type CardWorker = Worker<
    CardRouter,
    CardApplications,
    APDU_WIRE,
    APDU_WIRE,
    <CardEndpoint as ApduEndpoint>::Session<'static>,
    0,
>;
static CARD: Shared<APDU_WIRE, APDU_WIRE, CardEndpoint> =
    Shared::with_endpoint(CardEndpoint::new());

pub(super) type CardSession = &'static mut Session<CardFrontend, MESSAGE>;

pub(super) struct Owners {
    fido: CopiedBackendWorker<&'static mut FidoDispatcher, 0>,
    cards: &'static mut CardWorker,
}

pub(super) fn fido_frontend() -> &'static mut FidoFrontend {
    static FRONTEND: StaticCell<FidoFrontend> = StaticCell::new();
    FRONTEND.init_with(|| {
        IngressArbiter::new(
            MailboxTrustedBackend::new(FidoTransport::new(&FIDO)).with_cancellation_signal(&CANCEL),
        )
    })
}

fn now() -> u32 {
    boot::milliseconds() as u32
}

#[inline(never)]
pub(super) fn open(
    fido: media::Fido,
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> (CardSession, Owners) {


    let cards = Box::<CardWorker>::new_uninit();
    let fido = CopiedBackendWorker::with_borrowed_request(open_fido(fido, entropy))
        .with_cancellation_signal(&CANCEL);
    let cards = open_cards(cards, piv, pgp, entropy);
    let mut session = Box::<Session<CardFrontend, MESSAGE>>::new_uninit();
    Session::initialize_in_place(&mut session, |slot| {
        slot.write(Frontend::new(&CARD, now, 60_000).expect("fixed card mailbox geometry"))
    });

    (
        Box::leak(unsafe { session.assume_init() }),
        Owners { fido, cards },
    )
}

#[inline(never)]
fn open_cards(
    mut destination: Box<MaybeUninit<CardWorker>>,
    piv: media::Piv,
    pgp: media::OpenPgp,
    entropy: &'static Entropy,
) -> &'static mut CardWorker {
    let piv = applications::open_piv(
        piv,
        binding(profiles::PIV),
        entropy,
        super::Clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )
    .unwrap_or_else(|_| boot::stopped(b"CH582M PIV media unavailable\r\n"));
    let pgp = applications::open_existing_openpgp_ecc(pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| boot::stopped(b"CH582M OpenPGP media unavailable\r\n"));
    initialize_cards(&mut destination, CardApplications::new(piv, pgp));

    Box::leak(unsafe { destination.assume_init() })
}

#[inline(never)]
fn initialize_cards(destination: &mut MaybeUninit<CardWorker>, context: CardApplications) {
    CardWorker::init_handler_in_place(destination, init_router, context);
}

impl Owners {
    #[inline(never)]
    pub(super) fn pump(&mut self) -> bool {
        self.pump_fido();
        self.pump_cards()
    }

    #[inline(never)]
    fn pump_fido(&mut self) {
        use manekey::boundary::mailbox::MailboxState;
        match FIDO.state() {
            Ok(MailboxState::RequestReady) => {}
            Ok(_) => return,
            Err(_) => boot::stopped(b"CH582M FIDO mailbox unavailable\r\n"),
        }

        let scratch = self.cards.idle_request_scratch(&CARD);
        if self.fido.pump_with_optional_scratch(&FIDO, scratch).is_err() {
            boot::stopped(b"CH582M FIDO mailbox unavailable\r\n");
        }
    }

    #[inline(never)]
    fn pump_cards(&mut self) -> bool {

        self.cards.pump(&CARD, now).unwrap_or(false)
    }
}
