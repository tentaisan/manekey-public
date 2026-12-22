use super::{APDU, Cards, Dispatcher};
use core::sync::atomic::AtomicBool;
use embassy_time::{Instant, Timer};
use manekey::{
    boundary::{
        apdu_mailbox::{Frontend, Shared, Worker},
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
};
use manekey_platform_support::composite::Router;
use manekey_platform_support::composite::{NoObserver, router_with_chaining_capacity};

const FIDO_STORAGE: usize = if TRUSTED_REQUEST_MAX > TRUSTED_RESPONSE_MAX {
    TRUSTED_REQUEST_MAX
} else {
    TRUSTED_RESPONSE_MAX
};
type HidTransport =
    CompactMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_STORAGE>;
pub type HidBackend = MailboxTrustedBackend<HidTransport>;
static FIDO: CompactMailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, FIDO_STORAGE> =
    CompactMailboxEndpoint::new();
static FIDO_CANCEL: AtomicBool = AtomicBool::new(false);

const APDU_WIRE: usize = APDU + 2;
type CardEndpoint = CompactMailboxEndpoint<APDU_WIRE, APDU_WIRE, APDU_WIRE>;
type CardFrontend = Frontend<'static, APDU_WIRE, APDU_WIRE, CardEndpoint>;
type CardRouter = Router<super::Piv, super::Pgp, NoObserver, APDU, APDU>;
type CardSession =
    <CardEndpoint as manekey::boundary::apdu_mailbox::ApduEndpoint>::Session<'static>;
type CardWorker = Worker<CardRouter, super::Context, APDU_WIRE, APDU_WIRE, CardSession, 0>;
static CARD: Shared<APDU_WIRE, APDU_WIRE, CardEndpoint> =
    Shared::with_endpoint(CardEndpoint::new());

fn clock_ms() -> u32 {
    Instant::now().as_millis() as u32
}

pub fn hid_backend() -> HidBackend {
    MailboxTrustedBackend::new(HidTransport::new(&FIDO)).with_cancellation_signal(&FIDO_CANCEL)
}

pub fn card_frontend() -> CardFrontend {
    Frontend::new(&CARD, clock_ms, 60_000).expect("3AP Task mailbox configuration")
}

#[inline(never)]
fn initialize_card_worker(cards: &mut Cards) -> Option<&'static mut CardWorker> {
    static WORKER: static_cell::StaticCell<CardWorker> = static_cell::StaticCell::new();
    let context = cards.0.take()?;
    Some(WORKER.init_with(move || {
        let router = router_with_chaining_capacity::<_, _, NoObserver, APDU, APDU>();
        Worker::with_response_storage(router, context)
    }))
}



#[inline(never)]
fn pump_fido(worker: &mut CopiedBackendWorker<&mut Dispatcher>) {
    let _ = worker.pump_once(&FIDO);
}

#[inline(never)]
fn pump_card(worker: &mut CardWorker) {
    let _ = worker.pump(&CARD, clock_ms);
}

#[embassy_executor::task]
pub async fn worker(cards: &'static mut Cards, dispatcher: &'static mut Dispatcher) -> ! {
    let mut fido = CopiedBackendWorker::new(dispatcher).with_cancellation_signal(&FIDO_CANCEL);
    let mut card = initialize_card_worker(cards);
    loop {
        pump_fido(&mut fido);
        if let Some(worker) = card.as_mut() {
            pump_card(worker);
        }
        Timer::after_millis(1).await;
    }
}
