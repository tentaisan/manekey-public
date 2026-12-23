use super::*;
use embassy_time::{Duration, Timer, with_timeout};
use manekey::{
    frontend::ccid::{CCID_HEADER_LEN, CcidApduHandler},
    transport::usb::{
        ccid_polling_session::Session,
        embassy::{CcidUsbClass, CcidUsbState},
    },
};
use manekey_platform_support::composition::{self, CardParts};
use zeroize::Zeroize;

const APDU: usize = 384;
const APDU_WIRE: usize = APDU + 2;
const MESSAGE: usize = APDU_WIRE + CCID_HEADER_LEN;

#[cfg(feature = "card-piv")]
type Backend = applications::Piv<
    Media,
    SelectedEntropy,
    Clock,
    manekey::crypto_service::rsa::NoRsa,
    BANK,
    OBJECTS,
>;
#[cfg(feature = "card-piv")]
type Parts = CardParts<
    composition::BoxedPivHandler<APDU, APDU>,
    manekey_platform_support::piv_only::PivOnly<alloc::boxed::Box<Backend>>,
>;
#[cfg(feature = "card-openpgp")]
type Backend = applications::OpenPgpEcc<Media, SelectedEntropy, BANK, OBJECTS>;
#[cfg(feature = "card-openpgp")]
type Parts = CardParts<
    composition::BoxedOpenPgpHandler<APDU, APDU>,
    manekey_platform_support::openpgp_only::OpenPgpOnly<alloc::boxed::Box<Backend>>,
>;

extern crate alloc;

pub fn add_interface<'a>(
    builder: &mut embassy_usb::Builder<'a, Usb<'a>>,
    state: &'a mut CcidUsbState<'a>,
) -> CcidUsbClass<'a, Usb<'a>> {
    CcidUsbClass::new(builder, state, 64, MESSAGE as u32)
}

fn open_card() -> Result<Parts, manekey::application::ObjectError> {
    let media = Media::new();
    let region = binding(PROFILE);
    let entropy = SelectedEntropy::new();
    #[cfg(feature = "card-piv")]
    let parts = applications::open_piv(
        media,
        region,
        entropy,
        Clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )
    .map(composition::boxed_piv_parts::<_, APDU, APDU>);
    #[cfg(feature = "card-openpgp")]
    let parts = applications::open_existing_openpgp_ecc(media, region, entropy)
        .map(composition::boxed_openpgp_parts::<_, APDU, APDU>);
    parts
}

#[cfg(not(feature = "card-task"))]
pub async fn run<'a>(ccid: CcidUsbClass<'a, Usb<'a>>, uart: &mut Uart) -> ! {
    let Ok(parts) = open_card() else {
        media_unavailable(uart).await;
    };
    let _ = uart.blocking_write(b"CH32V203 card CCID ready\r\n");
    run_ccid(ccid, parts.into_direct()).await
}

#[cfg(feature = "card-task")]
use manekey::boundary::{
    apdu_mailbox::{Frontend, Shared, Worker},
    mailbox::CompactMailboxEndpoint,
};
#[cfg(feature = "card-task")]
type CardEndpoint = CompactMailboxEndpoint<APDU_WIRE, APDU_WIRE, APDU_WIRE>;
#[cfg(feature = "card-task")]
static MAILBOX: Shared<APDU_WIRE, APDU_WIRE, CardEndpoint> =
    Shared::with_endpoint(CardEndpoint::new());
#[cfg(feature = "card-task")]
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, signal::Signal};
#[cfg(feature = "card-task")]
static MEDIA_STATE: Signal<CriticalSectionRawMutex, bool> = Signal::new();

#[cfg(feature = "card-task")]
fn mailbox_clock() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}

#[cfg(feature = "card-task")]
#[embassy_executor::task]
pub async fn card_worker() {
    let Ok(CardParts { handler, context }) = open_card() else {
        MEDIA_STATE.signal(false);
        return;
    };
    // Request scratch can be reused for the reply after the owner consumes it.
    let mut worker =
        Worker::<_, _, APDU_WIRE, APDU_WIRE, _, 0>::with_response_storage(handler, context);
    MEDIA_STATE.signal(true);
    loop {
        let _ = worker.pump(&MAILBOX, mailbox_clock);
        Timer::after_millis(1).await;
    }
}

#[cfg(feature = "card-task")]
pub async fn run<'a>(ccid: CcidUsbClass<'a, Usb<'a>>, uart: &mut Uart) -> ! {
    if !MEDIA_STATE.wait().await {
        media_unavailable(uart).await;
    }
    let frontend =
        Frontend::new(&MAILBOX, mailbox_clock, 60_000).expect("card mailbox configuration");
    let _ = uart.blocking_write(b"CH32V203 card CCID Task ready\r\n");
    run_ccid(ccid, frontend).await
}

async fn media_unavailable(uart: &mut Uart) -> ! {
    let _ = uart.blocking_write(b"CH32V203 card media unavailable\r\n");
    core::future::pending().await
}

async fn run_ccid<'a>(mut ccid: CcidUsbClass<'a, Usb<'a>>, handler: impl CcidApduHandler<()>) -> ! {
    let mut session = Session::<_, MESSAGE>::new(handler);
    let (mut rx, mut tx, control) = ccid.split();
    let mut generation = control.reset_generation();
    let mut packet = [0; 64];
    rx.wait_enabled().await;
    loop {
        if generation != control.reset_generation() {
            generation = control.reset_generation();
            session.disconnect(&mut ());
        }
        if let Some((slot, seq)) = control.take_abort() {
            session.abort(&mut (), slot, seq);
        }
        if let Some(data) = session.pending_packet() {
            let len = data.len();
            if tx.write_packet(data).await.is_ok() {
                let _ = session.advance(len);
            } else {
                session.disconnect(&mut ());
            }
            continue;
        }
        match with_timeout(Duration::from_millis(5), rx.read_packet(&mut packet)).await {
            Ok(Ok(len)) if generation == control.reset_generation() => {
                if let Some((slot, seq)) = control.take_abort() {
                    session.abort(&mut (), slot, seq);
                }
                let _ = session.receive(&mut (), &packet[..len]);
                packet[..len].zeroize();
            }
            Ok(_) => {
                packet.zeroize();
                session.disconnect(&mut ());
                rx.wait_enabled().await;
            }
            Err(_) => {
                let _ = session.poll(&mut ());
            }
        }
        Timer::after_millis(1).await;
    }
}
