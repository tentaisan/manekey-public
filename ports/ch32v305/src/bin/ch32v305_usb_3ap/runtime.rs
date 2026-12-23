use super::*;
#[cfg(not(feature = "usb-3ap-pmp"))]
use embassy_futures::join::join;
#[cfg(not(feature = "usb-3ap-pmp"))]
use manekey::{
    frontend::ccid::CCID_HEADER_LEN,
    transport::usb::embassy::{CcidUsbClass, CcidUsbState},
};

#[cfg(feature = "usb-3ap-task")]
pub mod task;

const APDU: usize = 384;
#[cfg(not(feature = "usb-3ap-pmp"))]
const MESSAGE: usize = APDU + 2 + CCID_HEADER_LEN;
#[cfg(not(feature = "usb-3ap-pmp"))]
const PACKET: usize = 512;

#[cfg(not(feature = "usb-3ap-pmp"))]
pub fn add_interface<'a>(
    builder: &mut embassy_usb::Builder<'a, Usb<'a>>,
    state: &'a mut CcidUsbState<'a>,
) -> CcidUsbClass<'a, Usb<'a>> {
    CcidUsbClass::new(builder, state, PACKET as u16, MESSAGE as u32)
}

type Shared = manekey::crypto_service::entropy::SharedDrbg<RngEntropy>;
type Presence = manekey_ch32v305::fido::PhysicalPresence;
pub(super) type Dispatcher = manekey_ch32v305::fido::Dispatcher<Presence, &'static Shared>;
#[cfg(not(any(feature = "usb-3ap-task", feature = "usb-3ap-pmp")))]
type HidBackend = &'static mut Dispatcher;
#[cfg(feature = "usb-3ap-task")]
type HidBackend = task::HidBackend;
#[cfg(not(feature = "usb-3ap-pmp"))]
type HidApp = manekey::transport::usb::embassy::ExclusiveUsbIngress<HidBackend>;

#[inline(never)]
pub fn open_dispatcher(
    flash: MediaFlash,
    presence: Presence,
    entropy: &'static Shared,
) -> Option<&'static mut Dispatcher> {
    static DISPATCHER: static_cell::StaticCell<
        Result<Dispatcher, manekey::ctaphid::managed_key_store::ManagedKeyError>,
    > = static_cell::StaticCell::new();
    DISPATCHER
        .uninit()
        .write(manekey_ch32v305::fido::open_with_entropy(
            flash,
            presence,
            &[b"usb"],
            entropy,
        ))
        .as_mut()
        .ok()
}

#[cfg(not(feature = "usb-3ap-pmp"))]
#[inline(never)]
fn initialize_hid(backend: HidBackend) -> &'static mut HidApp {
    static APP: static_cell::StaticCell<HidApp> = static_cell::StaticCell::new();
    APP.init_with(|| manekey::transport::usb::embassy::ExclusiveUsbIngress::new(backend))
}

#[cfg(not(feature = "usb-3ap-pmp"))]
pub async fn run<'a>(
    usb: &mut embassy_usb::UsbDevice<'a, Usb<'a>>,
    ccid: CcidUsbClass<'a, Usb<'a>>,
    mut hid_ep: embassy_usb::class::hid::HidReaderWriter<'a, Usb<'a>, 64, 64>,
    #[cfg(feature = "usb-3ap-task")] card_ready: bool,
    #[cfg(not(feature = "usb-3ap-task"))] cards: &'static mut Cards,
    #[cfg(not(feature = "usb-3ap-task"))] dispatcher: &'static mut Dispatcher,
    uart: &mut Uart,
) -> ! {
    use manekey::transport::usb::embassy::{
        CcidIoBuffers, SharedUsbArbiter, run_ccid_ingress_loop, run_exclusive_hid_ingress_loop,
    };
    #[cfg(not(feature = "usb-3ap-task"))]
    let hid = initialize_hid(dispatcher);
    #[cfg(feature = "usb-3ap-task")]
    let hid = initialize_hid(task::hid_backend());
    let arbiter: SharedUsbArbiter<CardOnly> = SharedUsbArbiter::new(core::cell::RefCell::new(
        manekey::frontend::ingress::IngressArbiter::new(CardOnly),
    ));
    #[cfg(not(feature = "usb-3ap-task"))]
    let mut ccid_buffers =
        CcidIoBuffers::<_, PACKET, MESSAGE>::with_apdu_sizes(CardHandler(cards.0.take()));
    #[cfg(feature = "usb-3ap-task")]
    let mut ccid_buffers = CcidIoBuffers::<_, PACKET, MESSAGE>::with_apdu_sizes(CardHandler(
        card_ready.then(task::card_frontend),
    ));
    let _ = uart.write(b"CH32V305 3AP ready to attach USB\r\n");
    let result = join(usb.run(), async {


        hid_ep.ready().await;
        let _ = uart.write(b"CH32V305 HID CCID configured\r\n");
        join(
            run_exclusive_hid_ingress_loop(hid_ep, hid),
            run_ccid_ingress_loop(ccid, &arbiter, &mut ccid_buffers),
        )
        .await
    })
    .await;
    match result.0 {}
}

type Piv = applications::Piv<
    PivMedia,
    &'static Shared,
    Clock,
    manekey::crypto_service::rsa::NoRsa,
    BANK,
    OBJECTS,
>;
type Pgp = applications::OpenPgpEcc<PgpMedia, &'static Shared, BANK, OBJECTS>;
#[cfg(not(feature = "usb-3ap-task"))]
type Router = manekey_platform_support::composite::Router<
    Piv,
    Pgp,
    manekey_platform_support::composite::NoObserver,
    APDU,
    APDU,
>;
type Context = manekey_platform_support::composite::Applications<
    Piv,
    Pgp,
    manekey_platform_support::composite::NoObserver,
>;
#[cfg(not(feature = "usb-3ap-task"))]
pub(super) type Paired = manekey::boundary::direct_apdu::DirectApdu<Router, Context>;
#[cfg(feature = "usb-3ap-task")]
type Paired = Context;
pub struct Cards(Option<Paired>);

#[cfg(feature = "usb-3ap-pmp")]
impl Cards {
    pub(super) fn owner(&mut self) -> Option<&mut Paired> {
        self.0.as_mut()
    }
}

#[cfg(feature = "usb-3ap-task")]
impl Cards {
    pub fn is_ready(&self) -> bool {
        self.0.is_some()
    }
}

#[inline(never)]
pub fn open_card_handler(
    piv: PivMedia,
    pgp: PgpMedia,
    entropy: &'static Shared,
) -> &'static mut Cards {
    static CARDS: static_cell::StaticCell<Cards> = static_cell::StaticCell::new();
    let cards = CARDS.uninit();
    let piv = open_piv(piv, entropy);
    let pgp = open_pgp(pgp, entropy);
    cards.write(Cards(match (piv, pgp) {
        #[cfg(not(feature = "usb-3ap-task"))]
        (Ok(piv), Ok(pgp)) => Some(manekey_platform_support::composite::direct::<
            _,
            _,
            manekey_platform_support::composite::NoObserver,
            APDU,
            APDU,
        >(piv, pgp)),
        #[cfg(feature = "usb-3ap-task")]
        (Ok(piv), Ok(pgp)) => Some(Context::new(piv, pgp)),
        _ => None,
    }))
}

#[inline(never)]
fn open_piv(
    media: PivMedia,
    entropy: &'static Shared,
) -> Result<alloc::boxed::Box<Piv>, manekey::application::ObjectError> {
    applications::open_piv(
        media,
        binding(profiles::PIV),
        entropy,
        Clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )
}

#[inline(never)]
fn open_pgp(
    media: PgpMedia,
    entropy: &'static Shared,
) -> Result<alloc::boxed::Box<Pgp>, manekey::application::ObjectError> {
    applications::open_existing_openpgp_ecc(media, binding(profiles::OPENPGP), entropy)
}

#[cfg(not(feature = "usb-3ap-pmp"))]
struct CardOnly;
#[cfg(not(feature = "usb-3ap-pmp"))]
impl manekey::ctaphid::trusted::TrustedBackend for CardOnly {
    fn submit_cbor<'a>(&'a mut self, _: &[u8]) -> manekey::ctaphid::trusted::TrustedResult<'a> {
        manekey::ctaphid::trusted::TrustedResult::InvalidRequest
    }
    fn submit_u2f<'a>(&'a mut self, _: &[u8]) -> manekey::ctaphid::trusted::TrustedResult<'a> {
        manekey::ctaphid::trusted::TrustedResult::InvalidRequest
    }
    fn poll<'a>(&'a mut self) -> Option<manekey::ctaphid::trusted::TrustedResult<'a>> {
        None
    }
    fn cancel(&mut self) -> bool {
        false
    }
    fn is_busy(&self) -> bool {
        false
    }
}
#[cfg(not(feature = "usb-3ap-pmp"))]
struct CardHandler<H>(Option<H>);
#[cfg(not(feature = "usb-3ap-pmp"))]
impl<H: manekey::frontend::apdu::ApduHandler<()>>
    manekey::frontend::apdu::ApduHandler<manekey::frontend::ingress::IngressArbiter<CardOnly>>
    for CardHandler<H>
{
    fn handle_apdu<'a>(
        &'a mut self,
        _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>,
        command: &[u8],
    ) -> manekey::frontend::apdu::ApduOutcome<'a> {
        match &mut self.0 {
            Some(handler) => handler.handle_apdu(&mut (), command),
            None => {
                manekey::frontend::apdu::ApduOutcome::Reply(manekey::frontend::apdu::ApduReply {
                    data: &[],
                    status_word: 0x6985,
                })
            }
        }
    }
    fn poll_deferred<'a>(
        &'a mut self,
        _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>,
    ) -> Option<manekey::frontend::apdu::ApduReply<'a>> {
        self.0
            .as_mut()
            .and_then(|handler| handler.poll_deferred(&mut ()))
    }
    fn cancel_exchange(&mut self, _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>) {
        if let Some(handler) = &mut self.0 {
            handler.cancel_exchange(&mut ());
        }
    }
    fn poll_cancel(&mut self, _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>) {
        if let Some(handler) = &mut self.0 {
            handler.poll_cancel(&mut ());
        }
    }
    fn owns_pending(&self, _: &manekey::frontend::ingress::IngressArbiter<CardOnly>) -> bool {
        self.0
            .as_ref()
            .is_some_and(|handler| handler.owns_pending(&()))
    }
    fn disconnect(&mut self, _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>) {
        if let Some(handler) = &mut self.0 {
            handler.disconnect(&mut ());
        }
    }
    fn response_consumed(&mut self, _: &mut manekey::frontend::ingress::IngressArbiter<CardOnly>) {
        if let Some(handler) = &mut self.0 {
            handler.response_consumed(&mut ());
        }
    }
}
