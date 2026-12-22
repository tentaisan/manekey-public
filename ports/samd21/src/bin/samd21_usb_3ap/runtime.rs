use super::{
    binding, fido, media, record_stack, stopped, time, usb_device, Clock, BANK, OBJECTS,
    SAMD21_3AP_STAGE,
};
#[cfg(not(feature = "adc-3ap-task"))]
use alloc::boxed::Box;
use core::{cell::RefCell, sync::atomic::Ordering};
#[cfg(not(feature = "adc-3ap-task"))]
use manekey::boundary::direct_apdu::DirectApdu;
use manekey::{
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
    ctaphid::trusted::TrustedBackend,
    frontend::{
        apdu::ApduHandler,
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    transport::usb::{
        ccid_polling_session::Session, polling_ccid::PollingCcid, polling_hid::PollingHid,
    },
};
#[cfg(not(feature = "adc-3ap-task"))]
use manekey_platform_support::composite::init_router;
use manekey_platform_support::{
    composite::{Applications, NoObserver, Router},
    object_media::{applications, profiles},
};
use usb_device::{bus::UsbBusAllocator, prelude::*};
use xiao_m0::hal::usb::UsbBus;

pub(super) const APDU: usize = 384;
pub(super) const MESSAGE: usize = APDU + 10;
const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);

type Piv<'a, E> = applications::Piv<media::Piv<'a>, E, Clock, NoRsa, BANK, OBJECTS>;
type Pgp<'a, E> = applications::OpenPgpEcc<media::OpenPgp<'a>, E, BANK, OBJECTS>;
pub(super) type CardRouter<'a, E> = Router<Piv<'a, E>, Pgp<'a, E>, NoObserver, APDU, APDU>;
pub(super) type CardApplications<'a, E> = Applications<Piv<'a, E>, Pgp<'a, E>>;
#[cfg(not(feature = "adc-3ap-task"))]
type Cards<'a, E> = DirectApdu<CardRouter<'a, E>, CardApplications<'a, E>>;

#[cfg(not(feature = "adc-3ap-task"))]
#[inline(never)]
fn cards<'a, E: EntropySource + Copy>(
    nvm: &'a RefCell<media::Device>,
    entropy: E,
) -> Box<Session<Cards<'a, E>, MESSAGE>> {

    let mut session = Box::<Session<Cards<'a, E>, MESSAGE>>::new_uninit();
    let apps = open_card_apps(nvm, entropy);
    Session::initialize_in_place(&mut session, |destination| {
        DirectApdu::init_handler_in_place(destination, init_router, apps)
    });

    unsafe { session.assume_init() }
}

pub(super) fn open_card_apps<E: EntropySource + Copy>(
    nvm: &RefCell<media::Device>,
    entropy: E,
) -> CardApplications<'_, E> {
    let (piv, pgp) = media::cards(nvm);
    let piv = applications::open_piv(piv, binding(profiles::PIV), entropy, Clock, NoRsa, false)
        .unwrap_or_else(|_| stopped(0xe4));
    let pgp = applications::open_existing_openpgp_ecc(pgp, binding(profiles::OPENPGP), entropy)
        .unwrap_or_else(|_| stopped(0xe5));
    Applications::new(piv, pgp)
}

#[inline(never)]
pub fn run<E: EntropySource + Copy>(
    bus: &UsbBusAllocator<UsbBus>,
    nvm: &RefCell<media::Device>,
    entropy: E,
    presence: fido::Presence,
) -> ! {
    let mut hid = PollingHid::new(bus);
    let mut ccid = PollingCcid::new(bus, MESSAGE as u32);
    #[cfg(not(feature = "adc-3ap-task"))]
    {
        let mut device = usb_device(bus, 0x4046, "SAMD21 ADC ECC 3AP test");
        let mut cards = cards(nvm, entropy);
        let fido = fido::open_with_entropy(media::Media::fido(nvm), presence, entropy)
            .unwrap_or_else(|_| stopped(0xe3));
        let mut arbiter = IngressArbiter::new(fido);
        SAMD21_3AP_STAGE.store(2, Ordering::Release);
        poll(
            &mut device,
            &mut hid,
            &mut ccid,
            &mut cards,
            &mut arbiter,
            || {},
        );
    }
    #[cfg(feature = "adc-3ap-task")]
    {
        let (mut cards, mut owners) = super::task::open(nvm, entropy, presence);
        let mut arbiter = super::task::fido_frontend();
        let mut device = usb_device(bus, 0x4049, "SAMD21 ADC ECC 3AP Task");
        SAMD21_3AP_STAGE.store(2, Ordering::Release);
        poll(
            &mut device,
            &mut hid,
            &mut ccid,
            &mut cards,
            &mut arbiter,
            || owners.pump(),
        );
    }
}

#[inline(never)]
fn poll<T: TrustedBackend, A: ApduHandler<()>>(
    device: &mut UsbDevice<'_, UsbBus>,
    hid: &mut PollingHid<'_, UsbBus>,
    ccid: &mut PollingCcid<'_, UsbBus>,
    cards: &mut Session<A, MESSAGE>,
    arbiter: &mut IngressArbiter<T>,
    mut pump: impl FnMut(),
) -> ! {
    let mut fido = CtaphidReportFrontend::new();
    let mut configured = false;
    let mut last_hid = time::now_ms();
    let mut last_cards = last_hid;
    let mut last_measurement = last_hid;
    loop {
        device.poll(&mut [hid, ccid]);
        let current = device.state() == UsbDeviceState::Configured;
        if hid.take_reset() || (configured && !current) {
            fido.on_link_lost(arbiter, INGRESS);
        }
        configured = current;
        let now = time::now_ms();
        ccid.service_with_deferred_poll(cards, &mut (), configured, true, &mut last_cards, now);
        if configured {
            hid.service_active(&mut fido, arbiter, INGRESS, &mut last_hid, now);
        }
        #[cfg(feature = "adc-3ap-task")]
        if !configured && fido.current_report().is_none() {

            fido.poll(arbiter, INGRESS);
        }
        pump();
        if now.saturating_sub(last_measurement) >= 100 {
            last_measurement = now;
            record_stack();
        }
    }
}
