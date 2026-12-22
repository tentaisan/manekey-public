
use manekey::{
    application::ObjectError,
    boundary::direct_apdu::DirectApdu,
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
    ctaphid::trusted::TrustedBackend,
    frontend::{
        apdu_router::ApduRouter,
        fido_apdu::FidoApduFrontend,
        ingress::{
            IngressArbiter,
            external_apdu::{ExternalApdu, FidoGate, ccid_three_app_router},
        },
    },
};
use manekey_platform_support::{
    composite::{self, Applications, NoObserver, Router},
    object_media::{Flash, applications, binding::Binding, page_stride::PageSlots},
};

type Logical<F> = PageSlots<F, 8192, 4096>;
type Piv<F, E, C, R> = applications::Piv<Logical<F>, E, C, R, 4096, 3072>;
type OpenPgp<F, E, R> = applications::OpenPgp<Logical<F>, E, R, 8192, 6144>;
pub type ExistingRouter<F, E, C, R = NoRsa> =
    Router<Piv<F, E, C, R>, OpenPgp<F, E, R>, NoObserver, 512>;
pub type ExistingApplications<F, E, C, R = NoRsa> =
    Applications<Piv<F, E, C, R>, OpenPgp<F, E, R>>;
pub type Existing<F, E, C, R = NoRsa> = DirectApdu<
    ExistingRouter<F, E, C, R>,
    ExistingApplications<F, E, C, R>,
>;
pub type CompositeApdu<F, E, C, R = NoRsa> =
    ApduRouter<FidoApduFrontend, ExternalApdu<Existing<F, E, C, R>, 512>>;
pub type RoutedApdu<B, const N: usize = 512> = ApduRouter<FidoApduFrontend, ExternalApdu<B, N>>;




pub fn bind_backend<'a, T: TrustedBackend, B>(
    fido: T,
    reservation: &'a core::sync::atomic::AtomicBool,
    apps: B,
) -> (IngressArbiter<FidoGate<'a, T>>, RoutedApdu<B>) {
    bind_backend_with_capacity(fido, reservation, apps)
}

pub fn bind_backend_with_capacity<'a, T: TrustedBackend, B, const N: usize>(
    fido: T,
    reservation: &'a core::sync::atomic::AtomicBool,
    apps: B,
) -> (IngressArbiter<FidoGate<'a, T>>, RoutedApdu<B, N>) {
    (
        IngressArbiter::new(FidoGate::new(fido, reservation)),
        ccid_three_app_router(apps),
    )
}



pub fn bind<'a, F, E, C, T: TrustedBackend, R>(
    fido: T,
    reservation: &'a core::sync::atomic::AtomicBool,
    apps: Existing<F, E, C, R>,
) -> (IngressArbiter<FidoGate<'a, T>>, CompositeApdu<F, E, C, R>) {
    bind_backend(fido, reservation, apps)
}



pub struct Session<'a, F, E, C, T: TrustedBackend, R = NoRsa> {
    ble: crate::ble_session::Session<64>,
    arbiter: IngressArbiter<FidoGate<'a, T>>,
    apdu: CompositeApdu<F, E, C, R>,
}

impl<'a, F, E, C, T, R> Session<'a, F, E, C, T, R>
where
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
    T: TrustedBackend,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    pub fn new(
        fido: T,
        reservation: &'a core::sync::atomic::AtomicBool,
        apps: Existing<F, E, C, R>,
    ) -> Self {
        let (arbiter, apdu) = bind(fido, reservation, apps);
        Self {
            ble: crate::ble_session::Session::new(),
            arbiter,
            apdu,
        }
    }

    pub fn ble_event(
        &mut self,
        event: crate::ble_event::NormalizedEvent,
        payload: &[u8],
        handles: crate::ble_gatt::Handles,
    ) -> crate::ble_link::Delivery {
        self.ble.event(event, payload, handles)
    }

    pub fn ble_pump<X>(
        &mut self,
        transmit: impl FnMut(&[u8]) -> Result<bool, X>,
    ) -> Result<bool, crate::ble_session::PumpError<X>> {
        let ingress = manekey::frontend::ingress::IngressId::new(
            manekey::frontend::ingress::IngressKind::Ble,
            0,
        );
        self.ble.pump(&mut self.arbiter.bind(ingress), transmit)
    }

    pub fn apdu<'b>(&'b mut self, command: &[u8]) -> manekey::frontend::apdu::ApduOutcome<'b> {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.handle_apdu(&mut self.arbiter, command)
    }

    pub fn apdu_response_consumed(&mut self) {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.response_consumed(&mut self.arbiter);
    }

    pub fn apdu_poll<'b>(&'b mut self) -> Option<manekey::frontend::apdu::ApduReply<'b>> {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.poll_deferred(&mut self.arbiter)
    }

    pub fn apdu_pending(&self) -> bool {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.owns_pending(&self.arbiter)
    }

    pub fn apdu_poll_cancel(&mut self) {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.poll_cancel(&mut self.arbiter);
    }



    pub fn with_uart_fido<Output>(
        &mut self,
        f: impl FnOnce(&mut manekey::frontend::ingress::IngressBackend<'_, FidoGate<'a, T>>) -> Output,
    ) -> Output {
        let ingress = manekey::frontend::ingress::IngressId::new(
            manekey::frontend::ingress::IngressKind::Internal,
            0,
        );
        f(&mut self.arbiter.bind(ingress))
    }

    pub fn apdu_disconnect(&mut self) {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.disconnect(&mut self.arbiter);
    }

    pub fn apdu_cancel(&mut self) {
        use manekey::frontend::apdu::ApduHandler;
        self.apdu.cancel_exchange(&mut self.arbiter);
        self.apdu.poll_cancel(&mut self.arbiter);
    }
}



pub fn open_existing<
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
>(
    raw: F,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
) -> Result<Existing<F, E, C>, ObjectError> {
    let (router, apps) = open_existing_parts(raw, piv_entropy, pgp_entropy, clock)?;
    Ok(DirectApdu::new(router, apps))
}



pub fn open_existing_worker<F, E, C, const REQUEST: usize, const RESPONSE: usize>(
    raw: F,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
) -> Result<manekey::boundary::apdu_mailbox::Worker<
    ExistingRouter<F, E, C>, ExistingApplications<F, E, C>, REQUEST, RESPONSE>, ObjectError>
where
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
{
    let (router, apps) = open_existing_parts(raw, piv_entropy, pgp_entropy, clock)?;
    Ok(manekey::boundary::apdu_mailbox::Worker::new(router, apps))
}

fn open_existing_parts<F, E, C>(
    raw: F,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
) -> Result<(ExistingRouter<F, E, C>, ExistingApplications<F, E, C>), ObjectError>
where
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
{
    if raw.capacity() != (crate::composite_layout::END - crate::composite_layout::START) as usize {
        return Err(ObjectError::Denied);
    }
    let flash = Logical::new(raw)?;
    let (piv_layout, pgp_layout) = crate::composite_layout::logical_layouts();
    let piv = applications::open_piv(
        flash.clone(),
        Binding::<4096, 3072>::new(piv_layout),
        piv_entropy,
        clock,
        NoRsa,
        false,
    )?;
    let pgp = applications::open_existing_openpgp_ecc(
        flash,
        Binding::<8192, 6144>::new(pgp_layout),
        pgp_entropy,
    )?;
    Ok((
        composite::router::<_, _, NoObserver, 512>(),
        Applications::new(piv, pgp),
    ))
}
