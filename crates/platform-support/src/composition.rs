






pub trait Provider {
    type Error;
    #[cfg(feature = "compose-fido")]
    type Fido: manekey::ctaphid::trusted::TrustedBackend;
    #[cfg(feature = "compose-piv")]
    type Piv: manekey::piv::KeyBackend + crate::piv_only::PivTransactions;
    #[cfg(feature = "compose-openpgp")]
    type OpenPgp: manekey::openpgp::Backend + crate::openpgp_only::OpenPgpTransactions;

    #[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
    type Observer: crate::composite::Observer<Self::Piv, Self::OpenPgp>;

    #[cfg(feature = "compose-fido")]
    fn fido(&mut self) -> Result<Self::Fido, Self::Error>;
    #[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
    fn piv(&mut self) -> Result<Self::Piv, Self::Error>;
    #[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
    fn openpgp(&mut self) -> Result<Self::OpenPgp, Self::Error>;



    #[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
    fn piv_boxed(&mut self) -> Result<alloc::boxed::Box<Self::Piv>, Self::Error>;
    #[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
    fn openpgp_boxed(&mut self) -> Result<alloc::boxed::Box<Self::OpenPgp>, Self::Error>;
}


pub const FIDO: bool = cfg!(feature = "compose-fido");
pub const PIV: bool = cfg!(feature = "compose-piv");
pub const OPENPGP: bool = cfg!(feature = "compose-openpgp");



#[cfg(all(
    feature = "boxed-ap-owner",
    any(feature = "compose-piv", feature = "compose-openpgp")
))]
pub trait BoxedCardProvider {
    type Error;
    #[cfg(feature = "compose-fido")]
    type Fido: manekey::ctaphid::trusted::TrustedBackend;
    #[cfg(feature = "compose-piv")]
    type Piv: manekey::piv::KeyBackend + crate::piv_only::PivTransactions;
    #[cfg(feature = "compose-openpgp")]
    type OpenPgp: manekey::openpgp::Backend + crate::openpgp_only::OpenPgpTransactions;
    #[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
    type Observer: crate::composite::Observer<Self::Piv, Self::OpenPgp>;
    #[cfg(feature = "compose-fido")]
    fn fido(&mut self) -> Result<Self::Fido, Self::Error>;
    #[cfg(feature = "compose-piv")]
    fn piv(&mut self) -> Result<alloc::boxed::Box<Self::Piv>, Self::Error>;
    #[cfg(feature = "compose-openpgp")]
    fn openpgp(&mut self) -> Result<alloc::boxed::Box<Self::OpenPgp>, Self::Error>;
}


pub struct CardParts<H, C> {
    pub handler: H,
    pub context: C,
}


#[cfg(feature = "boxed-ap-owner")]
pub struct DerefHandler<H>(pub H);
#[cfg(feature = "boxed-ap-owner")]
impl<P: core::ops::DerefMut, H: manekey::frontend::apdu::ApduHandler<P::Target>>
    manekey::frontend::apdu::ApduHandler<P> for DerefHandler<H>
where
    P::Target: Sized,
{
    fn handle_apdu<'a>(
        &'a mut self,
        c: &mut P,
        input: &[u8],
    ) -> manekey::frontend::apdu::ApduOutcome<'a> {
        self.0.handle_apdu(c, input)
    }
    fn poll_deferred<'a>(
        &'a mut self,
        c: &mut P,
    ) -> Option<manekey::frontend::apdu::ApduReply<'a>> {
        self.0.poll_deferred(c)
    }
    fn response_consumed(&mut self, c: &mut P) {
        self.0.response_consumed(c);
    }
    fn poll_cancel(&mut self, c: &mut P) {
        self.0.poll_cancel(c);
    }
    fn owns_pending(&self, c: &P) -> bool {
        self.0.owns_pending(c)
    }
    fn disconnect(&mut self, c: &mut P) {
        self.0.disconnect(c);
    }
    fn cancel_exchange(&mut self, c: &mut P) {
        self.0.cancel_exchange(c);
    }
}

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-piv"))]
pub type BoxedPivHandler<const N: usize, const M: usize> = crate::piv_only::PivOnlyHandler<
    DerefHandler<manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<N>, M>>,
>;

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-piv"))]
pub fn boxed_piv_handler<const N: usize, const M: usize>() -> BoxedPivHandler<N, M> {
    crate::piv_only::PivOnlyHandler(DerefHandler(
        manekey::piv::PivApplication::<N>::new(manekey::piv::Interface::Contact)
            .with_chaining::<M>(),
    ))
}

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-piv"))]
pub fn boxed_piv_parts<
    P: manekey::piv::KeyBackend + crate::piv_only::PivTransactions,
    const N: usize,
    const M: usize,
>(
    piv: alloc::boxed::Box<P>,
) -> CardParts<BoxedPivHandler<N, M>, crate::piv_only::PivOnly<alloc::boxed::Box<P>>> {
    CardParts {
        handler: boxed_piv_handler(),
        context: crate::piv_only::PivOnly::new(piv),
    }
}

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-openpgp"))]
pub type BoxedOpenPgpHandler<const N: usize, const M: usize> =
    crate::openpgp_only::OpenPgpOnlyHandler<
        DerefHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<N>, M>,
        >,
    >;

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-openpgp"))]
pub fn boxed_openpgp_handler<const N: usize, const M: usize>() -> BoxedOpenPgpHandler<N, M> {
    crate::openpgp_only::OpenPgpOnlyHandler(DerefHandler(
        manekey::openpgp::OpenPgpApplication::<N>::new().with_chaining::<M>(),
    ))
}

#[cfg(all(feature = "boxed-ap-owner", feature = "compose-openpgp"))]
pub fn boxed_openpgp_parts<
    P: manekey::openpgp::Backend + crate::openpgp_only::OpenPgpTransactions,
    const N: usize,
    const M: usize,
>(
    openpgp: alloc::boxed::Box<P>,
) -> CardParts<BoxedOpenPgpHandler<N, M>, crate::openpgp_only::OpenPgpOnly<alloc::boxed::Box<P>>> {
    CardParts {
        handler: boxed_openpgp_handler(),
        context: crate::openpgp_only::OpenPgpOnly::new(openpgp),
    }
}

#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-piv",
    not(feature = "compose-openpgp")
))]
pub type BoxedSelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::piv_only::PivOnlyHandler<
        DerefHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<N>, M>,
        >,
    >,
    crate::piv_only::PivOnly<alloc::boxed::Box<<P as BoxedCardProvider>::Piv>>,
>;
#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-openpgp",
    not(feature = "compose-piv")
))]
pub type BoxedSelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::openpgp_only::OpenPgpOnlyHandler<
        DerefHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<N>, M>,
        >,
    >,
    crate::openpgp_only::OpenPgpOnly<alloc::boxed::Box<<P as BoxedCardProvider>::OpenPgp>>,
>;
#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-piv",
    feature = "compose-openpgp"
))]
pub type BoxedSelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::composite::Router<
        <P as BoxedCardProvider>::Piv,
        <P as BoxedCardProvider>::OpenPgp,
        <P as BoxedCardProvider>::Observer,
        N,
        M,
    >,
    crate::composite::Applications<
        <P as BoxedCardProvider>::Piv,
        <P as BoxedCardProvider>::OpenPgp,
        <P as BoxedCardProvider>::Observer,
    >,
>;

#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-piv",
    not(feature = "compose-openpgp")
))]
pub fn boxed_card_parts<P: BoxedCardProvider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<BoxedSelectedParts<P, N, M>, P::Error> {
    Ok(boxed_piv_parts(provider.piv()?))
}



#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-fido",
    any(feature = "compose-piv", feature = "compose-openpgp")
))]
pub struct BoxedAssembly<'a, P: BoxedCardProvider, const N: usize, const M: usize> {
    pub fido: manekey::frontend::ingress::external_apdu::FidoGate<'a, P::Fido>,
    pub card: BoxedSelectedParts<P, N, M>,
}

#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-fido",
    any(feature = "compose-piv", feature = "compose-openpgp")
))]
pub fn assemble_boxed<'a, P: BoxedCardProvider, const N: usize, const M: usize>(
    provider: &mut P,
    reservation: &'a core::sync::atomic::AtomicBool,
) -> Result<BoxedAssembly<'a, P, N, M>, P::Error> {
    let fido = provider.fido()?;
    let card = boxed_card_parts(provider)?;
    Ok(BoxedAssembly {
        fido: fido_gate(fido, reservation),
        card,
    })
}
#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-openpgp",
    not(feature = "compose-piv")
))]
pub fn boxed_card_parts<P: BoxedCardProvider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<BoxedSelectedParts<P, N, M>, P::Error> {
    Ok(boxed_openpgp_parts(provider.openpgp()?))
}
#[cfg(all(
    feature = "boxed-ap-owner",
    feature = "compose-piv",
    feature = "compose-openpgp"
))]
pub fn boxed_card_parts<P: BoxedCardProvider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<BoxedSelectedParts<P, N, M>, P::Error> {
    let context = crate::composite::Applications::<_, _, P::Observer>::new(
        provider.piv()?,
        provider.openpgp()?,
    );
    context.observe_storage();
    Ok(CardParts {
        handler: crate::composite::router_with_chaining_capacity::<_, _, P::Observer, N, M>(),
        context,
    })
}
impl<H, C> CardParts<H, C> {
    pub fn into_direct(self) -> manekey::boundary::direct_apdu::DirectApdu<H, C> {
        manekey::boundary::direct_apdu::DirectApdu::new(self.handler, self.context)
    }
}
impl<H: manekey::frontend::apdu::ApduHandler<C>, C: manekey::boundary::apdu_mailbox::ApduContext>
    CardParts<H, C>
{

    pub fn into_worker<const R: usize, const S: usize>(
        self,
    ) -> manekey::boundary::apdu_mailbox::Worker<H, C, R, S> {
        manekey::boundary::apdu_mailbox::Worker::new(self.handler, self.context)
    }
}

#[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
pub type SelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::piv_only::PivOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<N>, M>,
    >,
    crate::piv_only::PivOnly<<P as Provider>::Piv>,
>;
#[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
pub type SelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::openpgp_only::OpenPgpOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<N>, M>,
    >,
    crate::openpgp_only::OpenPgpOnly<<P as Provider>::OpenPgp>,
>;
#[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
pub type SelectedParts<P, const N: usize, const M: usize> = CardParts<
    crate::composite::Router<
        <P as Provider>::Piv,
        <P as Provider>::OpenPgp,
        <P as Provider>::Observer,
        N,
        M,
    >,
    crate::composite::Applications<
        <P as Provider>::Piv,
        <P as Provider>::OpenPgp,
        <P as Provider>::Observer,
    >,
>;

#[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
pub fn card_parts<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<SelectedParts<P, N, M>, P::Error> {
    Ok(CardParts {
        handler: crate::piv_only::PivOnlyHandler(
            manekey::piv::PivApplication::<N>::new(manekey::piv::Interface::Contact)
                .with_chaining::<M>(),
        ),
        context: crate::piv_only::PivOnly::new(provider.piv()?),
    })
}
#[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
pub fn card_parts<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<SelectedParts<P, N, M>, P::Error> {
    Ok(CardParts {
        handler: crate::openpgp_only::OpenPgpOnlyHandler(
            manekey::openpgp::OpenPgpApplication::<N>::new().with_chaining::<M>(),
        ),
        context: crate::openpgp_only::OpenPgpOnly::new(provider.openpgp()?),
    })
}
#[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
pub fn card_parts<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<SelectedParts<P, N, M>, P::Error> {
    let piv = provider.piv_boxed()?;
    let openpgp = provider.openpgp_boxed()?;
    let context = crate::composite::Applications::<_, _, P::Observer>::new(piv, openpgp);
    context.observe_storage();
    Ok(CardParts {
        handler: crate::composite::router_with_chaining_capacity::<_, _, P::Observer, N, M>(),
        context,
    })
}

#[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
pub type SelectedCard<P, const N: usize, const M: usize> =
    manekey::boundary::direct_apdu::DirectApdu<
        crate::piv_only::PivOnlyHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<N>, M>,
        >,
        crate::piv_only::PivOnly<<P as Provider>::Piv>,
    >;
#[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
pub type SelectedCard<P, const N: usize, const M: usize> =
    manekey::boundary::direct_apdu::DirectApdu<
        crate::openpgp_only::OpenPgpOnlyHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<N>, M>,
        >,
        crate::openpgp_only::OpenPgpOnly<<P as Provider>::OpenPgp>,
    >;
#[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
pub type SelectedCard<P, const N: usize, const M: usize> =
    manekey::boundary::direct_apdu::DirectApdu<
        crate::composite::Router<
            <P as Provider>::Piv,
            <P as Provider>::OpenPgp,
            <P as Provider>::Observer,
            N,
            M,
        >,
        crate::composite::Applications<
            <P as Provider>::Piv,
            <P as Provider>::OpenPgp,
            <P as Provider>::Observer,
        >,
    >;



pub struct Assembly<'a, P: Provider, const N: usize, const M: usize> {
    #[cfg(all(
        feature = "compose-fido",
        any(feature = "compose-piv", feature = "compose-openpgp")
    ))]
    pub fido: manekey::frontend::ingress::external_apdu::FidoGate<'a, P::Fido>,
    #[cfg(all(
        feature = "compose-fido",
        not(any(feature = "compose-piv", feature = "compose-openpgp"))
    ))]
    pub fido: P::Fido,
    #[cfg(any(feature = "compose-piv", feature = "compose-openpgp"))]
    pub card: SelectedParts<P, N, M>,
    marker: core::marker::PhantomData<&'a P>,
}



pub fn assemble<'a, P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
    reservation: &'a core::sync::atomic::AtomicBool,
) -> Result<Assembly<'a, P, N, M>, P::Error> {
    #[cfg(not(all(
        feature = "compose-fido",
        any(feature = "compose-piv", feature = "compose-openpgp")
    )))]
    let _ = reservation;
    #[cfg(feature = "compose-fido")]
    let fido = provider.fido()?;
    #[cfg(any(feature = "compose-piv", feature = "compose-openpgp"))]
    let card = card_parts::<P, N, M>(provider)?;
    #[cfg(all(
        feature = "compose-fido",
        any(feature = "compose-piv", feature = "compose-openpgp")
    ))]
    let fido = fido_gate(fido, reservation);
    Ok(Assembly {
        #[cfg(feature = "compose-fido")]
        fido,
        #[cfg(any(feature = "compose-piv", feature = "compose-openpgp"))]
        card,
        marker: core::marker::PhantomData,
    })
}


#[cfg(not(any(feature = "compose-piv", feature = "compose-openpgp")))]
pub fn card<P: Provider, const N: usize, const M: usize>(_: &mut P) -> Result<(), P::Error> {
    Ok(())
}


#[cfg(feature = "compose-fido")]
pub fn fido<P: Provider>(provider: &mut P) -> Result<P::Fido, P::Error> {
    provider.fido()
}


#[cfg(all(
    feature = "compose-fido",
    any(feature = "compose-piv", feature = "compose-openpgp")
))]
pub fn fido_gate<'a, T: manekey::ctaphid::trusted::TrustedBackend>(
    backend: T,
    reservation: &'a core::sync::atomic::AtomicBool,
) -> manekey::frontend::ingress::external_apdu::FidoGate<'a, T> {
    manekey::frontend::ingress::external_apdu::FidoGate::new(backend, reservation)
}

#[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
pub fn card<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<
    manekey::boundary::direct_apdu::DirectApdu<
        crate::piv_only::PivOnlyHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<N>, M>,
        >,
        crate::piv_only::PivOnly<P::Piv>,
    >,
    P::Error,
> {
    Ok(card_parts::<P, N, M>(provider)?.into_direct())
}

#[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
pub fn card<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<
    manekey::boundary::direct_apdu::DirectApdu<
        crate::openpgp_only::OpenPgpOnlyHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<N>, M>,
        >,
        crate::openpgp_only::OpenPgpOnly<P::OpenPgp>,
    >,
    P::Error,
> {
    Ok(card_parts::<P, N, M>(provider)?.into_direct())
}

#[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
pub fn card<P: Provider, const N: usize, const M: usize>(
    provider: &mut P,
) -> Result<
    manekey::boundary::direct_apdu::DirectApdu<
        crate::composite::Router<P::Piv, P::OpenPgp, P::Observer, N, M>,
        crate::composite::Applications<P::Piv, P::OpenPgp, P::Observer>,
    >,
    P::Error,
> {
    Ok(card_parts::<P, N, M>(provider)?.into_direct())
}



#[cfg(all(
    feature = "compose-fido",
    any(feature = "compose-piv", feature = "compose-openpgp")
))]
pub fn fido_card_router<H>(
    external: H,
) -> manekey::frontend::apdu_router::ApduRouter<manekey::frontend::fido_apdu::FidoApduFrontend, H> {
    use manekey::frontend::ingress::external_apdu::{ExternalCardApps, ccid_fido_card_router};
    #[cfg(all(feature = "compose-piv", feature = "compose-openpgp"))]
    let apps = ExternalCardApps::PivAndOpenPgp;
    #[cfg(all(feature = "compose-piv", not(feature = "compose-openpgp")))]
    let apps = ExternalCardApps::Piv;
    #[cfg(all(feature = "compose-openpgp", not(feature = "compose-piv")))]
    let apps = ExternalCardApps::OpenPgp;
    ccid_fido_card_router(external, apps)
}
