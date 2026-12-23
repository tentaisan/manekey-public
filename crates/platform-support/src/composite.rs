
pub use crate::openpgp_only::{OpenPgpOnly, OpenPgpOnlyHandler, OpenPgpTransactions};
pub use crate::piv_only::{PivOnly, PivOnlyHandler, PivTransactions};
use alloc::boxed::Box;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use manekey::{
    boundary::apdu_mailbox::ApduContext,
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply, ChainedApduHandler, parse_apdu},
        apdu_router::ApduRouter,
    },
    openpgp::OpenPgpApplication,
    piv::{Interface, PivApplication},
};
#[cfg(feature = "composite-media")]
pub mod media;
#[cfg(feature = "maintenance")]
pub mod native;
#[cfg(feature = "composite-shared-snapshot")]
pub mod snapshot;





pub trait Observer<P, O> {
    fn observe(piv: &P, openpgp: &O);
}
pub struct NoObserver;
impl<P, O> Observer<P, O> for NoObserver {
    fn observe(_: &P, _: &O) {}
}

pub struct Applications<P, O, H = NoObserver> {
    pub piv: Box<P>,
    pub openpgp: Box<O>,
    active: bool,
    staged: bool,
    poisoned: bool,
    observer: PhantomData<H>,
}
impl<P, O, H: Observer<P, O>> Applications<P, O, H> {
    pub fn new(piv: Box<P>, openpgp: Box<O>) -> Self {
        Self {
            piv,
            openpgp,
            active: false,
            staged: false,
            poisoned: false,
            observer: PhantomData,
        }
    }
    pub fn observe_storage(&self) {
        H::observe(&self.piv, &self.openpgp);
    }
}


pub fn direct<P, O, H, const N: usize, const M: usize>(
    piv: Box<P>,
    openpgp: Box<O>,
) -> manekey::boundary::direct_apdu::DirectApdu<Router<P, O, H, N, M>, Applications<P, O, H>>
where
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
    H: Observer<P, O>,
{
    manekey::boundary::direct_apdu::DirectApdu::new(
        router_with_chaining_capacity::<P, O, H, N, M>(),
        Applications::new(piv, openpgp),
    )
}

impl<P: PivTransactions, O: OpenPgpTransactions, H: Observer<P, O>> ApduContext
    for Applications<P, O, H>
{
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        if self.poisoned {
            return Err(0x6581);
        }
        let parsed = parse_apdu(command)?;
        if self.active {
            return Err(0x6985);
        }
        let staged = !matches!(parsed.ins, 0x20 | 0x24 | 0x2c);
        if staged {
            self.piv.begin().map_err(|_| 0x6581u16)?;
        }
        if let Err(error) = self.openpgp.begin_apdu(command) {
            if staged {
                if self.piv.finish(false).is_err() {
                    self.poisoned = true;
                    return Err(0x6581);
                }
            }
            return Err(error);
        }
        self.staged = staged;
        self.active = true;
        Ok(())
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if !self.active {
            return Err(0x6985);
        }
        let piv = if self.staged {
            self.piv.finish(accepted).map_err(|_| 0x6581u16)
        } else {
            Ok(())
        };
        let pgp = self.openpgp.finish_apdu(accepted && piv.is_ok());
        self.staged = false;
        self.active = false;
        self.observe_storage();
        piv.and(pgp)
    }
    fn is_poisoned(&self) -> bool {
        self.poisoned
    }
}

pub struct Projection<A, B, P, O, H> {
    app: A,
    project: fn(&mut Applications<P, O, H>) -> &mut B,
    inspect: fn(&Applications<P, O, H>) -> &B,
}
impl<A: ApduHandler<B>, B, P, O, H> ApduHandler<Applications<P, O, H>>
    for Projection<A, B, P, O, H>
{
    fn handle_apdu<'a>(
        &'a mut self,
        c: &mut Applications<P, O, H>,
        command: &[u8],
    ) -> ApduOutcome<'a> {
        self.app.handle_apdu((self.project)(c), command)
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut Applications<P, O, H>) -> Option<ApduReply<'a>> {
        self.app.poll_deferred((self.project)(c))
    }
    fn response_consumed(&mut self, c: &mut Applications<P, O, H>) {
        self.app.response_consumed((self.project)(c));
    }
    fn poll_cancel(&mut self, c: &mut Applications<P, O, H>) {
        self.app.poll_cancel((self.project)(c));
    }
    fn owns_pending(&self, c: &Applications<P, O, H>) -> bool {
        self.app.owns_pending((self.inspect)(c))
    }
    fn disconnect(&mut self, c: &mut Applications<P, O, H>) {
        self.app.disconnect((self.project)(c));
    }
    fn cancel_exchange(&mut self, c: &mut Applications<P, O, H>) {
        self.app.cancel_exchange((self.project)(c));
    }
}
pub type Router<P, O, H = NoObserver, const N: usize = 4096, const M: usize = N> = ApduRouter<
    Projection<ChainedApduHandler<PivApplication<N>, M>, P, P, O, H>,
    Projection<ChainedApduHandler<OpenPgpApplication<N>, M>, O, P, O, H>,
>;
pub type IndependentRouter<
    P,
    O,
    H,
    const PN: usize,
    const PM: usize,
    const ON: usize,
    const OM: usize,
> = ApduRouter<
    Projection<ChainedApduHandler<PivApplication<PN>, PM>, P, P, O, H>,
    Projection<ChainedApduHandler<OpenPgpApplication<ON>, OM>, O, P, O, H>,
>;
pub fn router<P: manekey::piv::KeyBackend, O: manekey::openpgp::Backend, H, const N: usize>()
-> Router<P, O, H, N> {
    router_with_chaining_capacity::<P, O, H, N, N>()
}



pub fn router_with_chaining_capacity<
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
    H,
    const N: usize,
    const M: usize,
>() -> Router<P, O, H, N, M> {
    router_with_chaining_capacity_and_piv_response_limit::<P, O, H, N, M>(N)
}


pub fn init_router<P, O, H, const N: usize, const M: usize>(
    destination: &mut MaybeUninit<Router<P, O, H, N, M>>,
) -> &mut Router<P, O, H, N, M>
where
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
{
    #[inline(never)]
    fn init_piv<P, O, H, const N: usize, const M: usize>(
        destination: &mut MaybeUninit<
            Projection<ChainedApduHandler<PivApplication<N>, M>, P, P, O, H>,
        >,
    ) -> &mut Projection<ChainedApduHandler<PivApplication<N>, M>, P, P, O, H> {
        destination.write(Projection {
            app: PivApplication::new(Interface::Contact).with_chaining(),
            project: |c| &mut *c.piv,
            inspect: |c| &*c.piv,
        })
    }

    #[inline(never)]
    fn init_openpgp<P, O, H, const N: usize, const M: usize>(
        destination: &mut MaybeUninit<
            Projection<ChainedApduHandler<OpenPgpApplication<N>, M>, O, P, O, H>,
        >,
    ) -> &mut Projection<ChainedApduHandler<OpenPgpApplication<N>, M>, O, P, O, H> {
        destination.write(Projection {
            app: OpenPgpApplication::new().with_chaining(),
            project: |c| &mut *c.openpgp,
            inspect: |c| &*c.openpgp,
        })
    }

    let router = ApduRouter::init_in_place(
        destination,
        manekey::piv::AID,
        &manekey::openpgp::RID,
        init_piv,
        init_openpgp,
    )
    .expect("fixed application registrations");
    assert!(router.set_first_aliases(&[manekey::piv::VERSIONLESS_AID]));
    assert!(router.set_second_aid_prefix());
    router
}


pub fn router_with_chaining_capacity_and_piv_response_limit<
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
    H,
    const N: usize,
    const M: usize,
>(
    piv_response_limit: usize,
) -> Router<P, O, H, N, M> {
    router_with_chaining_capacity_and_response_limits::<P, O, H, N, M>(piv_response_limit, N)
}


pub fn router_with_chaining_capacity_and_response_limits<
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
    H,
    const N: usize,
    const M: usize,
>(
    piv_response_limit: usize,
    openpgp_response_limit: usize,
) -> Router<P, O, H, N, M> {
    router_with_independent_capacities::<P, O, H, N, M, N, M>(
        piv_response_limit,
        openpgp_response_limit,
    )
}


pub fn router_with_independent_capacities<
    P: manekey::piv::KeyBackend,
    O: manekey::openpgp::Backend,
    H,
    const PN: usize,
    const PM: usize,
    const ON: usize,
    const OM: usize,
>(
    piv_response_limit: usize,
    openpgp_response_limit: usize,
) -> IndependentRouter<P, O, H, PN, PM, ON, OM> {
    assert!(piv_response_limit > 0 && piv_response_limit <= PN);
    assert!(openpgp_response_limit > 0 && openpgp_response_limit <= ON);
    let mut router = ApduRouter::new(
        Projection {
            app: PivApplication::<PN>::new(Interface::Contact)
                .with_response_limit(piv_response_limit)
                .with_chaining(),
            project: |c| &mut *c.piv,
            inspect: |c| &*c.piv,
        },
        manekey::piv::AID,
        Projection {
            app: OpenPgpApplication::<ON>::new()
                .with_response_limit(openpgp_response_limit)
                .with_chaining(),
            project: |c| &mut *c.openpgp,
            inspect: |c| &*c.openpgp,
        },
        &manekey::openpgp::RID,
    )
    .expect("fixed application registrations");
    assert!(router.set_first_aliases(&[manekey::piv::VERSIONLESS_AID]));
    assert!(router.set_second_aid_prefix());
    router
}
