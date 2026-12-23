
use manekey::{
    application::{ObjectError, snapshot::SnapshotStorage},
    boundary::apdu_mailbox::ApduContext,
    frontend::apdu::{ApduHandler, ApduOutcome, ApduReply, parse_apdu},
    piv::p256_backend::P256Backend,
};

pub trait PivTransactions {
    fn begin(&mut self) -> Result<(), ObjectError>;
    fn finish(&mut self, accepted: bool) -> Result<(), ObjectError>;
}
#[cfg(feature = "boxed-ap-owner")]
impl<P: PivTransactions> PivTransactions for alloc::boxed::Box<P> {
    fn begin(&mut self) -> Result<(), ObjectError> {
        (**self).begin()
    }
    fn finish(&mut self, accepted: bool) -> Result<(), ObjectError> {
        (**self).finish(accepted)
    }
}
impl<S: SnapshotStorage, E, C, const N: usize, R> PivTransactions for P256Backend<S, E, C, N, R> {
    fn begin(&mut self) -> Result<(), ObjectError> {
        self.begin_transaction()
    }
    fn finish(&mut self, accepted: bool) -> Result<(), ObjectError> {
        self.finish_transaction(accepted)
    }
}


pub struct PivOnly<P> {
    pub piv: P,
    active: bool,
    staged: bool,
}
impl<P> PivOnly<P> {
    pub const fn new(piv: P) -> Self {
        Self {
            piv,
            active: false,
            staged: false,
        }
    }
}
impl<P: PivTransactions> ApduContext for PivOnly<P> {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        let parsed = parse_apdu(command)?;
        if self.active {
            return Err(0x6985);
        }
        let staged = !matches!(parsed.ins, 0x20 | 0x24 | 0x2c);
        if staged {
            self.piv.begin().map_err(|_| 0x6581u16)?;
        }
        self.staged = staged;
        self.active = true;
        Ok(())
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if !self.active {
            return Err(0x6985);
        }
        let result = if self.staged {
            self.piv.finish(accepted).map_err(|_| 0x6581u16)
        } else {
            Ok(())
        };
        self.staged = false;
        self.active = false;
        result
    }
}

pub struct PivOnlyHandler<A>(pub A);



pub fn direct<P, const APDU: usize, const CHAIN: usize>(
    piv: P,
) -> manekey::boundary::direct_apdu::DirectApdu<
    PivOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<APDU>, CHAIN>,
    >,
    PivOnly<P>,
> {
    let handler = PivOnlyHandler(
        manekey::piv::PivApplication::<APDU>::new(manekey::piv::Interface::Contact)
            .with_chaining::<CHAIN>(),
    );
    manekey::boundary::direct_apdu::DirectApdu::new(handler, PivOnly::new(piv))
}

impl<A: ApduHandler<P>, P> ApduHandler<PivOnly<P>> for PivOnlyHandler<A> {
    fn handle_apdu<'a>(&'a mut self, c: &mut PivOnly<P>, command: &[u8]) -> ApduOutcome<'a> {
        self.0.handle_apdu(&mut c.piv, command)
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut PivOnly<P>) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(&mut c.piv)
    }
    fn response_consumed(&mut self, c: &mut PivOnly<P>) {
        self.0.response_consumed(&mut c.piv);
    }
    fn poll_cancel(&mut self, c: &mut PivOnly<P>) {
        self.0.poll_cancel(&mut c.piv);
    }
    fn owns_pending(&self, c: &PivOnly<P>) -> bool {
        self.0.owns_pending(&c.piv)
    }
    fn disconnect(&mut self, c: &mut PivOnly<P>) {
        self.0.disconnect(&mut c.piv);
    }
    fn cancel_exchange(&mut self, c: &mut PivOnly<P>) {
        self.0.cancel_exchange(&mut c.piv);
    }
}
