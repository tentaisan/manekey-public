
use manekey::{
    application::snapshot::SnapshotStorage,
    boundary::apdu_mailbox::ApduContext,
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
    frontend::apdu::{ApduHandler, ApduOutcome, ApduReply, parse_apdu},
    openpgp::software::SoftwareBackend,
};

#[cfg(feature = "openpgp-ecc-only")]
pub type EccBackend<S, E, const N: usize> =
    SoftwareBackend<S, E, manekey::crypto_service::rsa::NoRsa, N>;
#[cfg(feature = "openpgp-ecc-only")]
pub type EccHandler<const APDU: usize, const CHAIN: usize> = OpenPgpOnlyHandler<
    manekey::frontend::apdu::ChainedApduHandler<manekey::openpgp::OpenPgpApplication<APDU>, CHAIN>,
>;
#[cfg(feature = "openpgp-ecc-only")]
pub type EccDirect<S, E, const N: usize, const APDU: usize, const CHAIN: usize> =
    manekey::boundary::direct_apdu::DirectApdu<
        EccHandler<APDU, CHAIN>,
        OpenPgpOnly<EccBackend<S, E, N>>,
    >;



#[cfg(feature = "openpgp-ecc-only")]
pub fn open_existing_ecc<
    S: SnapshotStorage,
    E: EntropySource,
    const N: usize,
    const APDU: usize,
    const CHAIN: usize,
>(
    storage: S,
    root: zeroize::Zeroizing<[u8; 32]>,
    entropy: E,
) -> Result<EccDirect<S, E, N, APDU, CHAIN>, manekey::application::ObjectError> {
    let objects = manekey::application::snapshot::ObjectSnapshot::open(
        storage,
        manekey::application::ApplicationId::OpenPgp,
    )?;
    let backend = EccBackend::open_existing_ecc_only(objects, root, entropy)?;
    Ok(direct::<_, APDU, CHAIN>(backend))
}

pub trait OpenPgpTransactions {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16>;
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16>;
}
#[cfg(feature = "boxed-ap-owner")]
impl<P: OpenPgpTransactions> OpenPgpTransactions for alloc::boxed::Box<P> {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        (**self).begin_apdu(command)
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        (**self).finish_apdu(accepted)
    }
}
impl<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize>
    OpenPgpTransactions for SoftwareBackend<S, E, R, N>
{
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        SoftwareBackend::begin_apdu(self, command)
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        SoftwareBackend::finish_apdu(self, accepted)
    }
}

pub struct OpenPgpOnly<P> {
    pub openpgp: P,
    active: bool,
}
impl<P> OpenPgpOnly<P> {
    pub const fn new(openpgp: P) -> Self {
        Self {
            openpgp,
            active: false,
        }
    }
}
impl<P: OpenPgpTransactions> ApduContext for OpenPgpOnly<P> {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        parse_apdu(command)?;
        if self.active {
            return Err(0x6985);
        }
        self.openpgp.begin_apdu(command)?;
        self.active = true;
        Ok(())
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if !self.active {
            return Err(0x6985);
        }
        let result = self.openpgp.finish_apdu(accepted);
        self.active = false;
        result
    }
}

pub struct OpenPgpOnlyHandler<A>(pub A);


pub fn direct<P, const APDU: usize, const CHAIN: usize>(
    openpgp: P,
) -> manekey::boundary::direct_apdu::DirectApdu<
    OpenPgpOnlyHandler<
        manekey::frontend::apdu::ChainedApduHandler<
            manekey::openpgp::OpenPgpApplication<APDU>,
            CHAIN,
        >,
    >,
    OpenPgpOnly<P>,
> {
    let handler = OpenPgpOnlyHandler(
        manekey::openpgp::OpenPgpApplication::<APDU>::new().with_chaining::<CHAIN>(),
    );
    manekey::boundary::direct_apdu::DirectApdu::new(handler, OpenPgpOnly::new(openpgp))
}

impl<A: ApduHandler<P>, P> ApduHandler<OpenPgpOnly<P>> for OpenPgpOnlyHandler<A> {
    fn handle_apdu<'a>(&'a mut self, c: &mut OpenPgpOnly<P>, command: &[u8]) -> ApduOutcome<'a> {
        self.0.handle_apdu(&mut c.openpgp, command)
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut OpenPgpOnly<P>) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(&mut c.openpgp)
    }
    fn response_consumed(&mut self, c: &mut OpenPgpOnly<P>) {
        self.0.response_consumed(&mut c.openpgp);
    }
    fn poll_cancel(&mut self, c: &mut OpenPgpOnly<P>) {
        self.0.poll_cancel(&mut c.openpgp);
    }
    fn owns_pending(&self, c: &OpenPgpOnly<P>) -> bool {
        self.0.owns_pending(&c.openpgp)
    }
    fn disconnect(&mut self, c: &mut OpenPgpOnly<P>) {
        self.0.disconnect(&mut c.openpgp);
    }
    fn cancel_exchange(&mut self, c: &mut OpenPgpOnly<P>) {
        self.0.cancel_exchange(&mut c.openpgp);
    }
}
