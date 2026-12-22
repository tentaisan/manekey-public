
use manekey::{
    application::ObjectError,
    boundary::direct_apdu::DirectApdu,
    crypto_service::entropy::HmacDrbgEntropy,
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
    object_media::{applications, binding::Binding},
};
use nrf_softdevice::Softdevice;
#[cfg(any(not(any(feature = "nrf-3ap-rsa-link-probe", feature = "nrf-3ap-rsa-provider")), feature = "nrf-3ap-setup-experimental"))]
use manekey::crypto_service::rsa::NoRsa;

use crate::{
    entropy::SoftdeviceEntropy,
    storage::object_media::{CandidateFlash, candidate_layouts},
    token_clock::NrfRtc1TokenClock,
};

type Entropy = HmacDrbgEntropy<SoftdeviceEntropy>;
#[cfg(any(feature = "nrf-3ap-rsa-link-probe", feature = "nrf-3ap-rsa-provider"))]
type PivRsa = manekey_mbedtls_rsa::MbedRsa<Entropy>;
#[cfg(not(any(feature = "nrf-3ap-rsa-link-probe", feature = "nrf-3ap-rsa-provider")))]
type PivRsa = NoRsa;
type Piv = applications::Piv<CandidateFlash, Entropy, NrfRtc1TokenClock, PivRsa, 4096, 3072>;
#[cfg(feature = "nrf-composite-existing-experimental")]
type OpenPgp = applications::OpenPgp<
    CandidateFlash,
    Entropy,
    manekey_mbedtls_rsa::MbedRsa<Entropy>,
    8192,
    6144,
>;
#[cfg(not(feature = "nrf-composite-existing-experimental"))]
type OpenPgp = applications::OpenPgpEcc<CandidateFlash, Entropy, 8192, 6144>;
pub type Existing = DirectApdu<Router<Piv, OpenPgp, NoObserver, 512>, Applications<Piv, OpenPgp>>;
pub type ExistingWorker = manekey::boundary::apdu_mailbox::Worker<
    Router<Piv, OpenPgp, NoObserver, 512>,
    Applications<Piv, OpenPgp>,
    512,
    512,
>;
pub type CompositeCcid = ApduRouter<FidoApduFrontend, ExternalApdu<Existing, 512>>;





pub fn bind<'a, T: TrustedBackend>(
    fido: T,
    reserved: &'a core::sync::atomic::AtomicBool,
    apps: Existing,
) -> (IngressArbiter<FidoGate<'a, T>>, CompositeCcid) {
    (
        IngressArbiter::new(FidoGate::new(fido, reserved)),
        ccid_three_app_router(apps),
    )
}

fn entropy(sd: &'static Softdevice) -> Result<Entropy, ObjectError> {
    HmacDrbgEntropy::new(SoftdeviceEntropy::new(sd)).map_err(|_| ObjectError::Io)
}

#[cfg(all(feature = "nrf-3ap-hardware-trial", feature = "up-always-present"))]
fn report_open_error(stage: &'static str, error: ObjectError) -> ObjectError {
    use crate::board::uart_write_str;
    uart_write_str(stage);
    uart_write_str(match error {
        ObjectError::Missing => " missing\r\n",
        ObjectError::Denied => " denied\r\n",
        ObjectError::Full => " full\r\n",
        ObjectError::BufferTooSmall => " buffer\r\n",
        ObjectError::Corrupt => " corrupt\r\n",
        ObjectError::Io => " io\r\n",
        ObjectError::Unsupported => " unsupported\r\n",
    });
    error
}







#[cfg(feature = "nrf-3ap-setup-experimental")]
pub unsafe fn initialize_blank_pair<E, C>(
    queue: &manekey_platform_support::composite_maintenance::Shared,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource + Clone,
{
    use manekey_platform_support::object_media::paired_maintenance::{self, OpenPgpProfile};
    // SAFETY: qualification and exclusive access are required of this caller.
    let flash = unsafe { CandidateFlash::new_after_qualification() };
    let (piv, pgp) = candidate_layouts();
    paired_maintenance::initialize_pair(
        queue,
        request,
        flash,
        Binding::<4096, 3072>::new(piv),
        Binding::<8192, 6144>::new(pgp),
        entropy,
        clock,
        NoRsa,
        NoRsa,
        OpenPgpProfile::EccOnly,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
        now_ms,
        || Ok(()),
    )
}










unsafe fn open_parts(
    sd: &'static Softdevice,
    clock: NrfRtc1TokenClock,
    pin_hash: Option<&'static dyn manekey::crypto_service::hash::SharedSha256>,
) -> Result<
    (
        Router<Piv, OpenPgp, NoObserver, 512>,
        Applications<Piv, OpenPgp>,
    ),
    ObjectError,
> {
    // SAFETY: the caller accepts the candidate adapter's qualification and ownership contract.
    let flash = unsafe { CandidateFlash::new_after_qualification() };
    let (piv_layout, pgp_layout) = candidate_layouts();
    #[cfg(any(feature = "nrf-3ap-rsa-link-probe", feature = "nrf-3ap-rsa-provider"))]
    let piv_rsa = manekey_mbedtls_rsa::MbedRsa::new(entropy(sd)?);
    #[cfg(not(any(feature = "nrf-3ap-rsa-link-probe", feature = "nrf-3ap-rsa-provider")))]
    let piv_rsa = NoRsa;
    let piv = applications::open_piv(
        flash.clone(),
        Binding::<4096, 3072>::new(piv_layout),
        entropy(sd)?,
        clock,
        piv_rsa,
        false,
    );
    #[cfg(all(feature = "nrf-3ap-hardware-trial", feature = "up-always-present"))]
    let piv = piv.map_err(|error| report_open_error("piv open:", error));
    let mut piv = piv?;
    #[cfg(feature = "nrf-composite-existing-experimental")]
    let rsa = manekey_mbedtls_rsa::MbedRsa::new(entropy(sd)?);
    #[cfg(feature = "nrf-composite-existing-experimental")]
    let pgp = applications::open_existing_openpgp(
        flash,
        Binding::<8192, 6144>::new(pgp_layout),
        entropy(sd)?,
        rsa,
    );
    #[cfg(not(feature = "nrf-composite-existing-experimental"))]
    let pgp = applications::open_existing_openpgp_ecc(
        flash,
        Binding::<8192, 6144>::new(pgp_layout),
        entropy(sd)?,
    );
    #[cfg(all(feature = "nrf-3ap-hardware-trial", feature = "up-always-present"))]
    let pgp = pgp.map_err(|error| report_open_error("openpgp open:", error));
    let mut pgp = pgp?;
    if let Some(hash) = pin_hash {
        piv.set_pin_hash(hash);
        pgp.set_pin_hash(hash);
    }
    Ok((
        composite::router::<_, _, NoObserver, 512>(),
        Applications::<_, _, NoObserver>::new(piv, pgp),
    ))
}






pub unsafe fn open_existing(
    sd: &'static Softdevice,
    clock: NrfRtc1TokenClock,
) -> Result<Existing, ObjectError> {
    let (router, apps) = unsafe { open_parts(sd, clock, None)? };
    Ok(DirectApdu::new(router, apps))
}






pub unsafe fn open_existing_with_pin_hash(
    sd: &'static Softdevice,
    clock: NrfRtc1TokenClock,
    hash: &'static dyn manekey::crypto_service::hash::SharedSha256,
) -> Result<Existing, ObjectError> {
    let (router, apps) = unsafe { open_parts(sd, clock, Some(hash))? };
    Ok(DirectApdu::new(router, apps))
}






pub unsafe fn open_worker(
    sd: &'static Softdevice,
    clock: NrfRtc1TokenClock,
) -> Result<ExistingWorker, ObjectError> {
    let (router, apps) = unsafe { open_parts(sd, clock, None)? };
    Ok(ExistingWorker::new(router, apps))
}






pub unsafe fn open_worker_with_pin_hash(
    sd: &'static Softdevice,
    clock: NrfRtc1TokenClock,
    hash: &'static dyn manekey::crypto_service::hash::SharedSha256,
) -> Result<ExistingWorker, ObjectError> {
    let (router, apps) = unsafe { open_parts(sd, clock, Some(hash))? };
    Ok(ExistingWorker::new(router, apps))
}
