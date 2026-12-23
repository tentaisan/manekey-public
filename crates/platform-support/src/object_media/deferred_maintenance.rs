
use super::{Flash, Layout, deferred_commit};
use crate::composite_maintenance::{Command, NativeRequest, Shared};
use alloc::boxed::Box;
use embassy_sync::blocking_mutex::raw::RawMutex;
use manekey::{
    application::{ApplicationId, ObjectError},
    authorization::{AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};




#[cfg(all(
    feature = "piv-media",
    feature = "openpgp-media",
    feature = "composite-batch-maintenance"
))]
pub fn initialize_pair<
    F,
    E,
    C,
    R,
    M,
    const P: usize,
    const PO: usize,
    const G: usize,
    const GO: usize,
>(
    queue: &Shared<M>,
    request: &NativeRequest,
    flash: F,
    piv_layout: Layout,
    pgp_layout: Layout,
    entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError>
where
    F: Flash + Clone,
    E: EntropySource + Clone,
    R: RsaPrivateOperations,
    M: RawMutex,
{
    initialize_pair_with_profile::<_, _, _, _, _, P, PO, G, GO>(
        queue,
        request,
        flash,
        piv_layout,
        pgp_layout,
        entropy,
        clock,
        piv_rsa,
        pgp_rsa,
        super::paired_maintenance::OpenPgpProfile::RsaAndEcc,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
        now_ms,
        || Ok(()),
    )
}

#[cfg(all(
    feature = "piv-media",
    feature = "openpgp-media",
    feature = "composite-batch-maintenance"
))]
pub fn initialize_pair_with_profile<
    F,
    E,
    C,
    R,
    M,
    const P: usize,
    const PO: usize,
    const G: usize,
    const GO: usize,
>(
    queue: &Shared<M>,
    request: &NativeRequest,
    flash: F,
    piv_layout: Layout,
    pgp_layout: Layout,
    entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
    pgp_profile: super::paired_maintenance::OpenPgpProfile,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    now_ms: u64,
    initialize_fido: impl FnOnce() -> Result<(), ObjectError>,
) -> Result<(), ObjectError>
where
    F: Flash + Clone,
    E: EntropySource + Clone,
    R: RsaPrivateOperations,
    M: RawMutex,
{
    use super::paired_maintenance::OpenPgpProfile;
    use manekey::{authorization::Operation, crypto_service::SignatureAlgorithm};
    let Command::InitializeComposite {
        piv,
        openpgp,
        openpgp_length,
    } = &request.command
    else {
        return Err(ObjectError::Denied);
    };
    let split = 2 + usize::from(openpgp[0]);
    if request.owner != ApplicationId::Piv
        || !manekey::piv::valid_initial_pin(piv[..8].try_into().unwrap())
        || !(6..=127).contains(&openpgp[0])
        || !(8..=127).contains(&openpgp[1])
        || split + usize::from(openpgp[1]) != *openpgp_length
        || *openpgp_length > openpgp.len()
    {
        return Err(ObjectError::Denied);
    }
    for (owner, session, grant) in [
        (ApplicationId::Piv, piv_session, &piv_grant),
        (ApplicationId::OpenPgp, pgp_session, &pgp_grant),
    ] {
        let scope = session.current().ok_or(ObjectError::Denied)?;
        if scope.application != owner
            || scope.operation != Operation::Write
            || scope.object.is_some()
        {
            return Err(ObjectError::Denied);
        }
        grant
            .validate(scope, now_ms)
            .map_err(|_| ObjectError::Denied)?;
    }
    if matches!(pgp_profile, OpenPgpProfile::RsaAndEcc)
        && !pgp_rsa.supports(SignatureAlgorithm::Rs2562048)
    {
        return Err(ObjectError::Unsupported);
    }
    queue
        .commit_if_live(request.owner, request.ticket, || {
            deferred_commit::preflight_blank_pair::<_, P, G>(&flash, piv_layout, pgp_layout)?;
            initialize_fido()?;
            let piv_backend = deferred_commit::initialize_blank_piv::<_, _, _, _, P, PO>(
                flash.clone(),
                piv_layout,
                entropy.clone(),
                clock,
                piv_rsa,
                piv[..8].try_into().unwrap(),
                piv[8..16].try_into().unwrap(),
                piv[16..48].try_into().unwrap(),
                piv_session,
                piv_grant,
                now_ms,
            )?;
            drop(piv_backend);
            match pgp_profile {
                OpenPgpProfile::RsaAndEcc => {
                    drop(deferred_commit::initialize_blank_openpgp::<_, _, _, G, GO>(
                        flash,
                        pgp_layout,
                        entropy,
                        pgp_rsa,
                        &openpgp[2..split],
                        &openpgp[split..*openpgp_length],
                        pgp_session,
                        pgp_grant,
                        now_ms,
                    )?)
                }
                #[cfg(feature = "openpgp-ecc-media")]
                OpenPgpProfile::EccOnly => {
                    drop(
                        deferred_commit::initialize_blank_openpgp_ecc::<_, _, G, GO>(
                            flash,
                            pgp_layout,
                            entropy,
                            &openpgp[2..split],
                            &openpgp[split..*openpgp_length],
                            pgp_session,
                            pgp_grant,
                            now_ms,
                        )?,
                    )
                }
            }
            Ok(())
        })
        .ok_or(ObjectError::Denied)?
}



#[cfg(feature = "piv-media")]
pub fn initialize_piv<
    F: Flash + Clone,
    E: EntropySource,
    C,
    R: RsaPrivateOperations,
    M: RawMutex,
    const N: usize,
    const O: usize,
>(
    queue: &Shared<M>,
    request: &NativeRequest,
    flash: F,
    layout: Layout,
    entropy: E,
    clock: C,
    rsa: R,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<Option<Box<deferred_commit::Piv<F, E, C, R, N, O>>>, ObjectError> {
    let Command::Initialize { bytes, length: 48 } = &request.command else {
        return Err(ObjectError::Denied);
    };
    if request.owner != ApplicationId::Piv {
        return Err(ObjectError::Denied);
    }
    queue
        .commit_if_live(ApplicationId::Piv, request.ticket, || {
            deferred_commit::initialize_blank_piv(
                flash,
                layout,
                entropy,
                clock,
                rsa,
                bytes[..8].try_into().unwrap(),
                bytes[8..16].try_into().unwrap(),
                bytes[16..48].try_into().unwrap(),
                session,
                grant,
                now_ms,
            )
        })
        .transpose()
}



#[cfg(feature = "openpgp-media")]
pub fn initialize_openpgp<
    F: Flash + Clone,
    E: EntropySource,
    R: RsaPrivateOperations,
    M: RawMutex,
    const N: usize,
    const O: usize,
>(
    queue: &Shared<M>,
    request: &NativeRequest,
    flash: F,
    layout: Layout,
    entropy: E,
    rsa: R,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<Option<Box<deferred_commit::OpenPgp<F, E, R, N, O>>>, ObjectError> {
    let Command::Initialize { bytes, length } = &request.command else {
        return Err(ObjectError::Denied);
    };
    if request.owner != ApplicationId::OpenPgp
        || *length < 2
        || *length > bytes.len()
        || !(6..=127).contains(&bytes[0])
        || !(8..=127).contains(&bytes[1])
        || usize::from(bytes[0]) + usize::from(bytes[1]) + 2 != *length
    {
        return Err(ObjectError::Denied);
    }
    let split = 2 + usize::from(bytes[0]);
    queue
        .commit_if_live(ApplicationId::OpenPgp, request.ticket, || {
            deferred_commit::initialize_blank_openpgp(
                flash,
                layout,
                entropy,
                rsa,
                &bytes[2..split],
                &bytes[split..*length],
                session,
                grant,
                now_ms,
            )
        })
        .transpose()
}
