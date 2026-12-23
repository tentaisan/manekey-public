
use super::{Flash, applications, binding::Binding};
use crate::composite_maintenance::{Command, NativeRequest, Shared};
use embassy_sync::blocking_mutex::raw::RawMutex;
use manekey::{
    application::{ApplicationId, ObjectError},
    authorization::{AuthorizationGrant, AuthorizationSession, Operation},
    crypto_service::{SignatureAlgorithm, entropy::EntropySource, rsa::RsaPrivateOperations},
};

#[derive(Clone, Copy)]
pub enum OpenPgpProfile {
    RsaAndEcc,
    #[cfg(feature = "openpgp-ecc-media")]
    EccOnly,
}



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
    piv_binding: Binding<P, PO>,
    pgp_binding: Binding<G, GO>,
    entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
    pgp_profile: OpenPgpProfile,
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
            applications::preflight_blank_pair(&flash, piv_binding, pgp_binding)?;
            initialize_fido()?;
            let mut backend = applications::open_piv(
                flash.clone(),
                piv_binding,
                entropy.clone(),
                clock,
                piv_rsa,
                true,
            )?;
            backend.initialize(
                manekey::piv::Interface::Contact,
                piv[..8].try_into().unwrap(),
                piv[8..16].try_into().unwrap(),
                piv[16..48].try_into().unwrap(),
                piv_session,
                piv_grant,
                now_ms,
            )?;
            drop(backend);
            match pgp_profile {
                OpenPgpProfile::RsaAndEcc => {
                    let backend = applications::initialize_blank_openpgp(
                        flash,
                        pgp_binding,
                        entropy,
                        pgp_rsa,
                        &openpgp[2..split],
                        &openpgp[split..*openpgp_length],
                        pgp_session,
                        pgp_grant,
                        now_ms,
                    )?;
                    drop(backend);
                }
                #[cfg(feature = "openpgp-ecc-media")]
                OpenPgpProfile::EccOnly => {
                    let backend = applications::initialize_blank_openpgp_ecc(
                        flash,
                        pgp_binding,
                        entropy,
                        &openpgp[2..split],
                        &openpgp[split..*openpgp_length],
                        pgp_session,
                        pgp_grant,
                        now_ms,
                    )?;
                    drop(backend);
                }
            }
            Ok(())
        })
        .ok_or(ObjectError::Denied)?
}
