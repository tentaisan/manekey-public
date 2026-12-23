

use crate::composite_maintenance::{Command, NativeRequest};
use manekey::{
    application::{ApplicationId, ObjectError, snapshot::SnapshotStorage},
    authorization::{AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};

#[cfg(feature = "piv-only")]
pub fn piv<
    S: SnapshotStorage,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
    R: RsaPrivateOperations,
    const N: usize,
>(
    backend: &mut manekey::piv::p256_backend::P256Backend<S, E, C, N, R>,
    request: &NativeRequest,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    use manekey::piv::{Interface, PivApplication};
    match (&request.command, request.owner) {
        (Command::Initialize { bytes, length: 48 }, ApplicationId::Piv) => backend.initialize(
            Interface::Contact,
            bytes[..8].try_into().unwrap(),
            bytes[8..16].try_into().unwrap(),
            bytes[16..48].try_into().unwrap(),
            session,
            grant,
            now_ms,
        ),
        (Command::Reset, ApplicationId::Piv) => {
            PivApplication::<256>::new(Interface::Contact).reset(backend, session, grant, now_ms)
        }
        _ => Err(ObjectError::Denied),
    }
}

#[cfg(feature = "openpgp-only")]
pub fn openpgp<S: SnapshotStorage, E: EntropySource, R: RsaPrivateOperations, const N: usize>(
    backend: &mut manekey::openpgp::software::SoftwareBackend<S, E, R, N>,
    request: &NativeRequest,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    match (&request.command, request.owner) {
        (Command::Initialize { bytes, length }, ApplicationId::OpenPgp)
            if *length <= bytes.len()
                && (6..=127).contains(&bytes[0])
                && (8..=127).contains(&bytes[1])
                && usize::from(bytes[0]) + usize::from(bytes[1]) + 2 == *length =>
        {
            let split = 2 + usize::from(bytes[0]);
            backend.initialize_authorized(
                &bytes[2..split],
                &bytes[split..*length],
                session,
                grant,
                now_ms,
            )
        }
        (Command::Reset, ApplicationId::OpenPgp) => {
            backend.reset_authorized(session, grant, now_ms)
        }
        _ => Err(ObjectError::Denied),
    }
}
