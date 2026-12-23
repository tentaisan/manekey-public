
use super::Applications;
use crate::composite_maintenance::NativeRequest;
use manekey::{
    application::{ApplicationId, ObjectError, snapshot::SnapshotStorage},
    authorization::{AuthorizationClock, AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
    openpgp::software::SoftwareBackend,
    piv::p256_backend::P256Backend,
};

pub fn execute<
    S: SnapshotStorage,
    E: EntropySource,
    C: AuthorizationClock,
    R: RsaPrivateOperations,
    H,
    const N: usize,
>(
    apps: &mut Applications<P256Backend<S, E, C, N, R>, SoftwareBackend<S, E, R, N>, H>,
    request: &NativeRequest,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    execute_mixed(apps, request, session, grant, now_ms)
}


pub fn execute_mixed<
    S: SnapshotStorage,
    E: EntropySource,
    C: AuthorizationClock,
    P: RsaPrivateOperations,
    O: RsaPrivateOperations,
    H,
    const N: usize,
>(
    apps: &mut Applications<P256Backend<S, E, C, N, P>, SoftwareBackend<S, E, O, N>, H>,
    request: &NativeRequest,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    match request.owner {
        ApplicationId::Piv => {
            crate::native_maintenance::piv(&mut apps.piv, request, session, grant, now_ms)
        }
        ApplicationId::OpenPgp => {
            crate::native_maintenance::openpgp(&mut apps.openpgp, request, session, grant, now_ms)
        }
        _ => Err(ObjectError::Denied),
    }
}
