
use super::{Flash, applications, binding::Binding};
use crate::composite_maintenance::{Command, NativeRequest, Shared};
use alloc::boxed::Box;
use embassy_sync::blocking_mutex::raw::RawMutex;
use manekey::{
    application::{ApplicationId, ObjectError},
    authorization::{AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};

fn initialize_pins(request: &NativeRequest) -> Result<(&[u8], &[u8]), ObjectError> {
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
    Ok((&bytes[2..split], &bytes[split..*length]))
}




pub fn initialize_blank<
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
    binding: Binding<N, O>,
    entropy: E,
    rsa: R,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<Option<Box<applications::OpenPgp<F, E, R, N, O>>>, ObjectError> {
    let (user_pin, admin_pin) = initialize_pins(request)?;
    queue
        .commit_if_live(ApplicationId::OpenPgp, request.ticket, || {
            applications::initialize_blank_openpgp(
                flash, binding, entropy, rsa, user_pin, admin_pin, session, grant, now_ms,
            )
        })
        .transpose()
}


#[cfg(feature = "openpgp-ecc-media")]
pub fn initialize_blank_ecc<
    F: Flash + Clone,
    E: EntropySource,
    M: RawMutex,
    const N: usize,
    const O: usize,
>(
    queue: &Shared<M>,
    request: &NativeRequest,
    flash: F,
    binding: Binding<N, O>,
    entropy: E,
    session: &AuthorizationSession,
    grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<Option<Box<applications::OpenPgpEcc<F, E, N, O>>>, ObjectError> {
    let (user_pin, admin_pin) = initialize_pins(request)?;
    queue
        .commit_if_live(ApplicationId::OpenPgp, request.ticket, || {
            applications::initialize_blank_openpgp_ecc(
                flash, binding, entropy, user_pin, admin_pin, session, grant, now_ms,
            )
        })
        .transpose()
}
