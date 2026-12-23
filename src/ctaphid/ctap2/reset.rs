#[cfg(all(target_arch = "arm", target_os = "none", feature = "defmt-log"))]
use defmt::debug;
#[cfg(not(all(target_arch = "arm", target_os = "none", feature = "defmt-log")))]
macro_rules! debug {
    ($($arg:tt)*) => {};
}

use crate::ctaphid::key_store::PrivateKeyStore;
use crate::ctaphid::pin_uv_auth::PinUvAuthProvider;
use crate::ctaphid::storage::{Storage, StorageBackend};
use crate::presence::UserPresence;

use super::status;


#[cfg_attr(
    any(
        feature = "ctaphid-small-message-buffers",
        feature = "ctap-outlined-handlers",
        feature = "experimental-ml-dsa-mldsa-native"
    ),
    inline(never)
)]
pub(super) fn reset_with_keys<
    'a,
    B: StorageBackend,
    P: UserPresence,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
>(
    request: &[u8],
    storage: &mut Storage<B>,
    presence: &mut P,
    pin_uv_auth: &mut A,
    key_store: &mut K,
    buf: &'a mut [u8],
) -> &'a [u8] {
    if !request.is_empty() {
        debug!("authenticatorReset rejected payload");
        buf[0] = status::INVALID_LENGTH;
        return &buf[..1];
    }
    let admitted = pin_uv_auth.authorize_reset_request();
    pin_uv_auth.finish_reset_request();
    if !admitted {
        buf[0] = status::NOT_ALLOWED;
        return &buf[..1];
    }

    let Ok(policy) = pin_uv_auth.policy_state() else {
        buf[0] = status::OTHER;
        return &buf[..1];
    };
    let condition = crate::presence::confirmation_condition(
        crate::presence::PresenceReason::Reset,
        policy.long_touch_reset,
    );
    if !presence.wait_for_confirmation(condition) {
        debug!("authenticatorReset user presence denied");
        buf[0] = status::OPERATION_DENIED;
        return &buf[..1];
    }

    if pin_uv_auth.prepare_reset_pin_uv_auth_state().is_err() {
        buf[0] = status::OPERATION_DENIED;
        return &buf[..1];
    }

    if storage.debug_clear().is_err() {
        debug!("authenticatorReset storage clear failed");
        buf[0] = status::OPERATION_DENIED;
        return &buf[..1];
    }

    if key_store.reset_credential_keys().is_err() {
        buf[0] = status::OPERATION_DENIED;
        return &buf[..1];
    }

    if pin_uv_auth.reset_pin_uv_auth_state().is_err() {
        debug!("authenticatorReset PIN/UV state clear failed");
        buf[0] = status::OPERATION_DENIED;
        return &buf[..1];
    }

    debug!("authenticatorReset completed");
    buf[0] = status::OK;
    &buf[..1]
}
