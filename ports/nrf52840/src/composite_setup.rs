
#[cfg(all(feature = "up-always-present", not(any()                         )))]
compile_error!("automatic presence is restricted to the disposable setup test");
use manekey::{
    application::ObjectError,
    authorization::{AuthorizationGrant, AuthorizationSession},
    crypto_service::entropy::EntropySource,
    presence::UserPresence,
};
use manekey_platform_support::{
    composite_maintenance::{NativeRequest, Shared},
    object_media::{applications, binding::Binding},
};

use crate::{
    composite_existing,
    storage::object_media::{CandidateFlash, candidate_layouts},
    token_clock::NrfRtc1TokenClock,
};

pub type SetupWorker<P> = manekey_platform_support::composite_setup_worker::SetupWorker<P>;



pub unsafe fn poll<P: UserPresence, E: EntropySource + Clone>(
    worker: &mut SetupWorker<P>,
    queue: &Shared,
    entropy: E,
    now_ms: u64,
) {
    worker.poll_with_card_authorization(
        queue,
        now_ms,
        || {
            // SAFETY: qualification and exclusive access are required of this caller.
            let flash = unsafe { CandidateFlash::new_after_qualification() };
            let (piv, pgp) = candidate_layouts();
            applications::preflight_blank_pair(
                &flash,
                Binding::<4096, 3072>::new(piv),
                Binding::<8192, 6144>::new(pgp),
            )
            .is_ok()
        },
        |request, piv, piv_grant, pgp, pgp_grant| {
            // SAFETY: the shared worker calls this only after confirmation.
            unsafe {
                initialize(
                    queue, request, entropy, piv, piv_grant, pgp, pgp_grant, now_ms,
                )
            }
            .is_ok()
        },
    );
}

unsafe fn initialize<E: EntropySource + Clone>(
    queue: &Shared,
    request: &NativeRequest,
    entropy: E,
    piv: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    // SAFETY: the caller qualified Flash and this path follows physical presence.
    unsafe {
        composite_existing::initialize_blank_pair(
            queue,
            request,
            entropy,
            NrfRtc1TokenClock,
            piv,
            piv_grant,
            pgp,
            pgp_grant,
            now_ms,
        )
    }
}
