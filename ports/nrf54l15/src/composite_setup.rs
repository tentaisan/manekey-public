


use manekey::{
    application::ObjectError,
    authorization::{AuthorizationGrant, AuthorizationSession},
    presence::UserPresence,
};
use manekey_platform_support::{
    composite_maintenance::{NativeRequest, Shared},
    composite_setup_worker::SetupWorker,
    object_media::{deferred_commit, deferred_maintenance},
};

use crate::{
    composite_owner::Clock,
    entropy::{Nrf54EntropySource, SharedNrf54Rng},
    storage::{CompositeCandidateFlash, Nrf54SharedRram, composite_candidate_layouts},
};



pub fn poll<P: UserPresence>(
    worker: &mut SetupWorker<P>,
    queue: &Shared,
    rram: &'static Nrf54SharedRram,
    rng: SharedNrf54Rng,
    now_ms: u64,
) {
    let flash = CompositeCandidateFlash(rram);
    let (piv, pgp) = composite_candidate_layouts();
    worker.poll_with_card_authorization(
        queue,
        now_ms,
        || deferred_commit::preflight_blank_pair::<_, 4096, 8192>(&flash, piv, pgp).is_ok(),
        |request, piv, piv_grant, pgp, pgp_grant| {
            initialize(
                queue, request, flash, rng, piv, piv_grant, pgp, pgp_grant, now_ms,
            )
            .is_ok()
        },
    );
}

fn initialize(
    queue: &Shared,
    request: &NativeRequest,
    flash: CompositeCandidateFlash,
    rng: SharedNrf54Rng,
    piv: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError> {
    let (piv_layout, pgp_layout) = composite_candidate_layouts();
    deferred_maintenance::initialize_pair::<_, _, _, _, _, 4096, 3072, 8192, 6144>(
        queue,
        request,
        flash,
        piv_layout,
        pgp_layout,
        Nrf54EntropySource(rng),
        Clock,
        manekey_mbedtls_rsa::MbedRsa::new(Nrf54EntropySource(rng)),
        manekey_mbedtls_rsa::MbedRsa::new(Nrf54EntropySource(rng)),
        piv,
        piv_grant,
        pgp,
        pgp_grant,
        now_ms,
    )
}
