


use core::mem::MaybeUninit;

use manekey::application::ObjectError;
use manekey_platform_support::{composite, object_media::deferred_commit};

use crate::{
    entropy::{Nrf54Entropy, SharedNrf54Rng, build_entropy},
    storage::{CompositeCandidateFlash, Nrf54SharedRram, composite_candidate_layouts},
};

pub struct Clock;
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        embassy_time::Instant::now().as_millis()
    }
}

#[cfg(not(any(feature = "nrf54-3ap-rsa-deadline", any()                                   , feature = "nrf54-tz-3ap-secure-core")))]
type Rsa = manekey_mbedtls_rsa::MbedRsa<Nrf54Entropy>;
#[cfg(any(feature = "nrf54-3ap-rsa-deadline", any()                                   , feature = "nrf54-tz-3ap-secure-core"))]
type Rsa = manekey_mbedtls_rsa::DeadlineProvider<Nrf54Entropy, fn() -> u64>;

fn rsa_provider(entropy: Nrf54Entropy) -> Rsa {
    #[cfg(not(any(feature = "nrf54-3ap-rsa-deadline", any()                                   , feature = "nrf54-tz-3ap-secure-core")))]
    {
        Rsa::new(entropy)
    }
    #[cfg(any(feature = "nrf54-3ap-rsa-deadline", any()                                   , feature = "nrf54-tz-3ap-secure-core"))]
    {
        Rsa::new(entropy, || embassy_time::Instant::now().as_millis(), 60_000)
    }
}
type Piv = deferred_commit::Piv<CompositeCandidateFlash, Nrf54Entropy, Clock, Rsa, 4096, 3072>;
type OpenPgp = deferred_commit::OpenPgp<CompositeCandidateFlash, Nrf54Entropy, Rsa, 8192, 6144>;
type Apps = composite::Applications<Piv, OpenPgp>;
type Router = composite::Router<Piv, OpenPgp, composite::NoObserver, 512>;
pub type Owner = manekey::boundary::direct_apdu::DirectApdu<Router, Apps>;
pub type TaskOwner = manekey::boundary::apdu_mailbox::Worker<Router, Apps, 1024, 1026>;




pub fn open_existing<'a>(
    destination: &'a mut MaybeUninit<Owner>,
    rram: &'static Nrf54SharedRram,
    rng: SharedNrf54Rng,
) -> Result<&'a mut Owner, ObjectError> {
    let (router, apps) = open_parts(rram, rng)?;
    Ok(Owner::init_in_place(destination, router, apps))
}

#[cfg(any(feature = "nrf54-3ap-task-candidate", any()                                 ))]
pub fn open_task<'a>(
    destination: &'a mut MaybeUninit<TaskOwner>,
    rram: &'static Nrf54SharedRram,
    rng: SharedNrf54Rng,
) -> Result<&'a mut TaskOwner, ObjectError> {
    let (router, apps) = open_parts(rram, rng)?;
    Ok(TaskOwner::init_in_place(destination, router, apps))
}

#[inline(never)]
fn open_parts(
    rram: &'static Nrf54SharedRram,
    rng: SharedNrf54Rng,
) -> Result<(Router, Apps), ObjectError> {
    let piv_entropy = build_entropy(rng).map_err(|_| ObjectError::Io)?;
    let pgp_entropy = build_entropy(rng).map_err(|_| ObjectError::Io)?;
    let piv_rsa_entropy = build_entropy(rng).map_err(|_| ObjectError::Io)?;
    let pgp_rsa_entropy = build_entropy(rng).map_err(|_| ObjectError::Io)?;
    let flash = CompositeCandidateFlash(rram);
    let (piv_layout, pgp_layout) = composite_candidate_layouts();
    #[allow(unused_mut)]
    let mut piv = deferred_commit::open_piv::<_, _, _, _, 4096, 3072>(
        flash,
        piv_layout,
        piv_entropy,
        Clock,
        rsa_provider(piv_rsa_entropy),
        false,
    )?;
    #[allow(unused_mut)]
    let mut pgp = deferred_commit::open_existing_openpgp::<_, _, _, 8192, 6144>(
        flash,
        pgp_layout,
        pgp_entropy,
        rsa_provider(pgp_rsa_entropy),
    )?;
    #[cfg(any(feature = "nrf54-3ap-hw-p256", any()                                   , feature = "nrf54-tz-3ap-secure-core"))]
    {
        static POINT: crate::crypto::CracenCardP256 = crate::crypto::CracenCardP256;
        piv.set_p256_point(&POINT);
        pgp.set_p256_point(&POINT);
    }
    #[cfg(any(feature = "nrf54-3ap-hw-sha", any()                                   , feature = "nrf54-tz-3ap-secure-core"))]
    {
        static SHA: crate::crypto::CracenCardSha256 = crate::crypto::CracenCardSha256;
        piv.set_pin_hash(&SHA);
        pgp.set_pin_hash(&SHA);
    }
    let router =
        composite::router_with_chaining_capacity::<Piv, OpenPgp, composite::NoObserver, 512, 512>();
    Ok((router, Apps::new(piv, pgp)))
}
