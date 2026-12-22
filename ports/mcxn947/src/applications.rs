
use manekey::{
    application::ObjectError,
    authorization::AuthorizationClock,
    boundary::direct_apdu::DirectApdu,
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
};
use manekey_platform_support::{composite, object_media::deferred_commit};

use crate::media::{InternalFlash, Media, OPENPGP, PIV, SNAPSHOT_BYTES};

const OBJECTS: usize = SNAPSHOT_BYTES - 64;
const APDU: usize = 4096;

#[cfg(not(all(feature = "firmware", target_os = "none")))]
type Piv<I, E, C> = deferred_commit::Piv<Media<I>, E, C, NoRsa, SNAPSHOT_BYTES, OBJECTS>;
#[cfg(not(all(feature = "firmware", target_os = "none")))]
type OpenPgp<I, E> = deferred_commit::OpenPgp<Media<I>, E, NoRsa, SNAPSHOT_BYTES, OBJECTS>;
#[cfg(all(feature = "firmware", target_os = "none"))]
type Banks<I> = deferred_commit::DeferredCommitBanks<Media<I>, SNAPSHOT_BYTES>;
#[cfg(all(feature = "firmware", target_os = "none"))]
type Wrapped<I> = manekey::application::snapshot::wrapped::WrappedSnapshot<
    Banks<I>,
    crate::firmware::ElsWrappingKey,
    SNAPSHOT_BYTES,
>;
#[cfg(all(feature = "firmware", target_os = "none"))]
type Piv<I, E, C> = manekey::piv::p256_backend::P256Backend<Wrapped<I>, E, C, OBJECTS>;
#[cfg(all(feature = "firmware", target_os = "none"))]
type OpenPgp<I, E> = manekey::openpgp::software::SoftwareBackend<Wrapped<I>, E, NoRsa, OBJECTS>;
type Context<I, E, C> = composite::Applications<Piv<I, E, C>, OpenPgp<I, E>>;
type Router<I, E, C> = composite::Router<Piv<I, E, C>, OpenPgp<I, E>, composite::NoObserver, APDU>;
pub(crate) type Owner<I, E, C> = DirectApdu<Router<I, E, C>, Context<I, E, C>>;


#[inline(never)]
#[allow(unused_mut)]
pub(crate) fn open_existing<I, E, C>(
    flash: Media<I>,
    mut piv_entropy: E,
    mut pgp_entropy: E,
    clock: C,
) -> Result<Owner<I, E, C>, ObjectError>
where
    I: InternalFlash + Copy,
    E: EntropySource,
    C: AuthorizationClock,
{
    #[cfg(not(all(feature = "firmware", target_os = "none")))]
    {
        let piv = deferred_commit::open_piv(flash, PIV, piv_entropy, clock, NoRsa, false)?;
        let pgp = deferred_commit::open_existing_openpgp_ecc(flash, OPENPGP, pgp_entropy)?;
        Ok(composite::direct(piv, pgp))
    }
    #[cfg(all(feature = "firmware", target_os = "none"))]
    {
        use crate::firmware::{ELS, ElsWrappingKey};
        use alloc::boxed::Box;
        use manekey::application::snapshot::ObjectSnapshot;

        let (piv_media, piv_root) =
            deferred_commit::prepare_with_key(flash, &mut piv_entropy, false, PIV, |key| {
                Ok(ElsWrappingKey(key))
            })?;
        let mut piv = Box::new(Piv::new(
            ObjectSnapshot::open(piv_media, PIV.owner)?,
            piv_root,
            piv_entropy,
            clock,
        ));
        let (pgp_media, pgp_root) =
            deferred_commit::prepare_with_key(flash, &mut pgp_entropy, false, OPENPGP, |key| {
                Ok(ElsWrappingKey(key))
            })?;
        let mut pgp = Box::new(OpenPgp::open_existing_ecc_only(
            ObjectSnapshot::open(pgp_media, OPENPGP.owner)?,
            pgp_root,
            pgp_entropy,
        )?);
        piv.set_p256_point(&ELS);
        pgp.set_p256_point(&ELS);
        piv.set_p256_signer(&ELS);
        pgp.set_p256_signer(&ELS);
        piv.set_pin_hash(&ELS);
        pgp.set_pin_hash(&ELS);
        piv.set_admin_aes(&ELS);
        Ok(composite::direct(piv, pgp))
    }
}
