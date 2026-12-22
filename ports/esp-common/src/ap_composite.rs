
#[cfg(any(
    not(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw")),
    feature = "ap-three-app-setup"
))]
use manekey::crypto_service::rsa::NoRsa;
use manekey::{application::ObjectError, crypto_service::entropy::EntropySource};
use manekey_platform_support::{
    composite::{Applications, NoObserver},
    object_media::{applications, binding::Binding, profiles},
};

use crate::{
    flash_region::EspFlashRegion,
    object_flash::{EspObjectFlash, validate_disjoint_regions},
};
use manekey_platform_support::object_media::Flash;



pub fn resolve_media_partitions(
    flash: &crate::shared_flash_storage::SharedEspFlash<'_>,
    reserved: &[EspFlashRegion],
) -> Result<[EspFlashRegion; 2], ObjectError> {
    use crate::flash_region::EspFlashStorageSource;
    use esp_bootloader_esp_idf::partitions::{PARTITION_TABLE_MAX_LEN, read_partition_table};

    flash.lock(|cell| {
        let mut flash = cell.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        let capacity = flash.capacity();
        let mut bytes = [0u8; PARTITION_TABLE_MAX_LEN];
        let table = read_partition_table(&mut *flash, &mut bytes).map_err(|_| ObjectError::Io)?;
        let mut selected = [None, None];
        for entry in table.iter() {
            let index = match entry.label_as_str() {
                "manekey_piv" => 0,
                "manekey_pgp" => 1,
                _ => continue,
            };
            if selected[index].is_some()
                || entry.raw_type() != 1
                || entry.is_read_only()
                || entry.is_encrypted()
            {
                return Err(ObjectError::Denied);
            }
            selected[index] = Some(EspFlashRegion {
                base: entry.offset(),
                len: entry.len(),
                source: EspFlashStorageSource::Partition,
            });
        }
        let regions = [
            selected[0].ok_or(ObjectError::Denied)?,
            selected[1].ok_or(ObjectError::Denied)?,
        ];
        validate_disjoint_regions(&regions, reserved, capacity)?;
        validate_disjoint_regions(
            &regions,
            &[EspFlashRegion {
                base: 0,
                len: 0x10000,
                source: EspFlashStorageSource::Partition,
            }],
            capacity,
        )?;
        for entry in table.iter() {
            if matches!(entry.label_as_str(), "manekey_piv" | "manekey_pgp") {
                continue;
            }
            validate_disjoint_regions(
                &regions,
                &[EspFlashRegion {
                    base: entry.offset(),
                    len: entry.len(),
                    source: EspFlashStorageSource::Partition,
                }],
                capacity,
            )?;
        }
        Ok(regions)
    })
}




#[cfg(feature = "ap-three-app-setup")]
pub fn initialize_pair<'d, E, C, const N: usize, const S: usize>(
    flash: &'d crate::shared_flash_storage::SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    queue: &manekey_platform_support::composite_maintenance::Shared,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    entropy: E,
    clock: C,
    piv_session: &manekey::authorization::AuthorizationSession,
    piv_grant: manekey::authorization::AuthorizationGrant,
    pgp_session: &manekey::authorization::AuthorizationSession,
    pgp_grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError>
where
    E: EntropySource + Clone,
{
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::paired_maintenance::{self, OpenPgpProfile};

    let [piv, pgp] = resolve_media_partitions(flash, reserved)?;
    // The common initializer receives one bounded adapter. Do not widen it
    // across a gap that might contain unrelated or future allocations.
    let required = N
        .checked_mul(2)
        .and_then(|n| n.checked_add(8192))
        .ok_or(ObjectError::Denied)?;
    if (piv.len as usize) < required
        || (pgp.len as usize) < required
        || piv.base.checked_add(piv.len) != Some(pgp.base)
    {
        return Err(ObjectError::Denied);
    }
    let region = EspFlashRegion {
        base: piv.base,
        len: piv.len.checked_add(pgp.len).ok_or(ObjectError::Denied)?,
        source: piv.source,
    };
    let media = EspObjectFlash::new(flash, region)?;
    let binding = |profile: profiles::Profile, base: u32| {
        Binding::<N, S>::new(profile.layout(
            FixedPageRegion::new(base as usize, 4096, 2),
            FixedPageRegion::new(base as usize + 8192, N, 2),
        ))
    };
    paired_maintenance::initialize_pair(
        queue,
        request,
        media,
        binding(profiles::PIV, piv.base),
        binding(profiles::OPENPGP, pgp.base),
        entropy,
        clock,
        NoRsa,
        NoRsa,
        OpenPgpProfile::EccOnly,
        piv_session,
        piv_grant,
        pgp_session,
        pgp_grant,
        now_ms,
        || Ok(()),
    )
}

#[cfg(not(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw")))]
pub type Apps<'d, P, O, C, const N: usize, const S: usize> = Applications<
    applications::Piv<EspObjectFlash<'d>, P, C, NoRsa, N, S>,
    applications::OpenPgpEcc<EspObjectFlash<'d>, O, N, S>,
    NoObserver,
>;

#[cfg(all(
    any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"),
    not(feature = "ap-rsa-hw-cooperative-base")
))]
type EspRsa = manekey_mbedtls_rsa::MbedRsa<crate::entropy::EspEntropy>;
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
type EspRsa = manekey_mbedtls_rsa::CooperativeProvider<crate::entropy::EspEntropy, fn() -> bool>;
#[cfg(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"))]
pub type Apps<'d, P, O, C, const N: usize, const S: usize> = Applications<
    applications::Piv<EspObjectFlash<'d>, P, C, EspRsa, N, S>,
    applications::OpenPgp<EspObjectFlash<'d>, O, EspRsa, N, S>,
    NoObserver,
>;

#[cfg(not(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw")))]
pub type AppRouter<
    'd,
    P,
    O,
    C,
    const N: usize,
    const S: usize,
    const RESPONSE: usize,
    const CHAIN: usize,
> = manekey_platform_support::composite::Router<
    applications::Piv<EspObjectFlash<'d>, P, C, NoRsa, N, S>,
    applications::OpenPgpEcc<EspObjectFlash<'d>, O, N, S>,
    NoObserver,
    RESPONSE,
    CHAIN,
>;

#[cfg(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"))]
pub type AppRouter<
    'd,
    P,
    O,
    C,
    const N: usize,
    const S: usize,
    const RESPONSE: usize,
    const CHAIN: usize,
> = manekey_platform_support::composite::Router<
    applications::Piv<EspObjectFlash<'d>, P, C, EspRsa, N, S>,
    applications::OpenPgp<EspObjectFlash<'d>, O, EspRsa, N, S>,
    NoObserver,
    RESPONSE,
    CHAIN,
>;

#[cfg(all(
    any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"),
    not(feature = "ap-rsa-hw-cooperative-base")
))]
fn rsa_provider() -> EspRsa {
    manekey_mbedtls_rsa::MbedRsa::new(crate::entropy::build_trng_entropy())
}
#[cfg(feature = "ap-rsa-hw-cooperative-base")]
fn rsa_provider(live: fn() -> bool) -> EspRsa {
    manekey_mbedtls_rsa::CooperativeProvider::new(crate::entropy::build_trng_entropy(), live)
}


pub fn worker<
    'd,
    P: EntropySource,
    O: EntropySource,
    C: manekey::authorization::AuthorizationClock,
    const N: usize,
    const S: usize,
    const RESPONSE: usize,
    const CHAIN: usize,
    const REQUEST: usize,
    const MAILBOX_RESPONSE: usize,
>(
    apps: Apps<'d, P, O, C, N, S>,
) -> manekey::boundary::apdu_mailbox::Worker<
    AppRouter<'d, P, O, C, N, S, RESPONSE, CHAIN>,
    Apps<'d, P, O, C, N, S>,
    REQUEST,
    MAILBOX_RESPONSE,
> {
    manekey::boundary::apdu_mailbox::Worker::new(
        manekey_platform_support::composite::router_with_chaining_capacity(),
        apps,
    )
}


#[inline(never)]
pub fn open_existing<'d, P: EntropySource, O: EntropySource, C, const N: usize, const S: usize>(
    piv_flash: EspObjectFlash<'d>,
    piv_binding: Binding<N, S>,
    piv_entropy: P,
    clock: C,
    pgp_flash: EspObjectFlash<'d>,
    pgp_binding: Binding<N, S>,
    pgp_entropy: O,
    reserved: &[EspFlashRegion],
    #[cfg(feature = "ap-rsa-hw-cooperative-base")] rsa_live: fn() -> bool,
) -> Result<Apps<'d, P, O, C, N, S>, ObjectError> {
    validate_disjoint_regions(
        &[piv_flash.region(), pgp_flash.region()],
        reserved,
        piv_flash.capacity(),
    )?;
    if !piv_flash.shares_flash_with(&pgp_flash) || pgp_flash.capacity() != piv_flash.capacity() {
        return Err(ObjectError::Denied);
    }
    let piv_layout = piv_binding.layout();
    let profile = profiles::PIV;
    if piv_layout.owner != profile.owner
        || piv_layout.root_domain != profile.root_domain
        || piv_layout.snapshot_domain != profile.snapshot_domain
        || piv_layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    #[allow(unused_mut)]
    let mut piv = applications::open_piv(
        piv_flash,
        piv_binding,
        piv_entropy,
        clock,
        {
            #[cfg(all(
                any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"),
                not(feature = "ap-rsa-hw-cooperative-base")
            ))]
            {
                rsa_provider()
            }
            #[cfg(feature = "ap-rsa-hw-cooperative-base")]
            {
                rsa_provider(rsa_live)
            }
            #[cfg(not(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw")))]
            {
                NoRsa
            }
        },
        false,
    )?;
    #[cfg(feature = "ap-shared-hw-aes-base")]
    #[cfg(not(feature = "c2-software-piv-aes"))]
    piv.set_admin_aes(&crate::crypto::PIV_ADMIN_AES);
    #[cfg(not(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw")))]
    let pgp = applications::open_existing_openpgp_ecc(pgp_flash, pgp_binding, pgp_entropy)?;
    #[cfg(any(feature = "ap-rsa-mbedtls-base", feature = "pmp-ap-rsa-hw"))]
    let pgp = applications::open_existing_openpgp(pgp_flash, pgp_binding, pgp_entropy, {
        #[cfg(not(feature = "ap-rsa-hw-cooperative-base"))]
        {
            rsa_provider()
        }
        #[cfg(feature = "ap-rsa-hw-cooperative-base")]
        {
            rsa_provider(rsa_live)
        }
    })?;
    Ok(Applications::new(piv, pgp))
}
