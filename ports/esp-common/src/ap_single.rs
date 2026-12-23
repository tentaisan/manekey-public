
extern crate alloc;

use alloc::boxed::Box;
use manekey::{application::ObjectError, crypto_service::entropy::EntropySource};
use manekey_platform_support::object_media::{applications, binding::Binding, profiles};

use crate::{
    flash_region::{EspFlashRegion, EspFlashStorageSource},
    object_flash::{EspObjectFlash, validate_disjoint_regions},
    shared_flash_storage::SharedEspFlash,
};

const BANK: usize = 8192;
const OBJECTS: usize = BANK - 64;



pub fn resolve_partition(
    flash: &SharedEspFlash<'_>,
    label: &str,
    reserved: &[EspFlashRegion],
) -> Result<EspFlashRegion, ObjectError> {
    use esp_bootloader_esp_idf::partitions::{PARTITION_TABLE_MAX_LEN, read_partition_table};

    if !matches!(label, "manekey_piv" | "manekey_pgp") || reserved.is_empty() {
        return Err(ObjectError::Denied);
    }
    flash.lock(|cell| {
        let mut flash = cell.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        let capacity = flash.capacity();
        let mut bytes = [0u8; PARTITION_TABLE_MAX_LEN];
        let table = read_partition_table(&mut *flash, &mut bytes).map_err(|_| ObjectError::Io)?;
        let mut selected = None;
        for entry in table.iter() {
            if entry.label_as_str() != label {
                continue;
            }
            if selected.is_some()
                || entry.raw_type() != 1
                || entry.is_read_only()
                || entry.is_encrypted()
            {
                return Err(ObjectError::Denied);
            }
            selected = Some(EspFlashRegion {
                base: entry.offset(),
                len: entry.len(),
                source: EspFlashStorageSource::Partition,
            });
        }
        let region = selected.ok_or(ObjectError::Denied)?;
        if region.len < 0x6000 {
            return Err(ObjectError::Denied);
        }
        validate_disjoint_regions(&[region], reserved, capacity)?;
        validate_disjoint_regions(
            &[region],
            &[EspFlashRegion {
                base: 0,
                len: 0x10000,
                source: EspFlashStorageSource::Partition,
            }],
            capacity,
        )?;
        for entry in table.iter() {
            if entry.label_as_str() == label {
                continue;
            }
            validate_disjoint_regions(
                &[region],
                &[EspFlashRegion {
                    base: entry.offset(),
                    len: entry.len(),
                    source: EspFlashStorageSource::Partition,
                }],
                capacity,
            )?;
        }
        Ok(region)
    })
}

fn binding(profile: profiles::Profile, base: u32) -> Binding<BANK, OBJECTS> {
    use manekey::storage_region::FixedPageRegion;
    Binding::new(profile.layout(
        FixedPageRegion::new(base as usize, 4096, 2),
        FixedPageRegion::new(base as usize + 8192, BANK, 2),
    ))
}

#[cfg(feature = "ap-single-piv")]
pub fn open_piv<'d, E: EntropySource, C>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
    clock: C,
) -> Result<
    Box<
        applications::Piv<
            EspObjectFlash<'d>,
            E,
            C,
            manekey::crypto_service::rsa::NoRsa,
            BANK,
            OBJECTS,
        >,
    >,
    ObjectError,
> {
    let region = resolve_partition(flash, "manekey_piv", reserved)?;
    let medium = EspObjectFlash::new(flash, region)?;
    let app = applications::open_piv(
        medium,
        binding(profiles::PIV, region.base),
        entropy,
        clock,
        manekey::crypto_service::rsa::NoRsa,
        false,
    )?;
    #[cfg(any(feature = "ap-single-hw-ecc", feature = "ap-single-hw-sha"))]
    let mut app = app;
    #[cfg(feature = "ap-single-hw-ecc")]
    app.set_p256_point(&crate::ecc_point::P256_HW);
    #[cfg(feature = "ap-single-hw-sha")]
    app.set_pin_hash(&crate::card_sha::CARD_SHA);
    Ok(app)
}

#[cfg(feature = "ap-single-openpgp")]
pub fn open_openpgp<'d, E: EntropySource>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
) -> Result<Box<applications::OpenPgpEcc<EspObjectFlash<'d>, E, BANK, OBJECTS>>, ObjectError> {
    let region = resolve_partition(flash, "manekey_pgp", reserved)?;
    let medium = EspObjectFlash::new(flash, region)?;
    let app = applications::open_existing_openpgp_ecc(
        medium,
        binding(profiles::OPENPGP, region.base),
        entropy,
    )?;
    #[cfg(any(feature = "ap-single-hw-ecc", feature = "ap-single-hw-sha"))]
    let mut app = app;
    #[cfg(feature = "ap-single-hw-ecc")]
    app.set_p256_point(&crate::ecc_point::P256_HW);
    #[cfg(feature = "ap-single-hw-sha")]
    app.set_pin_hash(&crate::card_sha::CARD_SHA);
    Ok(app)
}

#[cfg(feature = "ap-single-piv")]
pub type PivContext<'d, E, C> = manekey_platform_support::piv_only::PivOnly<
    Box<
        applications::Piv<
            EspObjectFlash<'d>,
            E,
            C,
            manekey::crypto_service::rsa::NoRsa,
            BANK,
            OBJECTS,
        >,
    >,
>;

#[cfg(feature = "ap-single-piv")]
pub type PivDirect<'d, E, C> = manekey::boundary::direct_apdu::DirectApdu<
    manekey_platform_support::composition::BoxedPivHandler<1024, 1024>,
    PivContext<'d, E, C>,
>;

#[cfg(feature = "ap-single-piv")]
pub type PivWorker<'d, E, C> = manekey::boundary::apdu_mailbox::Worker<
    manekey_platform_support::composition::BoxedPivHandler<1024, 1024>,
    PivContext<'d, E, C>,
    1024,
    1026,
>;

#[cfg(feature = "ap-single-piv")]
pub fn piv_worker<'d, E: EntropySource, C: manekey::authorization::AuthorizationClock>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
    clock: C,
) -> Result<PivWorker<'d, E, C>, ObjectError> {
    let parts = manekey_platform_support::composition::boxed_piv_parts::<_, 1024, 1024>(open_piv(
        flash, reserved, entropy, clock,
    )?);
    Ok(manekey::boundary::apdu_mailbox::Worker::new(
        parts.handler,
        parts.context,
    ))
}

#[cfg(feature = "ap-single-piv")]
pub fn piv_direct<'d, E: EntropySource, C: manekey::authorization::AuthorizationClock>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
    clock: C,
) -> Result<PivDirect<'d, E, C>, ObjectError> {
    let parts = manekey_platform_support::composition::boxed_piv_parts::<_, 1024, 1024>(open_piv(
        flash, reserved, entropy, clock,
    )?);
    Ok(manekey::boundary::direct_apdu::DirectApdu::new(
        parts.handler,
        parts.context,
    ))
}

#[cfg(feature = "ap-single-openpgp")]
pub type OpenPgpContext<'d, E> = manekey_platform_support::openpgp_only::OpenPgpOnly<
    Box<applications::OpenPgpEcc<EspObjectFlash<'d>, E, BANK, OBJECTS>>,
>;

#[cfg(feature = "ap-single-openpgp")]
pub type OpenPgpDirect<'d, E> = manekey::boundary::direct_apdu::DirectApdu<
    manekey_platform_support::composition::BoxedOpenPgpHandler<1024, 1024>,
    OpenPgpContext<'d, E>,
>;

#[cfg(feature = "ap-single-openpgp")]
pub type OpenPgpWorker<'d, E> = manekey::boundary::apdu_mailbox::Worker<
    manekey_platform_support::composition::BoxedOpenPgpHandler<1024, 1024>,
    OpenPgpContext<'d, E>,
    1024,
    1026,
>;

#[cfg(feature = "ap-single-openpgp")]
pub fn openpgp_worker<'d, E: EntropySource>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
) -> Result<OpenPgpWorker<'d, E>, ObjectError> {
    let parts = manekey_platform_support::composition::boxed_openpgp_parts::<_, 1024, 1024>(
        open_openpgp(flash, reserved, entropy)?,
    );
    Ok(manekey::boundary::apdu_mailbox::Worker::new(
        parts.handler,
        parts.context,
    ))
}

#[cfg(feature = "ap-single-openpgp")]
pub fn openpgp_direct<'d, E: EntropySource>(
    flash: &'d SharedEspFlash<'d>,
    reserved: &[EspFlashRegion],
    entropy: E,
) -> Result<OpenPgpDirect<'d, E>, ObjectError> {
    let parts = manekey_platform_support::composition::boxed_openpgp_parts::<_, 1024, 1024>(
        open_openpgp(flash, reserved, entropy)?,
    );
    Ok(manekey::boundary::direct_apdu::DirectApdu::new(
        parts.handler,
        parts.context,
    ))
}
