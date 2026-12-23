
use manekey::application::ObjectError;
use manekey::storage_region::FixedPageRegion;


use manekey_platform_support::object_media::{profiles, write_once_banks::WriteOnceBanks};
#[path = "ap_roots.rs"]
mod ap_roots;
#[cfg(any(
    any()                                       ,
    feature = "ap-existing-core-experimental"
))]
#[path = "code_flash_blank.rs"]
mod code_flash_blank;





pub const PIV_START: usize = 0x3a000;
pub const OPENPGP_START: usize = 0x3c000;
pub const CODE_END: usize = 0x40000;
const _: () = assert!(PIV_START + 2 * 4096 == OPENPGP_START);
const _: () = assert!(OPENPGP_START + 2 * 8192 == CODE_END);


#[cfg(any(
    feature = "piv-mutation-link-only",
    feature = "mpu-card-piv-mutation-link-only"
))]
pub fn piv_media_physically_blank() -> Result<bool, ObjectError> {
    use manekey_platform_support::object_media::blank_normalized::BlankCheck;
    let piv = unsafe { code_flash_blank::CodeFlash::<4096>::new() };
    for offset in (PIV_START..OPENPGP_START).step_by(8) {
        if !piv.is_blank_unit(offset as u32)? {
            return Ok(false);
        }
    }
    Ok(true)
}


#[cfg(any(
    feature = "openpgp-mutation-link-only",
    feature = "mpu-card-openpgp-mutation-link-only"
))]
pub fn openpgp_media_physically_blank() -> Result<bool, ObjectError> {
    use manekey_platform_support::object_media::blank_normalized::BlankCheck;
    let pgp = unsafe { code_flash_blank::CodeFlash::<8192>::new() };
    for offset in (OPENPGP_START..CODE_END).step_by(8) {
        if !pgp.is_blank_unit(offset as u32)? {
            return Ok(false);
        }
    }
    Ok(true)
}


#[cfg(feature = "composite-bootstrap-link-only")]
pub fn ap_media_physically_blank() -> Result<bool, ObjectError> {
    use manekey_platform_support::object_media::blank_normalized::BlankCheck;
    let piv = unsafe { code_flash_blank::CodeFlash::<4096>::new() };
    let pgp = unsafe { code_flash_blank::CodeFlash::<8192>::new() };
    for offset in (PIV_START..OPENPGP_START).step_by(8) {
        if !piv.is_blank_unit(offset as u32)? {
            return Ok(false);
        }
    }
    for offset in (OPENPGP_START..CODE_END).step_by(8) {
        if !pgp.is_blank_unit(offset as u32)? {
            return Ok(false);
        }
    }
    Ok(true)
}































#[cfg(any(
    any()                                       ,
    feature = "ap-existing-core-experimental"
))]
type Provider<const N: usize> =
    manekey_platform_support::object_media::blank_normalized::BlankNormalized<
        code_flash_blank::CodeFlash<N>,
    >;
pub type Storage<const N: usize> = manekey::application::snapshot::wrapped::compact::Compact<
    WriteOnceBanks<Provider<N>, N>,
    ApKey,
    N,
    true,
>;
#[cfg(feature = "composite-sce-ap-link-experimental")]
type ApKey = crate::sce_wrapped::WrappedAes256;
#[cfg(not(feature = "composite-sce-ap-link-experimental"))]
type ApKey = manekey::crypto_service::key_wrap::SoftwareKey;
#[cfg(feature = "composite-sce-ap-link-experimental")]
fn ap_key(key: &[u8; 32]) -> Result<ApKey, ObjectError> {
    ApKey::wrap(key).map_err(|_| ObjectError::Io)
}
#[cfg(not(feature = "composite-sce-ap-link-experimental"))]
fn ap_key(key: &[u8; 32]) -> Result<ApKey, ObjectError> {
    Ok(ApKey::new(key))
}


pub fn piv_storage(key: &[u8; 32]) -> Result<Storage<4096>, ObjectError> {








    #[cfg(any(
        any()                                       ,
        feature = "ap-existing-core-experimental"
    ))]
    let provider =
        manekey_platform_support::object_media::blank_normalized::BlankNormalized(unsafe {
            code_flash_blank::CodeFlash::new()
        });
    let banks = WriteOnceBanks::new(provider, FixedPageRegion::new(PIV_START, 4096, 2))?;
    Ok(Storage::new(
        banks,
        ap_key(key)?,
        profiles::PIV.snapshot_domain,
    ))
}


pub fn openpgp_storage(key: &[u8; 32]) -> Result<Storage<8192>, ObjectError> {








    #[cfg(any(
        any()                                       ,
        feature = "ap-existing-core-experimental"
    ))]
    let provider =
        manekey_platform_support::object_media::blank_normalized::BlankNormalized(unsafe {
            code_flash_blank::CodeFlash::new()
        });
    let banks = WriteOnceBanks::new(provider, FixedPageRegion::new(OPENPGP_START, 8192, 2))?;
    Ok(Storage::new(
        banks,
        ap_key(key)?,
        profiles::OPENPGP.snapshot_domain,
    ))
}

pub fn piv_from_master(
    master: &[u8; 32],
) -> Result<(Storage<4096>, zeroize::Zeroizing<[u8; 32]>), ObjectError> {
    let keys = ap_roots::piv(master)?;
    Ok((piv_storage(&keys.wrapping)?, keys.root))
}

pub fn openpgp_from_master(
    master: &[u8; 32],
) -> Result<(Storage<8192>, zeroize::Zeroizing<[u8; 32]>), ObjectError> {
    let keys = ap_roots::openpgp(master)?;
    Ok((openpgp_storage(&keys.wrapping)?, keys.root))
}
