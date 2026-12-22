




use manekey::{application::ObjectError, crypto_service::kdf::hkdf_sha256};
use manekey_platform_support::object_media::profiles::{OPENPGP, PIV, Profile};
use zeroize::Zeroizing;

pub struct Keys {
    pub root: Zeroizing<[u8; 32]>,
    pub wrapping: Zeroizing<[u8; 32]>,
}

pub struct Pair {
    pub piv: Keys,
    pub openpgp: Keys,
}

pub fn both(master: &[u8; 32]) -> Result<Pair, ObjectError> {
    Ok(Pair {
        piv: piv(master)?,
        openpgp: openpgp(master)?,
    })
}

fn derive(master: &[u8; 32], profile: Profile) -> Result<Keys, ObjectError> {
    let mut root = Zeroizing::new([0; 32]);
    hkdf_sha256(
        master,
        b"ManeKey RA4M1 AP root v1",
        &profile.root_domain,
        &mut root[..],
    )
    .map_err(|_| ObjectError::Io)?;
    let mut wrapping = Zeroizing::new([0; 32]);
    hkdf_sha256(
        &root[..],
        profile.wrapping_salt,
        b"snapshot wrapping v1",
        &mut wrapping[..],
    )
    .map_err(|_| ObjectError::Io)?;
    Ok(Keys { root, wrapping })
}

pub fn piv(master: &[u8; 32]) -> Result<Keys, ObjectError> {
    derive(master, PIV)
}

pub fn openpgp(master: &[u8; 32]) -> Result<Keys, ObjectError> {
    derive(master, OPENPGP)
}
