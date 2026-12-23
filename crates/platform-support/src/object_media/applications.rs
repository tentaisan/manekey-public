
use super::{Flash, PreparedMedia, binding::Binding};
use alloc::boxed::Box;
use manekey::{
    application::ObjectError,
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};

#[cfg(feature = "openpgp-media")]
use manekey::openpgp::software::SoftwareBackend;
#[cfg(feature = "piv-media")]
use manekey::piv::p256_backend::P256Backend;

#[cfg(feature = "piv-media")]
pub type Piv<F, E, C, R, const N: usize, const O: usize> =
    P256Backend<PreparedMedia<F, N>, E, C, O, R>;
#[cfg(feature = "openpgp-media")]
pub type OpenPgp<F, E, R, const N: usize, const O: usize> =
    SoftwareBackend<PreparedMedia<F, N>, E, R, O>;
#[cfg(feature = "openpgp-ecc-media")]
pub type OpenPgpEcc<F, E, const N: usize, const O: usize> =
    OpenPgp<F, E, manekey::crypto_service::rsa::NoRsa, N, O>;

#[cfg(feature = "piv-media")]
#[inline(never)]
pub fn open_piv<
    F: Flash + Clone,
    E: EntropySource,
    C,
    R: RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    clock: C,
    rsa: R,
    setup: bool,
) -> Result<Box<Piv<F, E, C, R, N, O>>, ObjectError> {
    let (objects, root) = binding.open(flash, &mut entropy, setup)?;
    Ok(Box::new(
        P256Backend::new(objects, root, entropy, clock).with_rsa(rsa),
    ))
}




#[cfg(feature = "piv-media")]
#[inline(never)]
pub fn initialize_blank_piv<
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
    R: RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    clock: C,
    rsa: R,
    pin: &[u8; 8],
    puk: &[u8; 8],
    admin_key: &[u8; 32],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<Box<Piv<F, E, C, R, N, O>>, ObjectError> {
    use manekey::{application::ApplicationId, authorization::Operation, piv::Interface};
    let scope = session.current().ok_or(ObjectError::Denied)?;
    if scope.application != ApplicationId::Piv
        || scope.operation != Operation::Write
        || scope.object.is_some()
    {
        return Err(ObjectError::Denied);
    }
    grant
        .validate(scope, now_ms)
        .map_err(|_| ObjectError::Denied)?;
    preflight_blank_piv(&flash, binding)?;
    let (objects, root) = binding.open(flash, &mut entropy, true)?;
    let mut app = Box::new(P256Backend::new(objects, root, entropy, clock).with_rsa(rsa));
    app.initialize(
        Interface::Contact,
        pin,
        puk,
        admin_key,
        session,
        grant,
        now_ms,
    )?;
    Ok(app)
}

#[cfg(feature = "openpgp-media")]
#[inline(never)]
pub fn open_openpgp<
    F: Flash + Clone,
    E: EntropySource,
    R: RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    rsa: R,
    setup: bool,
) -> Result<Box<OpenPgp<F, E, R, N, O>>, ObjectError> {
    let (objects, root) = binding.open(flash, &mut entropy, setup)?;
    Ok(Box::new(if setup {
        SoftwareBackend::open(objects, root, entropy, rsa)?
    } else {
        SoftwareBackend::open_existing(objects, root, entropy, rsa)?
    }))
}


#[cfg(feature = "openpgp-media")]
#[inline(never)]
pub fn open_existing_openpgp<
    F: Flash + Clone,
    E: EntropySource,
    R: RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    rsa: R,
) -> Result<Box<OpenPgp<F, E, R, N, O>>, ObjectError> {
    let (objects, root) = binding.open(flash, &mut entropy, false)?;
    Ok(Box::new(SoftwareBackend::open_existing(
        objects, root, entropy, rsa,
    )?))
}

#[cfg(feature = "openpgp-ecc-media")]
fn check_openpgp_binding<const N: usize, const O: usize>(
    binding: Binding<N, O>,
) -> Result<(), ObjectError> {
    let layout = binding.layout();
    let profile = super::profiles::OPENPGP;
    if layout.owner != profile.owner
        || layout.root_domain != profile.root_domain
        || layout.snapshot_domain != profile.snapshot_domain
        || layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    Ok(())
}



#[cfg(feature = "openpgp-ecc-media")]
#[inline(never)]
pub fn open_openpgp_ecc<F: Flash + Clone, E: EntropySource, const N: usize, const O: usize>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    setup: bool,
) -> Result<Box<OpenPgpEcc<F, E, N, O>>, ObjectError> {
    check_openpgp_binding(binding)?;
    let (objects, root) = binding.open(flash, &mut entropy, setup)?;
    Ok(Box::new(SoftwareBackend::open_ecc_only(
        objects, root, entropy,
    )?))
}


#[cfg(feature = "openpgp-ecc-media")]
#[inline(never)]
pub fn open_existing_openpgp_ecc<
    F: Flash + Clone,
    E: EntropySource,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
) -> Result<Box<OpenPgpEcc<F, E, N, O>>, ObjectError> {
    check_openpgp_binding(binding)?;
    let (objects, root) = binding.open(flash, &mut entropy, false)?;
    Ok(Box::new(SoftwareBackend::open_existing_ecc_only(
        objects, root, entropy,
    )?))
}




#[cfg(feature = "openpgp-media")]
#[inline(never)]
pub fn initialize_blank_openpgp<
    F: Flash + Clone,
    E: EntropySource,
    R: RsaPrivateOperations,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    rsa: R,
    pw1: &[u8],
    pw3: &[u8],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<Box<OpenPgp<F, E, R, N, O>>, ObjectError> {
    use manekey::{
        application::ApplicationId,
        authorization::{Operation, consume_grant},
        crypto_service::SignatureAlgorithm,
    };
    let scope = session.current().ok_or(ObjectError::Denied)?;
    consume_grant(
        grant,
        scope,
        ApplicationId::OpenPgp,
        Operation::Write,
        None,
        now_ms,
    )
    .map_err(|_| ObjectError::Denied)?;
    if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
        return Err(ObjectError::Denied);
    }
    if !rsa.supports(SignatureAlgorithm::Rs2562048) {
        return Err(ObjectError::Unsupported);
    }
    check_blank_openpgp(&flash, binding)?;
    let (objects, root) = binding.open(flash, &mut entropy, true)?;
    let mut app = SoftwareBackend::open(objects, root, entropy, rsa)?;
    app.provision(pw1, pw3)?;
    Ok(Box::new(app))
}

#[cfg(feature = "openpgp-media")]
fn check_blank_openpgp<F: Flash + Clone, const N: usize, const O: usize>(
    flash: &F,
    binding: Binding<N, O>,
) -> Result<(), ObjectError> {
    preflight_blank_openpgp(flash, binding)
}



#[cfg(feature = "piv-media")]
pub fn preflight_blank_piv<F: Flash + Clone, const N: usize, const O: usize>(
    flash: &F,
    binding: Binding<N, O>,
) -> Result<(), ObjectError> {
    check_blank_binding(flash, binding, super::profiles::PIV)
}



#[cfg(feature = "openpgp-media")]
pub fn preflight_blank_openpgp<F: Flash + Clone, const N: usize, const O: usize>(
    flash: &F,
    binding: Binding<N, O>,
) -> Result<(), ObjectError> {
    check_blank_binding(flash, binding, super::profiles::OPENPGP)
}

#[cfg(any(feature = "piv-media", feature = "openpgp-media"))]
fn check_blank_binding<F: Flash + Clone, const N: usize, const O: usize>(
    flash: &F,
    binding: Binding<N, O>,
    profile: super::profiles::Profile,
) -> Result<(), ObjectError> {
    let layout = binding.layout();
    if layout.owner != profile.owner
        || layout.root_domain != profile.root_domain
        || layout.snapshot_domain != profile.snapshot_domain
        || layout.wrapping_salt != profile.wrapping_salt
    {
        return Err(ObjectError::Denied);
    }
    let root_end = layout.root.end().ok_or(ObjectError::Denied)?;
    let snapshot_end = layout.snapshots.end().ok_or(ObjectError::Denied)?;
    if layout.root.page_size() != manekey::application::pages::FLASH_SECTOR_SIZE
        || layout.root.page_count() != 2
        || layout.snapshots.page_size() != N
        || layout.snapshots.page_count() != 2
        || root_end > flash.capacity()
        || snapshot_end > flash.capacity()
        || !(root_end <= layout.snapshots.base() || snapshot_end <= layout.root.base())
        || root_end > u32::MAX as usize
        || snapshot_end > u32::MAX as usize
    {
        return Err(ObjectError::Denied);
    }
    let _ = super::JournalPages::new(flash.clone(), layout.root)?;
    let _ = super::SnapshotBanks::<_, N>::new(flash.clone(), layout.snapshots)?;
    let mut bytes = [0; 64];
    for (start, end) in [
        (layout.root.base(), root_end),
        (layout.snapshots.base(), snapshot_end),
    ] {
        let mut offset = start;
        while offset < end {
            let n = (end - offset).min(bytes.len());
            flash.read(offset as u32, &mut bytes[..n])?;
            if bytes[..n].iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Denied);
            }
            offset += n;
        }
    }
    Ok(())
}



#[cfg(all(feature = "piv-media", feature = "openpgp-media"))]
pub fn preflight_blank_pair<
    F: Flash + Clone,
    const P: usize,
    const PO: usize,
    const G: usize,
    const GO: usize,
>(
    flash: &F,
    piv: Binding<P, PO>,
    pgp: Binding<G, GO>,
) -> Result<(), ObjectError> {
    let piv_layout = piv.layout();
    let pgp_layout = pgp.layout();
    for left in [piv_layout.root, piv_layout.snapshots] {
        let left_end = left.end().ok_or(ObjectError::Denied)?;
        for right in [pgp_layout.root, pgp_layout.snapshots] {
            let right_end = right.end().ok_or(ObjectError::Denied)?;
            if left.base() < right_end && right.base() < left_end {
                return Err(ObjectError::Denied);
            }
        }
    }
    preflight_blank_piv(flash, piv)?;
    preflight_blank_openpgp(flash, pgp)
}



#[cfg(feature = "openpgp-ecc-media")]
#[inline(never)]
pub fn initialize_blank_openpgp_ecc<
    F: Flash + Clone,
    E: EntropySource,
    const N: usize,
    const O: usize,
>(
    flash: F,
    binding: Binding<N, O>,
    mut entropy: E,
    pw1: &[u8],
    pw3: &[u8],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<Box<OpenPgpEcc<F, E, N, O>>, ObjectError> {
    use manekey::{
        application::ApplicationId,
        authorization::{Operation, consume_grant},
    };
    let scope = session.current().ok_or(ObjectError::Denied)?;
    consume_grant(
        grant,
        scope,
        ApplicationId::OpenPgp,
        Operation::Write,
        None,
        now_ms,
    )
    .map_err(|_| ObjectError::Denied)?;
    if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
        return Err(ObjectError::Denied);
    }
    check_blank_openpgp(&flash, binding)?;
    let (objects, root) = binding.open(flash, &mut entropy, true)?;
    let mut app = SoftwareBackend::open_ecc_only(objects, root, entropy)?;
    app.provision(pw1, pw3)?;
    Ok(Box::new(app))
}
