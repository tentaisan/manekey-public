
use super::Applications;
use alloc::boxed::Box;
use manekey::{
    application::{
        ApplicationId, ObjectBackend, ObjectError, ObjectKind,
        snapshot::{
            ObjectSnapshot, SnapshotStorage,
            multiplex::{Batch, Client, Multiplex, Slot},
        },
    },
    authorization::{AuthorizationClock, AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
    openpgp::software::SoftwareBackend,
    piv::{ADMIN_KEY_OBJECT, Interface, PIN_STATE_OBJECT, p256_backend::P256Backend},
};
use zeroize::Zeroizing;

pub type Piv<'a, S, E, C, const N: usize, const O: usize> = P256Backend<Client<'a, S, N>, E, C, O>;
#[cfg(feature = "composite-shared-snapshot-piv-rsa")]
pub type PivWithRsa<'a, S, E, C, R, const N: usize, const O: usize> =
    P256Backend<Client<'a, S, N>, E, C, O, R>;
pub type OpenPgp<'a, S, E, R, const N: usize, const O: usize> =
    SoftwareBackend<Client<'a, S, N>, E, R, O>;

pub struct InitialSetup<'a> {
    pub piv_pin: &'a [u8; 8],
    pub piv_puk: &'a [u8; 8],
    pub piv_admin: &'a [u8; 32],
    pub piv_session: &'a AuthorizationSession,
    pub piv_grant: AuthorizationGrant,
    pub pgp_pw1: &'a [u8],
    pub pgp_pw3: &'a [u8],
    pub pgp_session: &'a AuthorizationSession,
    pub pgp_grant: AuthorizationGrant,
}

#[cfg(feature = "composite-blank-3ap")]
fn stage_blank_fido<S, J, E, const N: usize, const O: usize, const K: usize>(
    batch: &Batch<'_, S, N>,
    credentials: &mut J,
    fido_owner: [u8; 8],
    fido_first: manekey::application::ObjectId,
    entropy: &mut E,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    J: manekey::application::pages::StorageBackend,
    E: EntropySource,
{
    #[cfg(feature = "compact-journal-experimental")]
    use manekey::application::object_pages::CompactObjectPages as JournalPages;
    #[cfg(not(feature = "compact-journal-experimental"))]
    use manekey::application::object_pages::ObjectPages as JournalPages;
    use manekey::application::{
        key_storage::flash::FlashKeyStorage,
        pages::{FLASH_SECTOR_SIZE, STORAGE_PAGE_COUNT},
    };
    let mut page = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
    for index in 0..STORAGE_PAGE_COUNT {
        credentials
            .read_page(index, &mut page)
            .map_err(|_| ObjectError::Io)?;
        if page.iter().any(|byte| *byte != 0xff) {
            return Err(ObjectError::Denied);
        }
    }
    for (slot, owner) in [
        (Slot::ManagedKeys, ApplicationId::Fido),
        (Slot::Piv, ApplicationId::Piv),
        (Slot::OpenPgp, ApplicationId::OpenPgp),
    ] {
        let objects = ObjectSnapshot::<_, O>::open(batch.client(slot)?, owner)?;
        if !objects.is_empty(owner)? {
            return Err(ObjectError::Denied);
        }
    }
    {
        let objects =
            ObjectSnapshot::<_, O>::open(batch.client(Slot::ManagedKeys)?, ApplicationId::Fido)?;
        let pages = JournalPages::new(objects, ApplicationId::Fido, fido_first)?;
        let mut keys =
            FlashKeyStorage::<_, K>::open(pages, fido_owner).map_err(|_| ObjectError::Corrupt)?;
        keys.initialize_root(entropy, true)
            .map_err(|_| ObjectError::Io)?;
    }
    Ok(())
}





#[cfg(feature = "composite-blank-3ap")]
pub fn initialize_blank_ecc_3ap_and_commit<
    S,
    J,
    E,
    C,
    const N: usize,
    const O: usize,
    const K: usize,
>(
    batch: Batch<'_, S, N>,
    credentials: &mut J,
    fido_owner: [u8; 8],
    fido_first: manekey::application::ObjectId,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    mut entropy: E,
    clock: C,
    setup: InitialSetup<'_>,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    J: manekey::application::pages::StorageBackend,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
{
    stage_blank_fido::<_, _, _, N, O, K>(
        &batch,
        credentials,
        fido_owner,
        fido_first,
        &mut entropy,
    )?;
    initialize_ecc_and_commit::<_, _, _, N, O>(batch, piv_root, pgp_root, entropy, clock, setup)
}


#[cfg(feature = "composite-blank-3ap")]
pub fn initialize_blank_3ap_and_commit<
    S,
    J,
    E,
    C,
    R,
    const N: usize,
    const O: usize,
    const K: usize,
>(
    batch: Batch<'_, S, N>,
    credentials: &mut J,
    fido_owner: [u8; 8],
    fido_first: manekey::application::ObjectId,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    mut entropy: E,
    clock: C,
    rsa: R,
    setup: InitialSetup<'_>,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    J: manekey::application::pages::StorageBackend,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
{
    stage_blank_fido::<_, _, _, N, O, K>(
        &batch,
        credentials,
        fido_owner,
        fido_first,
        &mut entropy,
    )?;
    initialize_and_commit::<_, _, _, _, N, O>(batch, piv_root, pgp_root, entropy, clock, rsa, setup)
}


#[cfg(all(
    feature = "composite-blank-3ap",
    feature = "composite-batch-maintenance"
))]
pub fn initialize_blank_ecc_3ap_request_and_commit<
    S,
    J,
    E,
    C,
    M,
    const N: usize,
    const O: usize,
    const K: usize,
>(
    queue: &crate::composite_maintenance::Shared<M>,
    request: &crate::composite_maintenance::NativeRequest,
    batch: Batch<'_, S, N>,
    credentials: &mut J,
    fido_owner: [u8; 8],
    fido_first: manekey::application::ObjectId,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    entropy: E,
    clock: C,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    J: manekey::application::pages::StorageBackend,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let setup = request_setup(request, piv_session, piv_grant, pgp_session, pgp_grant)?;
    queue
        .commit_if_live(request.owner, request.ticket, || {
            initialize_blank_ecc_3ap_and_commit::<_, _, _, _, N, O, K>(
                batch,
                credentials,
                fido_owner,
                fido_first,
                piv_root,
                pgp_root,
                entropy,
                clock,
                setup,
            )
        })
        .ok_or(ObjectError::Denied)?
}


#[cfg(all(
    feature = "composite-blank-3ap",
    feature = "composite-batch-maintenance"
))]
pub fn initialize_blank_3ap_request_and_commit<
    S,
    J,
    E,
    C,
    R,
    M,
    const N: usize,
    const O: usize,
    const K: usize,
>(
    queue: &crate::composite_maintenance::Shared<M>,
    request: &crate::composite_maintenance::NativeRequest,
    batch: Batch<'_, S, N>,
    credentials: &mut J,
    fido_owner: [u8; 8],
    fido_first: manekey::application::ObjectId,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    J: manekey::application::pages::StorageBackend,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let setup = request_setup(request, piv_session, piv_grant, pgp_session, pgp_grant)?;
    queue
        .commit_if_live(request.owner, request.ticket, || {
            initialize_blank_3ap_and_commit::<_, _, _, _, _, N, O, K>(
                batch,
                credentials,
                fido_owner,
                fido_first,
                piv_root,
                pgp_root,
                entropy,
                clock,
                rsa,
                setup,
            )
        })
        .ok_or(ObjectError::Denied)?
}

#[cfg(feature = "composite-batch-maintenance")]
fn request_setup<'a>(
    request: &'a crate::composite_maintenance::NativeRequest,
    piv_session: &'a AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &'a AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<InitialSetup<'a>, ObjectError> {
    use crate::composite_maintenance::Command;
    let Command::InitializeComposite {
        piv,
        openpgp,
        openpgp_length,
    } = &request.command
    else {
        return Err(ObjectError::Denied);
    };
    let split = 2 + usize::from(openpgp[0]);
    if request.owner != ApplicationId::Piv
        || !(6..=127).contains(&openpgp[0])
        || !(8..=127).contains(&openpgp[1])
        || split + usize::from(openpgp[1]) != *openpgp_length
        || *openpgp_length > openpgp.len()
    {
        return Err(ObjectError::Denied);
    }
    Ok(InitialSetup {
        piv_pin: piv[..8].try_into().unwrap(),
        piv_puk: piv[8..16].try_into().unwrap(),
        piv_admin: piv[16..48].try_into().unwrap(),
        piv_session,
        piv_grant,
        pgp_pw1: &openpgp[2..split],
        pgp_pw3: &openpgp[split..*openpgp_length],
        pgp_session,
        pgp_grant,
    })
}


#[cfg(feature = "composite-batch-maintenance")]
pub fn initialize_request_and_commit<S, E, C, R, M, const N: usize, const O: usize>(
    queue: &crate::composite_maintenance::Shared<M>,
    request: &crate::composite_maintenance::NativeRequest,
    batch: Batch<'_, S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    entropy: E,
    clock: C,
    rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let setup = request_setup(request, piv_session, piv_grant, pgp_session, pgp_grant)?;
    queue
        .commit_if_live(request.owner, request.ticket, || {
            initialize_and_commit::<_, _, _, _, N, O>(
                batch, piv_root, pgp_root, entropy, clock, rsa, setup,
            )
        })
        .ok_or(ObjectError::Denied)?
}


#[cfg(feature = "composite-batch-maintenance")]
pub fn initialize_ecc_request_and_commit<S, E, C, M, const N: usize, const O: usize>(
    queue: &crate::composite_maintenance::Shared<M>,
    request: &crate::composite_maintenance::NativeRequest,
    batch: Batch<'_, S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    pgp_root: Zeroizing<[u8; 32]>,
    entropy: E,
    clock: C,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let setup = request_setup(request, piv_session, piv_grant, pgp_session, pgp_grant)?;
    queue
        .commit_if_live(request.owner, request.ticket, || {
            initialize_ecc_and_commit::<_, _, _, N, O>(
                batch, piv_root, pgp_root, entropy, clock, setup,
            )
        })
        .ok_or(ObjectError::Denied)?
}



pub fn initialize_ecc_and_commit<S, E, C, const N: usize, const O: usize>(
    batch: Batch<'_, S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    openpgp_root: Zeroizing<[u8; 32]>,
    mut entropy: E,
    clock: C,
    setup: InitialSetup<'_>,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
{
    for (slot, owner) in [
        (Slot::Piv, ApplicationId::Piv),
        (Slot::OpenPgp, ApplicationId::OpenPgp),
    ] {
        let objects = ObjectSnapshot::<_, O>::open(batch.client(slot)?, owner)?;
        if !objects.is_empty(owner)? {
            return Err(ObjectError::Denied);
        }
    }
    {
        let piv = ObjectSnapshot::<_, O>::open(batch.client(Slot::Piv)?, ApplicationId::Piv)?;
        let mut piv = P256Backend::new(piv, piv_root, entropy, clock.clone());
        piv.initialize(
            Interface::Contact,
            setup.piv_pin,
            setup.piv_puk,
            setup.piv_admin,
            setup.piv_session,
            setup.piv_grant,
            clock.now_ms(),
        )?;
        entropy = piv.into_entropy();
    }
    {
        let pgp =
            ObjectSnapshot::<_, O>::open(batch.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
        let mut pgp = SoftwareBackend::open_ecc_only(pgp, openpgp_root, entropy)?;
        pgp.initialize_authorized(
            setup.pgp_pw1,
            setup.pgp_pw3,
            setup.pgp_session,
            setup.pgp_grant,
            clock.now_ms(),
        )?;
    }
    batch.commit()
}



// Setup is infrequent; keeping it out of callers reduces small-target flash use.
#[inline(never)]
pub fn initialize_and_commit<S, E, C, R, const N: usize, const O: usize>(
    batch: Batch<'_, S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    openpgp_root: Zeroizing<[u8; 32]>,
    mut entropy: E,
    clock: C,
    rsa: R,
    setup: InitialSetup<'_>,
) -> Result<(), ObjectError>
where
    S: SnapshotStorage,
    E: EntropySource + Clone,
    C: AuthorizationClock + Clone,
    R: RsaPrivateOperations,
{
    {
        let piv = ObjectSnapshot::<_, O>::open(batch.client(Slot::Piv)?, ApplicationId::Piv)?;
        let mut piv = P256Backend::new(piv, piv_root, entropy, clock.clone());
        piv.initialize(
            Interface::Contact,
            setup.piv_pin,
            setup.piv_puk,
            setup.piv_admin,
            setup.piv_session,
            setup.piv_grant,
            clock.now_ms(),
        )?;
        entropy = piv.into_entropy();
    }
    {
        let pgp =
            ObjectSnapshot::<_, O>::open(batch.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
        let mut pgp = SoftwareBackend::open(pgp, openpgp_root, entropy, rsa)?;
        pgp.initialize_authorized(
            setup.pgp_pw1,
            setup.pgp_pw3,
            setup.pgp_session,
            setup.pgp_grant,
            clock.now_ms(),
        )?;
    }
    batch.commit()
}


pub fn verify_initialized_metadata<S: SnapshotStorage, const N: usize, const O: usize>(
    manager: &Multiplex<S, N>,
) -> Result<(), ObjectError> {
    use manekey::openpgp::software::{AID_OBJECT, PIN_LENGTHS_OBJECT, PIN_OBJECT};
    use manekey::piv::ADMIN_KEY_OBJECT;
    let mut piv = ObjectSnapshot::<_, O>::open(manager.client(Slot::Piv)?, ApplicationId::Piv)?;
    for id in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
        if piv.kind(ApplicationId::Piv, id)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
    }
    drop(piv);
    let mut pgp =
        ObjectSnapshot::<_, O>::open(manager.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
    for id in [PIN_OBJECT, PIN_LENGTHS_OBJECT] {
        if pgp.kind(ApplicationId::OpenPgp, id)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
    }
    if pgp.kind(ApplicationId::OpenPgp, AID_OBJECT)? != ObjectKind::PublicData {
        return Err(ObjectError::Corrupt);
    }
    let mut aid = [0; 16];
    if pgp.read(ApplicationId::OpenPgp, AID_OBJECT, &mut aid)? != 16
        || aid[..10] != [0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0xff]
        || aid[14..] != [0; 2]
    {
        return Err(ObjectError::Corrupt);
    }
    let mut lengths = [0u8; 2];
    if pgp.read(ApplicationId::OpenPgp, PIN_LENGTHS_OBJECT, &mut lengths)? != 2
        || !(6..=127).contains(&lengths[0])
        || !(8..=127).contains(&lengths[1])
    {
        return Err(ObjectError::Corrupt);
    }
    Ok(())
}


pub fn open_existing<'a, S, EP, EO, C, R, const N: usize, const O: usize>(
    manager: &'a Multiplex<S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    openpgp_root: Zeroizing<[u8; 32]>,
    piv_entropy: EP,
    pgp_entropy: EO,
    clock: C,
    rsa: R,
) -> Result<Applications<Piv<'a, S, EP, C, N, O>, OpenPgp<'a, S, EO, R, N, O>>, ObjectError>
where
    S: SnapshotStorage,
    EP: EntropySource,
    EO: EntropySource,
    R: RsaPrivateOperations,
{
    verify_initialized_metadata::<_, N, O>(manager)?;
    let mut piv = ObjectSnapshot::<_, O>::open(manager.client(Slot::Piv)?, ApplicationId::Piv)?;
    for id in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
        if piv.kind(ApplicationId::Piv, id)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
    }
    let pgp = ObjectSnapshot::<_, O>::open(manager.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
    let pgp = SoftwareBackend::open_existing(pgp, openpgp_root, pgp_entropy, rsa)?;
    let piv = P256Backend::new(piv, piv_root, piv_entropy, clock);
    Ok(Applications::new(Box::new(piv), Box::new(pgp)))
}


pub fn open_existing_ecc<'a, S, EP, EO, C, const N: usize, const O: usize>(
    manager: &'a Multiplex<S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    openpgp_root: Zeroizing<[u8; 32]>,
    piv_entropy: EP,
    pgp_entropy: EO,
    clock: C,
) -> Result<
    Applications<
        Piv<'a, S, EP, C, N, O>,
        OpenPgp<'a, S, EO, manekey::crypto_service::rsa::NoRsa, N, O>,
    >,
    ObjectError,
>
where
    S: SnapshotStorage,
    EP: EntropySource,
    EO: EntropySource,
{
    verify_initialized_metadata::<_, N, O>(manager)?;
    let piv = ObjectSnapshot::<_, O>::open(manager.client(Slot::Piv)?, ApplicationId::Piv)?;
    let pgp = ObjectSnapshot::<_, O>::open(manager.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
    let pgp = SoftwareBackend::open_existing_ecc_only(pgp, openpgp_root, pgp_entropy)?;
    let piv = P256Backend::new(piv, piv_root, piv_entropy, clock);
    Ok(Applications::new(Box::new(piv), Box::new(pgp)))
}

#[cfg(feature = "composite-shared-snapshot-piv-rsa")]
pub fn open_existing_with_piv_rsa<'a, S, EP, EO, C, RP, RO, const N: usize, const O: usize>(
    manager: &'a Multiplex<S, N>,
    piv_root: Zeroizing<[u8; 32]>,
    openpgp_root: Zeroizing<[u8; 32]>,
    piv_entropy: EP,
    pgp_entropy: EO,
    clock: C,
    piv_rsa: RP,
    pgp_rsa: RO,
) -> Result<
    Applications<PivWithRsa<'a, S, EP, C, RP, N, O>, OpenPgp<'a, S, EO, RO, N, O>>,
    ObjectError,
>
where
    S: SnapshotStorage,
    EP: EntropySource,
    EO: EntropySource,
    RP: RsaPrivateOperations,
    RO: RsaPrivateOperations,
{
    verify_initialized_metadata::<_, N, O>(manager)?;
    let mut piv = ObjectSnapshot::<_, O>::open(manager.client(Slot::Piv)?, ApplicationId::Piv)?;
    for id in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
        if piv.kind(ApplicationId::Piv, id)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
    }
    let pgp = ObjectSnapshot::<_, O>::open(manager.client(Slot::OpenPgp)?, ApplicationId::OpenPgp)?;
    let pgp = SoftwareBackend::open_existing(pgp, openpgp_root, pgp_entropy, pgp_rsa)?;
    let piv = P256Backend::new(piv, piv_root, piv_entropy, clock).with_rsa(piv_rsa);
    Ok(Applications::new(Box::new(piv), Box::new(pgp)))
}
