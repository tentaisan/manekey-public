
use core::cell::RefCell;
use critical_section::Mutex;
use manekey::application::ObjectError;
use manekey::storage_region::FixedPageRegion;
use manekey_platform_support::object_media::Flash;
use manekey_platform_support::object_media::{Layout, deferred_commit, profiles};

use crate::{flash_layout, secure_hal::CompositeFlash};

pub type SharedCompositeFlash = Mutex<RefCell<CompositeFlash>>;

#[derive(Clone)]
pub struct Provider(pub &'static SharedCompositeFlash);

pub const SNAPSHOT_BANK_SIZE: usize = 32 * 1024;
pub const OBJECT_CAPACITY: usize = 32_704;

pub type CandidateObjects = manekey::application::snapshot::ObjectSnapshot<
    manekey::application::snapshot::wrapped::WrappedSnapshot<
        deferred_commit::DeferredCommitBanks<Provider, SNAPSHOT_BANK_SIZE>,
        manekey_platform_support::object_media::WrappingKey,
        SNAPSHOT_BANK_SIZE,
    >,
    OBJECT_CAPACITY,
>;

pub type Piv<E, C, R> =
    deferred_commit::Piv<Provider, E, C, R, SNAPSHOT_BANK_SIZE, OBJECT_CAPACITY>;
pub type OpenPgp<E, R> =
    deferred_commit::OpenPgp<Provider, E, R, SNAPSHOT_BANK_SIZE, OBJECT_CAPACITY>;

pub fn open_existing_piv<E, C, R>(
    flash: Provider,
    entropy: E,
    clock: C,
    rsa: R,
) -> Result<alloc::boxed::Box<Piv<E, C, R>>, ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    deferred_commit::open_piv(flash, piv_layout(), entropy, clock, rsa, false)
}


pub fn initialize_blank_piv<E, C, R>(
    flash: Provider,
    entropy: E,
    clock: C,
    rsa: R,
    pin: &[u8; 8],
    puk: &[u8; 8],
    admin_key: &[u8; 32],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<alloc::boxed::Box<Piv<E, C, R>>, ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    deferred_commit::initialize_blank_piv(
        flash,
        piv_layout(),
        entropy,
        clock,
        rsa,
        pin,
        puk,
        admin_key,
        session,
        grant,
        now_ms,
    )
}

pub fn open_existing_openpgp<E, R>(
    flash: Provider,
    entropy: E,
    rsa: R,
) -> Result<alloc::boxed::Box<OpenPgp<E, R>>, ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    deferred_commit::open_existing_openpgp(flash, openpgp_layout(), entropy, rsa)
}


pub fn initialize_blank_openpgp<E, R>(
    flash: Provider,
    entropy: E,
    rsa: R,
    pw1: &[u8],
    pw3: &[u8],
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<alloc::boxed::Box<OpenPgp<E, R>>, ObjectError>
where
    E: manekey::crypto_service::entropy::EntropySource,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{
    deferred_commit::initialize_blank_openpgp(
        flash,
        openpgp_layout(),
        entropy,
        rsa,
        pw1,
        pw3,
        session,
        grant,
        now_ms,
    )
}


pub fn open_existing_piv_objects<E: manekey::crypto_service::entropy::EntropySource>(
    flash: Provider,
    entropy: &mut E,
) -> Result<(CandidateObjects, zeroize::Zeroizing<[u8; 32]>), ObjectError> {
    deferred_commit::open(flash, entropy, false, piv_layout())
}


pub fn open_existing_openpgp_objects<E: manekey::crypto_service::entropy::EntropySource>(
    flash: Provider,
    entropy: &mut E,
) -> Result<(CandidateObjects, zeroize::Zeroizing<[u8; 32]>), ObjectError> {
    deferred_commit::open(flash, entropy, false, openpgp_layout())
}



pub const fn piv_layout() -> Layout {
    profiles::PIV.layout(
        FixedPageRegion::new(
            flash_layout::COMPOSITE_PIV_ROOT as usize,
            flash_layout::ERASE as usize,
            2,
        ),
        FixedPageRegion::new(
            flash_layout::COMPOSITE_PIV_BANKS as usize,
            SNAPSHOT_BANK_SIZE,
            2,
        ),
    )
}

pub const fn openpgp_layout() -> Layout {
    profiles::OPENPGP.layout(
        FixedPageRegion::new(
            flash_layout::COMPOSITE_OPENPGP_ROOT as usize,
            flash_layout::ERASE as usize,
            2,
        ),
        FixedPageRegion::new(
            flash_layout::COMPOSITE_OPENPGP_BANKS as usize,
            SNAPSHOT_BANK_SIZE,
            2,
        ),
    )
}

impl Flash for Provider {
    const WRITE_SIZE: usize = 16;
    const ERASE_SIZE: usize = flash_layout::ERASE as usize;

    fn capacity(&self) -> usize {
        flash_layout::END as usize
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        critical_section::with(|cs| self.0.borrow(cs).borrow_mut().blocking_read(offset, out))
            .map_err(|_| ObjectError::Io)
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        critical_section::with(|cs| self.0.borrow(cs).borrow_mut().blocking_erase(start, end))
            .map_err(|_| ObjectError::Io)
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        critical_section::with(|cs| self.0.borrow(cs).borrow_mut().blocking_write(offset, data))
            .map_err(|_| ObjectError::Io)
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if data.len() != Self::ERASE_SIZE || offset as usize % Self::ERASE_SIZE != 0 {
            return Err(ObjectError::Io);
        }
        let end = offset
            .checked_add(flash_layout::ERASE)
            .ok_or(ObjectError::Io)?;
        critical_section::with(|cs| {
            let mut flash = self.0.borrow(cs).borrow_mut();
            flash.blocking_erase(offset, end)?;
            flash.blocking_write(offset, data)
        })
        .map_err(|_| ObjectError::Io)
    }
}
