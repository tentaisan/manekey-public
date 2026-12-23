
#[cfg(all(target_os = "none", feature = "firmware"))]
use crate::firmware::{ElsEs256 as Es256, FidoPinCrypto, fido_pin_crypto};
#[cfg(not(all(target_os = "none", feature = "firmware")))]
use manekey::ctaphid::crypto::{SoftwareClientPinCrypto as FidoPinCrypto, SoftwareEs256 as Es256};
use manekey::{
    application::{ObjectError, pages::StorageBackend},
    crypto_service::{entropy::EntropySource, hash::Sha256Backend},
    ctaphid::{
        flash_key_storage::FlashKeyStorage,
        managed_key_open::{self, Profile},
        managed_key_store::{DerivedEs256Slot, ManagedKeyError, ManagedPrivateKeyStore},
        pin_uv_auth::{
            JournaledPinUvAuthStorage, PIN_UV_AUTH_PAGE_SIZE, PinStorageError,
            PinUvAuthPageBackend, PinUvAuthTokenClock, StoredPinUvAuthProvider,
        },
        storage::Storage,
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    presence::UserPresence,
};
use manekey_platform_support::object_media::deferred_commit::DeferredJournal;

use crate::media::{FIDO_CREDENTIAL, FIDO_PIN, FIDO_ROOT, InternalFlash, Media};

const PROFILE: Profile = Profile {
    owner: *b"MCXN-FD1",
    handle_domain: b"manekey-mcxn947-fido-handle-v1",
    prf_domain: b"manekey-mcxn947-fido-prf-v1",
};




const DEVICE_KEYS: Option<&'static dyn DerivedEs256Slot> = None;

type Journal<I> = DeferredJournal<Media<I>>;
pub struct PinPages<I>(Journal<I>);

impl<I: InternalFlash> PinUvAuthPageBackend for PinPages<I> {
    fn read_pin_page(
        &mut self,
        page: usize,
        out: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        self.0
            .read_page(page, out)
            .map_err(|_| PinStorageError::ReadFailed)
    }

    fn write_pin_page(
        &mut self,
        page: usize,
        data: &[u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        self.0
            .write_page(page, data)
            .map_err(|_| PinStorageError::WriteFailed)
    }

    fn commit_pin_page(&mut self, page: usize) -> Result<(), PinStorageError> {
        self.0
            .commit_page(page)
            .map_err(|_| PinStorageError::WriteFailed)
    }
}

pub fn preflight_setup<I: InternalFlash + Copy>(flash: Media<I>) -> Result<(), ObjectError> {
    let mut records = Storage::new(flash.fido_pages(FIDO_CREDENTIAL)?);
    managed_key_open::inspect_setup(flash.fido_pages(FIDO_ROOT)?, &mut records, PROFILE.owner)
        .map(|_| ())
        .map_err(|_| ObjectError::Io)
}

type BaseKeys<I, H> = ManagedPrivateKeyStore<FlashKeyStorage<Journal<I>>, Es256, H>;
#[cfg(not(feature = "ml-dsa"))]
type Keys<I, H> = BaseKeys<I, H>;
#[cfg(feature = "ml-dsa")]
type Keys<I, H> = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    BaseKeys<I, H>,
    manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
>;

pub(crate) type Owner<I, E, C, H, P> = TrustedDispatcher<
    Journal<I>,
    P,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<PinPages<I>>, FidoPinCrypto, C>,
    Keys<I, H>,
    E,
>;


#[inline(never)]
pub(crate) fn open<I, E, C, H, P>(
    flash: Media<I>,
    mut entropy: E,
    clock: C,
    hash: H,
    presence: P,
    setup: bool,
) -> Result<Owner<I, E, C, H, P>, ObjectError>
where
    I: InternalFlash + Copy,
    E: EntropySource,
    C: PinUvAuthTokenClock,
    H: Sha256Backend,
    P: UserPresence,
{
    let mut records = Storage::new(flash.fido_pages(FIDO_CREDENTIAL)?);
    let keys = managed_key_open::open_with_device_keys(
        flash.fido_pages(FIDO_ROOT)?,
        &mut records,
        &mut entropy,
        hash,
        PROFILE,
        setup,
        Es256,
        || {},
        DEVICE_KEYS,
    )
    .map_err(|error| match error {
        ManagedKeyError::InvalidHandle => ObjectError::Denied,
        ManagedKeyError::ForeignAsset => ObjectError::Corrupt,
        ManagedKeyError::CorruptStorage => ObjectError::Corrupt,
        _ => ObjectError::Io,
    })?;
    #[cfg(feature = "ml-dsa")]
    let keys = Keys::new(
        keys,
        manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
    );
    let pin_pages = PinPages(flash.fido_pages(FIDO_PIN)?);
    #[cfg(all(target_os = "none", feature = "firmware"))]
    let crypto = fido_pin_crypto();
    #[cfg(not(all(target_os = "none", feature = "firmware")))]
    let crypto = FidoPinCrypto;
    let pin = StoredPinUvAuthProvider::new_with_crypto_and_clock(
        JournaledPinUvAuthStorage::new(pin_pages),
        crypto,
        clock,
    )
    .with_pin_policy();
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        pin,
        keys,
        entropy,
        &[manekey::transport::USB],
    ))
}
