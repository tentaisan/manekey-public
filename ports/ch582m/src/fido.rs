
use crate::media::{self, Fido};
use manekey::crypto_service::entropy::EntropySource;
use manekey::ctaphid::{
    crypto::SoftwareEs256,
    flash_key_storage::FlashKeyStorage,
    hash::SoftwareSha256,
    managed_key_open::{self, Profile},
    managed_key_store::{ManagedKeyError, ManagedPrivateKeyStore},
    storage::Storage,
};
#[cfg(not(feature = "card-setup"))]
use manekey::{
    ctaphid::{
        pin_uv_auth::UnconfiguredPinUvAuth, trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    presence::UserPresence,
};
use manekey_platform_support::object_media::JournalPages;

type Pages = JournalPages<Fido>;
#[cfg(not(feature = "ble"))]
type Signature = SoftwareEs256;
#[cfg(feature = "ble")]
type Signature = BoundedEs256;

#[cfg(not(feature = "card-setup"))]
pub type Dispatcher<P, E> = TrustedDispatcher<
    Pages,
    P,
    UnavailableUserVerification,
    UnconfiguredPinUvAuth,
    ManagedPrivateKeyStore<FlashKeyStorage<Pages>, Signature>,
    E,
>;

#[cfg(not(any(feature = "card-setup", feature = "ble")))]
pub fn open<P: UserPresence, E: EntropySource>(
    media: Fido,
    presence: P,
    mut entropy: E,
) -> Result<Dispatcher<P, E>, ManagedKeyError> {
    let mut records =
        Storage::new(media::journal(media, 2048).map_err(|_| ManagedKeyError::Hardware)?);
    let keys = open_keys(media, &mut records, &mut entropy, false)?;
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        keys,
        entropy,
        &[b"usb"],
    ))
}

#[cfg(feature = "ble")]
pub fn open_in_place<P: UserPresence, E: EntropySource>(
    destination: &mut core::mem::MaybeUninit<Dispatcher<P, E>>,
    media: Fido,
    presence: P,
    entropy: E,
) -> Result<&mut Dispatcher<P, E>, ManagedKeyError> {
    let records = media::journal(media, 2048).map_err(|_| ManagedKeyError::Hardware)?;
    TrustedDispatcher::try_initialize_in_place_with_storage_and_observer(
        destination,
        |slot| Storage::initialize_in_place(slot, |backend| backend.write(records)),
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        |storage, entropy| open_keys(media, storage, entropy, false),
        entropy,
        &[b"usb", b"ble"],
        manekey::presence::NoPresenceObserver,
    )
}

fn open_keys(
    media: Fido,
    records: &mut Storage<Pages>,
    entropy: &mut impl EntropySource,
    setup: bool,
) -> Result<ManagedPrivateKeyStore<FlashKeyStorage<Pages>, Signature>, ManagedKeyError> {
    managed_key_open::open_with_signer(
        media::journal(media, 0).map_err(|_| ManagedKeyError::Hardware)?,
        records,
        entropy,
        SoftwareSha256,
        Profile {
            owner: *b"CH582F01",
            handle_domain: b"manekey-ch582-fido-handle-v1",
            prf_domain: b"manekey-ch582-fido-prf-v1",
        },
        setup,
        Signature::default(),
        || {},
    )
}



#[cfg(feature = "ble")]
#[derive(Default)]
pub struct BoundedEs256;

#[cfg(feature = "ble")]
impl manekey::ctaphid::crypto::Es256Backend for BoundedEs256 {
    #[inline(never)]
    fn public_key_xy(
        &mut self,
        private_key: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), manekey::ctaphid::crypto::Es256Error> {
        SoftwareEs256.public_key_xy(private_key)
    }

    #[inline(never)]
    fn sign_der<'a>(
        &mut self,
        private_key: &[u8; 32],
        message: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], manekey::ctaphid::crypto::Es256Error> {
        SoftwareEs256.sign_der(private_key, message, output)
    }

    #[inline(never)]
    fn sign_webauthn_der<'a>(
        &mut self,
        private_key: &[u8; 32],
        auth_data: &[u8],
        client_hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], manekey::ctaphid::crypto::Es256Error> {
        SoftwareEs256.sign_webauthn_der(private_key, auth_data, client_hash, output)
    }
}

#[cfg(feature = "card-setup")]
pub fn initialize_root(
    media: Fido,
    mut entropy: impl EntropySource,
) -> Result<(), ManagedKeyError> {
    let mut records =
        Storage::new(media::journal(media, 2048).map_err(|_| ManagedKeyError::Hardware)?);
    open_keys(media, &mut records, &mut entropy, true).map(drop)
}
