
use core::mem::MaybeUninit;
use manekey::{
    application::ObjectError,
    crypto_service::entropy::EntropySource,
    ctaphid::{
        key_store::DerivedPrivateKeyStore,
        pin_uv_auth::{JournaledPinUvAuthStorage, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    presence::{PresenceObserver, UserPresence},
};
use manekey_platform_support::object_media::{
    Flash, JournalPages, load_existing_root, page_stride::PageSlots,
};

pub type Pages<F> = JournalPages<PageSlots<F, 8192, 4096>>;
#[cfg(not(all(feature = "hse-es256-offline-arm", target_arch = "arm")))]
type BaseKeyStore = DerivedPrivateKeyStore;
#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]
type BaseKeyStore = DerivedPrivateKeyStore<manekey::ctaphid::hash::SoftwareSha256,
    crate::se_es256_candidate::Candidate<crate::se_es256_candidate::OfflineRaw>>;
#[cfg(not(feature = "composite-mldsa-core"))]
type SelectedKeyStore = BaseKeyStore;
#[cfg(feature = "composite-mldsa-core")]
type SelectedKeyStore = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    BaseKeyStore,
    manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
>;

fn selected_key_store(root: [u8; 32]) -> SelectedKeyStore {
    #[cfg(not(all(feature = "hse-es256-offline-arm", target_arch = "arm")))]
    let base = DerivedPrivateKeyStore::new(root);
    #[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]
    let base = DerivedPrivateKeyStore::new_with_backends(root,
        manekey::ctaphid::hash::SoftwareSha256,
        crate::se_es256_candidate::Candidate::new(crate::se_es256_candidate::OfflineRaw));
    #[cfg(not(feature = "composite-mldsa-core"))]
    { base }
    #[cfg(feature = "composite-mldsa-core")]
    { manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        base, manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
    ) }
}
pub type Dispatcher<F, P, E, O> = TrustedDispatcher<
    Pages<F>,
    P,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<Pages<F>>>,
    SelectedKeyStore,
    E,
    O,
>;







#[inline(never)]
pub fn initialize<'a, F: Flash + Clone, P: UserPresence, E: EntropySource, O: PresenceObserver>(
    destination: &'a mut MaybeUninit<Dispatcher<F, P, E, O>>,
    flash: PageSlots<F, 8192, 4096>,
    root_domain: [u8; 8],
    presence: P,
    entropy: E,
    observer: O,
) -> Result<&'a mut Dispatcher<F, P, E, O>, ObjectError> {
    let credentials = crate::media_bootstrap::credential_pages(flash.clone())?;
    let pins = crate::media_bootstrap::pin_pages(flash.clone())?;
    let root = load_existing_root(
        flash,
        crate::media_layout::logical_region(crate::media_layout::Domain::Root),
        root_domain,
    )?;
    Ok(
        TrustedDispatcher::initialize_in_place_with_storage_and_observer(
            destination,
            |slot| Storage::initialize_in_place(slot, |backend| backend.write(credentials)),
            presence,
            UnavailableUserVerification,
            StoredPinUvAuthProvider::new(JournaledPinUvAuthStorage::new(pins)),
            selected_key_store(*root),
            entropy,
            &[b"ble"],
            observer,
        ),
    )
}
