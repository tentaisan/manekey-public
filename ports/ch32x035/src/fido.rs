
#[cfg(not(feature = "fido-record-keys"))]
use manekey::ctaphid::flash_key_storage::FlashKeyStorage;
#[cfg(not(any(any()                   , feature = "fido-record-keys")))]
use manekey::ctaphid::{crypto::SoftwareEs256, managed_key_store::ManagedPrivateKeyStore};
use manekey::{
    crypto_service::entropy::{EntropySource, HmacDrbgEntropy},
    ctaphid::{
        managed_key_store::ManagedKeyError,
        pin_uv_auth::UnconfiguredPinUvAuth,
        storage::{MAX_RECORDS, Storage},
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    presence::UserPresence,
    storage_region::FixedPageRegion,
};
use manekey_platform_support::object_media::{Flash, JournalPages};
const PAGE: usize = manekey::application::pages::FLASH_SECTOR_SIZE;
#[cfg(feature = "usb-fido")]
const TRANSPORTS: &[&[u8]] = &[b"usb"];
#[cfg(not(feature = "usb-fido"))]
const TRANSPORTS: &[&[u8]] = &[];

#[cfg(not(any(any()                   , feature = "fido-record-keys")))]
type Keys<F> = ManagedPrivateKeyStore<FlashKeyStorage<JournalPages<F>>, SoftwareEs256>;
#[cfg(any(any()                   , feature = "fido-record-keys"))]
type Keys<F> = DerivedKeys<F>;
#[cfg(feature = "fido-record-keys")]
type InlineSigner = manekey::ctaphid::key_store::FlashPrivateKeyStore;


#[cfg(any(any()                   , feature = "fido-record-keys"))]
pub struct DerivedKeys<F> {
    keys: InlineSigner,
    _flash: core::marker::PhantomData<F>,
}
#[cfg(any(any()                   , feature = "fido-record-keys"))]
impl<F> manekey::ctaphid::key_store::PrivateKeyStore for DerivedKeys<F> {
    fn create_key_material<E: EntropySource>(
        &mut self,
        id: &[u8; manekey::ctaphid::credential::CREDENTIAL_ID_LEN],
        entropy: &mut E,
    ) -> Option<[u8; 32]> {
        self.keys.create_key_material(id, entropy)
    }
    fn public_key_xy(&mut self, material: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        self.keys.public_key_xy(material)
    }
    fn sign<'a>(
        &mut self,
        material: &[u8; 32],
        auth: &[u8],
        client: &[u8; 32],
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        self.keys.sign(material, auth, client, out)
    }
}

pub type Dispatcher<F, P, E> = TrustedDispatcher<
    JournalPages<F>,
    P,
    UnavailableUserVerification,
    UnconfiguredPinUvAuth,
    Keys<F>,
    HmacDrbgEntropy<E>,
>;


#[cfg(not(feature = "fido-record-keys"))]
pub fn open<F: Flash + Clone, P: UserPresence, E: EntropySource>(
    flash: F,
    presence: P,
    source: E,
    setup: bool,
) -> Result<Dispatcher<F, P, E>, ManagedKeyError> {
    let mut entropy = HmacDrbgEntropy::new(source).map_err(|_| ManagedKeyError::Entropy)?;
    let pages = JournalPages::new(flash.clone(), FixedPageRegion::new(2 * PAGE, PAGE, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;
    let mut records = Storage::new(pages);
    let mut empty = true;
    for index in 0..MAX_RECORDS {
        empty &= records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?
            .is_none();
    }
    let pages = JournalPages::new(flash, FixedPageRegion::new(0, PAGE, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;

    let domain = *b"X0351F01";


    let domain = if cfg!(feature = "page-512") {
        if cfg!(any()                   ) {
            *b"X035D501"
        } else {
            *b"X035M501"
        }
    } else {
        domain
    };
    let mut assets = FlashKeyStorage::open(pages, domain)?;
    if matches!(assets.load_root(), Err(ManagedKeyError::MissingAsset)) {
        if !setup {
            return Err(ManagedKeyError::MissingAsset);
        }
        assets.initialize_root(&mut entropy, empty)?;
    }
    let root = assets.load_root()?;






    let mut keys = ManagedPrivateKeyStore::new(
        assets,
        root,
        SoftwareEs256,
        b"manekey-x035-handle-v1",
        b"manekey-x035-prf-v1",
    )?;

    keys.reconcile(&mut records)?;
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        keys,
        entropy,
        TRANSPORTS,
    ))
}


include!("physical_presence.rs");

#[cfg(feature = "fido-record-keys")]
pub fn open<F: Flash + Clone, P: UserPresence, E: EntropySource>(
    flash: F,
    presence: P,
    source: E,
    _setup: bool,
) -> Result<Dispatcher<F, P, E>, ManagedKeyError> {
    let entropy = HmacDrbgEntropy::new(source).map_err(|_| ManagedKeyError::Entropy)?;
    let pages = JournalPages::new(flash, FixedPageRegion::new(0, PAGE, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;
    let mut records = Storage::new(pages);
    for index in 0..MAX_RECORDS {
        records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?;
    }
    let keys = DerivedKeys {
        keys: manekey::ctaphid::key_store::FlashPrivateKeyStore,
        _flash: core::marker::PhantomData,
    };
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        keys,
        entropy,
        TRANSPORTS,
    ))
}
