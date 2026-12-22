
#[cfg(not(feature = "flash-managed-keys"))]
use manekey::ctaphid::key_store::DerivedPrivateKeyStore;
#[cfg(not(feature = "flash-managed-keys"))]
type Base = DerivedPrivateKeyStore;
#[cfg(feature = "flash-managed-keys")]
type Assets = manekey::ctaphid::flash_key_storage::FlashKeyStorage<crate::storage::Journal>;
#[cfg(feature = "flash-managed-keys")]
type Base = manekey::ctaphid::managed_key_store::ManagedPrivateKeyStore<
    Assets,
    manekey::ctaphid::crypto::SoftwareEs256,
>;



#[cfg(feature = "flash-managed-keys")]
pub fn open_managed_pages<B, R, E>(
    pages: B,
    entropy: &mut E,
    records: &mut manekey::ctaphid::storage::Storage<R>,
) -> Result<
    manekey::ctaphid::managed_key_store::ManagedPrivateKeyStore<
        manekey::ctaphid::flash_key_storage::FlashKeyStorage<B>,
        manekey::ctaphid::crypto::SoftwareEs256,
    >,
    (),
>
where
    B: manekey::ctaphid::storage::StorageBackend,
    R: manekey::ctaphid::storage::StorageBackend,
    E: manekey::ctaphid::entropy::EntropySource,
{
    manekey::ctaphid::managed_key_open::open(
        pages, records, entropy, manekey::ctaphid::hash::SoftwareSha256,
        manekey::ctaphid::managed_key_open::Profile {
            owner: *b"F4-FIDO1",
            handle_domain: b"manekey-f411-flash-handle-v1",
            prf_domain: b"manekey-f411-flash-prf-v1",
        },
        cfg!(any(feature = "flash-managed-key-setup", any()                              )),
    ).map_err(|_| ())
}

#[cfg(any(
    all(feature = "ml-dsa-fips204", feature = "ml-dsa-native"),
    all(feature = "ml-dsa-scratch", feature = "ml-dsa-native"),
    all(feature = "ml-dsa-scratch", feature = "ml-dsa-fips204")
))]
compile_error!("select exactly one ML-DSA backend");
#[cfg(feature = "ml-dsa-fips204")]
type Signature = manekey::ctaphid::pqc_signature_fips204::Fips204MlDsa44;
#[cfg(feature = "ml-dsa-native")]
type Signature = manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44;
#[cfg(feature = "ml-dsa-scratch")]
type Signature = manekey::ctaphid::pqc_signature_fips204_scratch::Fips204ScratchMlDsa44<'static>;
#[cfg(any(
    feature = "ml-dsa-fips204",
    feature = "ml-dsa-native",
    feature = "ml-dsa-scratch"
))]
pub type KeyStore =
    manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<Base, Signature>;
#[cfg(not(any(
    feature = "ml-dsa-fips204",
    feature = "ml-dsa-native",
    feature = "ml-dsa-scratch"
)))]
pub type KeyStore = Base;



pub fn open<E: manekey::ctaphid::entropy::EntropySource>(
    flash: &'static crate::storage::SharedFlash,
    entropy: &mut E,
    records: &mut manekey::ctaphid::storage::Storage<crate::storage::Journal>,
) -> Result<KeyStore, ()> {
    #[cfg(not(feature = "flash-managed-keys"))]
    let base = {
        let _ = records;
        let mut candidate = [0; 32];
        entropy.fill_entropy(&mut candidate).map_err(|_| ())?;
        DerivedPrivateKeyStore::new(crate::storage::device_secret(flash, candidate)?)
    };
    #[cfg(feature = "flash-managed-keys")]
    let base = open_managed_pages(crate::storage::Journal::keys(flash), entropy, records)?;
    #[cfg(feature = "ml-dsa-fips204")]
    let signature = manekey::ctaphid::pqc_signature_fips204::Fips204MlDsa44;
    #[cfg(feature = "ml-dsa-native")]
    let signature = manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44;
    #[cfg(feature = "ml-dsa-scratch")]
    let signature = {
        use manekey_fips204_scratch::ml_dsa_44::SignScratch;
        static SCRATCH: static_cell::StaticCell<SignScratch> = static_cell::StaticCell::new();

        Signature::new(SignScratch::init_zeroed(SCRATCH.uninit()))
    };
    #[cfg(any(
        feature = "ml-dsa-fips204",
        feature = "ml-dsa-native",
        feature = "ml-dsa-scratch"
    ))]
    {
        Ok(KeyStore::new(base, signature))
    }
    #[cfg(not(any(
        feature = "ml-dsa-fips204",
        feature = "ml-dsa-native",
        feature = "ml-dsa-scratch"
    )))]
    {
        Ok(base)
    }
}
