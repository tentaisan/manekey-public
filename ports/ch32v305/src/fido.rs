
use crate::{
    hardware_rng::RawRng,
    media::{self, MediaFlash},
    media_layout,
};
use manekey::{
    crypto_service::entropy::{EntropyError, EntropySource, HmacDrbgEntropy},
    ctaphid::{
        flash_key_storage::FlashKeyStorage,
        managed_key_store::{ManagedKeyError, ManagedPrivateKeyStore},
        pin_uv_auth::UnconfiguredPinUvAuth,
        storage::{MAX_RECORDS, Storage},
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
};
use manekey_platform_support::object_media::JournalPages;

#[cfg(any(feature = "fido-compact-es256", feature = "usb-3ap-pmp"))]
pub use compact_es256::FidoEs256;
#[cfg(not(any(feature = "fido-compact-es256", feature = "usb-3ap-pmp")))]
use manekey::ctaphid::crypto::SoftwareEs256 as FidoEs256;

#[cfg(any(feature = "fido-compact-es256", feature = "usb-3ap-pmp"))]
#[path = "fido/compact_es256.rs"]
mod compact_es256;

pub struct RngEntropy(RawRng);
impl RngEntropy {
    pub fn new(rng: RawRng) -> Self {
        Self(rng)
    }
}
impl EntropySource for RngEntropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0.fill(out).map_err(|e| match e {
            crate::rng_core::Error::Unavailable => EntropyError::Unavailable,
            crate::rng_core::Error::HealthCheckFailed => EntropyError::HealthCheckFailed,
        })
    }
}
type Pages = JournalPages<MediaFlash>;
type ClassicalKeys = ManagedPrivateKeyStore<FlashKeyStorage<Pages>, FidoEs256>;
#[cfg(not(feature = "fido-mldsa-native"))]
type Keys = ClassicalKeys;
#[cfg(feature = "fido-mldsa-native")]
type Keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    ClassicalKeys,
    manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
>;
type Entropy = HmacDrbgEntropy<RngEntropy>;

pub fn milliseconds() -> u64 {
    #[cfg(feature = "fido-mldsa-native")]
    {
        crate::clock::milliseconds()
    }
    #[cfg(not(feature = "fido-mldsa-native"))]
    {
        embassy_time::Instant::now().as_millis()
    }
}
pub type Dispatcher<P, E = Entropy> =
    TrustedDispatcher<Pages, P, UnavailableUserVerification, UnconfiguredPinUvAuth, Keys, E>;

#[cfg_attr(feature = "fido-mldsa-native", inline(never))]
pub fn open<P: manekey::presence::UserPresence>(
    flash: MediaFlash,
    rng: RawRng,
    presence: P,
) -> Result<Dispatcher<P>, ManagedKeyError> {
    open_with_transports(flash, rng, presence, &[])
}

#[cfg_attr(feature = "fido-mldsa-native", inline(never))]
pub fn open_with_transports<P: manekey::presence::UserPresence>(
    flash: MediaFlash,
    rng: RawRng,
    presence: P,
    transports: &'static [&'static [u8]],
) -> Result<Dispatcher<P>, ManagedKeyError> {
    let entropy = HmacDrbgEntropy::new(RngEntropy(rng)).map_err(|_| ManagedKeyError::Entropy)?;
    open_with_entropy(flash, presence, transports, entropy)
}

#[inline(always)]
pub fn open_with_entropy<P: manekey::presence::UserPresence, E: EntropySource>(
    flash: MediaFlash,
    presence: P,
    transports: &'static [&'static [u8]],
    mut entropy: E,
) -> Result<Dispatcher<P, E>, ManagedKeyError> {
    let pages = media::journal(flash.clone(), media_layout::CREDENTIALS)
        .map_err(|_| ManagedKeyError::Hardware)?;
    let mut records = Storage::new(pages);
    let mut empty = true;
    for index in 0..MAX_RECORDS {
        empty &= records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?
            .is_none();
    }
    let key_pages =
        media::journal(flash, media_layout::KEYS).map_err(|_| ManagedKeyError::Hardware)?;
    let mut assets = FlashKeyStorage::open(key_pages, *b"CH305F01")?;
    if matches!(assets.load_root(), Err(ManagedKeyError::MissingAsset)) {
        if !cfg!(feature = "fido-setup") {
            return Err(ManagedKeyError::MissingAsset);
        }
        assets.initialize_root(&mut entropy, empty)?;
    }
    let root = assets.load_root()?;
    let mut keys = ClassicalKeys::new(
        assets,
        root,
        FidoEs256,
        b"manekey-ch305-handle-v1",
        b"manekey-ch305-prf-v1",
    )?;
    keys.reconcile(&mut records)?;
    #[cfg(feature = "fido-mldsa-native")]
    let keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        keys,
        manekey::ctaphid::pqc_signature_mldsa_native::MldsaNativeMlDsa44,
    );
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        keys,
        entropy,
        transports,
    ))
}


pub struct PhysicalPresence {
    pin: ch32_hal::gpio::Input<'static>,
    state: manekey::presence::TimedPresenceState,
}

impl PhysicalPresence {
    pub fn new(pin: ch32_hal::Peri<'static, ch32_hal::peripherals::PB12>) -> Self {
        Self {
            pin: ch32_hal::gpio::Input::new(pin, ch32_hal::gpio::Pull::Up),
            state: manekey::presence::TimedPresenceConfig::low_active_button("pb12", 30, 20_000)
                .state(),
        }
    }
}

impl manekey::presence::UserPresence for PhysicalPresence {
    fn is_present(&mut self) -> bool {
        self.pin.is_low()
    }
    fn begin_wait(&mut self) {
        self.state.begin_wait(milliseconds());
    }
    fn poll(&mut self) -> manekey::presence::PresenceStatus {
        self.state.poll(milliseconds(), self.pin.is_low())
    }
    fn cancel(&mut self) {
        self.state.cancel();
    }
    fn wait_for_presence(&mut self) -> bool {
        self.state.is_confirmed() || self.pin.is_low()
    }
}
