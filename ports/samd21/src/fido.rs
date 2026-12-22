use embedded_hal::digital::v2::{InputPin, OutputPin};
#[cfg(not(feature = "adc-3ap"))]
use manekey::crypto_service::entropy::HmacDrbgEntropy;
use manekey::{
    crypto_service::entropy::EntropySource,
    ctaphid::{
        crypto::SoftwareEs256,
        flash_key_storage::FlashKeyStorage,
        managed_key_store::{ManagedKeyError, ManagedPrivateKeyStore},
        pin_uv_auth::UnconfiguredPinUvAuth,
        storage::{Storage, MAX_RECORDS},
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    presence::{PresenceStatus, TimedPresenceConfig, TimedPresenceState, UserPresence},
    storage_region::FixedPageRegion,
};
use manekey_platform_support::object_media::{Flash, JournalPages};
use xiao_m0::hal::gpio::DynPin;

pub type Dispatcher<F, P, E> = TrustedDispatcher<
    JournalPages<F>,
    P,
    UnavailableUserVerification,
    UnconfiguredPinUvAuth,
    ManagedPrivateKeyStore<FlashKeyStorage<JournalPages<F>>, SoftwareEs256>,
    E,
>;

#[cfg(not(feature = "adc-3ap"))]
pub fn open<F: Flash + Clone, P: UserPresence, E: EntropySource>(
    flash: F,
    presence: P,
    source: E,
) -> Result<Dispatcher<F, P, HmacDrbgEntropy<E>>, ManagedKeyError> {
    let entropy = HmacDrbgEntropy::new(source).map_err(|_| ManagedKeyError::Entropy)?;
    open_with_entropy(flash, presence, entropy)
}

#[inline(never)]
pub fn open_with_entropy<F: Flash + Clone, P: UserPresence, E: EntropySource>(
    flash: F,
    presence: P,
    mut entropy: E,
) -> Result<Dispatcher<F, P, E>, ManagedKeyError> {
    let (mut records, assets) =
        open_media(flash, &mut entropy, cfg!(any()                           ))?;
    let root = assets.load_root()?;
    let mut keys = ManagedPrivateKeyStore::new(
        assets,
        root,
        SoftwareEs256,
        b"manekey-samd21-handle-v1",
        b"manekey-samd21-prf-v1",
    )?;
    keys.reconcile(&mut records)?;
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

#[cfg(feature = "adc-3ap-setup")]
pub fn initialize_root<F: Flash + Clone>(
    flash: F,
    mut entropy: impl EntropySource,
) -> Result<(), ManagedKeyError> {
    let (_, assets) = open_media(flash, &mut entropy, true)?;
    assets.load_root().map(|_| ())
}

fn open_media<F: Flash + Clone>(
    flash: F,
    entropy: &mut impl EntropySource,
    initialize: bool,
) -> Result<(Storage<JournalPages<F>>, FlashKeyStorage<JournalPages<F>>), ManagedKeyError> {
    let pages = JournalPages::new(flash.clone(), FixedPageRegion::new(2048, 1024, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;
    let mut records = Storage::new(pages);
    let mut empty = true;
    for i in 0..MAX_RECORDS {
        empty &= records
            .load_record_checked(i)
            .map_err(|_| ManagedKeyError::CorruptStorage)?
            .is_none();
    }
    let key_pages = JournalPages::new(flash, FixedPageRegion::new(0, 1024, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;
    #[cfg(not(feature = "fido-adc"))]
    let owner = *b"SAMD1F01";
    #[cfg(feature = "fido-adc")]
    let owner = *b"SAMD1ADC";
    let mut assets = FlashKeyStorage::open(key_pages, owner)?;
    if matches!(assets.load_root(), Err(ManagedKeyError::MissingAsset)) {
        if !initialize {
            return Err(ManagedKeyError::MissingAsset);
        }
        assets.initialize_root(entropy, empty)?;
    }
    Ok((records, assets))
}

pub struct Presence {
    button: DynPin,
    led: DynPin,
    wait: TimedPresenceState,
}
impl Presence {
    pub fn new(mut button: DynPin, mut led: DynPin) -> Self {
        button.into_pull_up_input();
        led.into_push_pull_output();
        led.set_high().unwrap();
        Self {
            button,
            led,
            wait: TimedPresenceConfig::low_active_button("d2", 30, 20_000).state(),
        }
    }
}
impl UserPresence for Presence {
    fn is_present(&mut self) -> bool {
        self.button.is_low().unwrap_or(false)
    }
    fn begin_wait(&mut self) {
        self.wait.begin_wait(crate::time::now_ms());
        self.led.set_low().unwrap();
    }
    fn poll(&mut self) -> PresenceStatus {
        let status = self
            .wait
            .poll(crate::time::now_ms(), self.button.is_low().unwrap_or(false));
        if !matches!(status, PresenceStatus::Pending) {
            self.led.set_high().unwrap();
        }
        status
    }
    fn cancel(&mut self) {
        self.wait.cancel();
        self.led.set_high().unwrap();
    }
    fn wait_for_presence(&mut self) -> bool {
        self.wait.is_confirmed() || self.button.is_low().unwrap_or(false)
    }
}
