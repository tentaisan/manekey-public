
pub use crate::clock::Clock;
use crate::fido_media;
#[cfg(any(any()                   , feature = "composite-3ap"))]
use crate::media;
use manekey::ctaphid::{
    crypto::{SoftwareClientPinCrypto, SoftwareEs256},
    entropy::EntropySource,
    flash_key_storage::FlashKeyStorage,
    managed_key_store::{ManagedKeyError, ManagedPrivateKeyStore},
    pin_uv_auth::{JournaledPinUvAuthStorage, StoredPinUvAuthProvider},
    storage::{MAX_RECORDS, Storage},
};
use manekey_platform_support::object_media::Flash;

pub type RecordsFor<F> = fido_media::PagesFor<F>;
pub type KeysFor<F> = ManagedPrivateKeyStore<FlashKeyStorage<RecordsFor<F>>, SoftwareEs256>;
pub type PinFor<F> = StoredPinUvAuthProvider<
    JournaledPinUvAuthStorage<RecordsFor<F>>,
    SoftwareClientPinCrypto,
    Clock,
>;
#[cfg(any(any()                   , feature = "composite-3ap"))]
pub type Records = RecordsFor<media::Nvmc>;
#[cfg(any(any()                   , feature = "composite-3ap"))]
pub type Keys = KeysFor<media::Nvmc>;
#[cfg(any(any()                   , feature = "composite-3ap"))]
pub type Pin = PinFor<media::Nvmc>;

#[cfg(any(any()                   , feature = "composite-3ap"))]
#[inline(never)]
pub fn open<E: EntropySource>(
    entropy: &mut E,
    timer: nrf52832_pac::TIMER2,
) -> (Storage<Records>, Keys, Pin) {
    start_clock(timer);
    let mut records = Storage::new(media::credentials());
    let (keys, pin) = open_backends(&mut records, entropy);
    (records, keys, pin)
}

pub fn start_clock(timer: nrf52832_pac::TIMER2) {
    timer.tasks_stop.write(|w| unsafe { w.bits(1) });
    timer.mode.reset();
    timer.bitmode.write(|w| unsafe { w.bits(3) });
    timer.prescaler.write(|w| unsafe { w.bits(4) });
    timer.tasks_clear.write(|w| unsafe { w.bits(1) });
    timer.tasks_start.write(|w| unsafe { w.bits(1) });
}

#[cfg(any(any()                   , feature = "composite-3ap"))]
#[inline(never)]
pub fn open_backends<E: EntropySource>(
    records: &mut Storage<Records>,
    entropy: &mut E,
) -> (Keys, Pin) {
    open_backends_with(records, entropy, media::Nvmc)
}

#[inline(never)]
pub fn open_backends_with<E: EntropySource, F: Flash + Copy>(
    records: &mut Storage<RecordsFor<F>>,
    entropy: &mut E,
    flash: F,
) -> (KeysFor<F>, PinFor<F>) {
    let mut empty = true;
    for index in 0..MAX_RECORDS {
        empty &= records.load_record_checked(index).unwrap().is_none();
    }
    let mut assets = FlashKeyStorage::open(fido_media::roots_with(flash), *b"HY2-FID1").unwrap();
    if matches!(assets.load_root(), Err(ManagedKeyError::MissingAsset)) {
        assert!(
            cfg!(any(
                feature = "managed-key-setup",
                feature = "ble-persistent-fido-probe",
                feature = "composite-setup-test",
                feature = "composite-setup-physical-test",
                feature = "composite-setup-candidate"
            )),
            "root setup not enabled"
        );
        assets.initialize_root(entropy, empty).unwrap();
    }
    let root = assets.load_root().unwrap();
    let mut keys = KeysFor::<F>::new(
        assets,
        root,
        SoftwareEs256,
        b"manekey-hy0020-flash-handle-v1",
        b"manekey-hy0020-flash-prf-v1",
    )
    .unwrap();
    keys.reconcile(records).unwrap();
    let pin = PinFor::<F>::new_with_clock(
        JournaledPinUvAuthStorage::new(fido_media::pin_with(flash)),
        Clock,
    );
    (keys, pin)
}
