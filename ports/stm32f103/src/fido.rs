use manekey::presence::{PresenceStatus, TimedPresenceConfig, TimedPresenceState, UserPresence};
#[cfg(not(feature = "setup"))]
use manekey::{
    crypto_service::entropy::EntropySource,
    ctaphid::{
        credential_signature::{CredentialSignatureBackend, Es256CredentialSignature},
        key_store::PrivateKeyStore,
        managed_key_store::ManagedKeyError,
        pin_uv_auth::UnconfiguredPinUvAuth,
        storage::Storage,
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
    storage_region::FixedPageRegion,
};
#[cfg(not(feature = "setup"))]
use manekey_platform_support::object_media::{Flash, JournalPages};
use stm32f1xx_hal::gpio::{Input, Output, PullUp, PushPull, gpioa::PA0, gpioc::PC13};

#[cfg(all(not(feature = "setup"), not(feature = "compact-card")))]
use manekey::ctaphid::crypto::SoftwareEs256 as Es256;

#[cfg(all(not(feature = "setup"), feature = "compact-card"))]
struct Es256;

#[cfg(all(not(feature = "setup"), feature = "compact-card"))]
mod compact {
    use super::Es256;
    use manekey::{
        crypto_service::p256::P256Signature,
        ctaphid::crypto::{Es256Backend, Es256Error, encode_es256_der},
    };
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    unsafe extern "C" {
        fn manekey_compact_p256_public(key: *const u8, out: *mut u8) -> i32;
        fn manekey_compact_p256_sign(
            key: *const u8,
            digest: *const u8,
            digest_len: usize,
            out: *mut u8,
        ) -> i32;
    }

    fn sign<'a>(
        key: &[u8; 32],
        digest: &[u8; 32],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        let mut raw = Zeroizing::new([0; 64]);

        let status = unsafe {
            manekey_compact_p256_sign(
                key.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                raw.as_mut_ptr(),
            )
        };
        if status != 0 {
            return Err(Es256Error::HardwareUnavailable);
        }
        let signature =
            P256Signature::from_slice(&*raw).map_err(|_| Es256Error::HardwareUnavailable)?;
        encode_es256_der(&signature, output)
    }

    impl Es256Backend for Es256 {
        fn public_key_xy(&mut self, key: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Es256Error> {
            let mut output = [0; 65];

            let status = unsafe { manekey_compact_p256_public(key.as_ptr(), output.as_mut_ptr()) };
            if status != 0 || output[0] != 4 {
                return Err(Es256Error::InvalidPrivateKey);
            }
            Ok((
                output[1..33].try_into().unwrap(),
                output[33..].try_into().unwrap(),
            ))
        }

        fn sign_der<'a>(
            &mut self,
            key: &[u8; 32],
            message: &[u8],
            output: &'a mut [u8],
        ) -> Result<&'a [u8], Es256Error> {
            sign(key, &Sha256::digest(message).into(), output)
        }

        fn sign_webauthn_der<'a>(
            &mut self,
            key: &[u8; 32],
            auth_data: &[u8],
            client_hash: &[u8; 32],
            output: &'a mut [u8],
        ) -> Result<&'a [u8], Es256Error> {
            let mut digest = Sha256::new();
            digest.update(auth_data);
            digest.update(client_hash);
            sign(key, &digest.finalize().into(), output)
        }
    }
}

#[cfg(not(feature = "setup"))]
pub(super) struct TrialKeys;

#[cfg(not(feature = "setup"))]
impl PrivateKeyStore for TrialKeys {


    fn create_key_material<E: EntropySource>(
        &mut self,
        _: &[u8; manekey::ctaphid::credential::CREDENTIAL_ID_LEN],
        entropy: &mut E,
    ) -> Option<[u8; 32]> {
        Es256CredentialSignature::new(Es256)
            .create_key_material(entropy)
            .ok()
    }

    fn public_key_xy(&mut self, key: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        Es256CredentialSignature::new(Es256).public_key_xy(key).ok()
    }

    fn sign<'a>(
        &mut self,
        key: &[u8; 32],
        auth: &[u8],
        hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        Es256CredentialSignature::new(Es256)
            .sign(key, &[auth, hash], output)
            .ok()
    }
}

#[cfg(not(feature = "setup"))]
pub type Dispatcher<F, E> = TrustedDispatcher<
    JournalPages<F>,
    Presence,
    UnavailableUserVerification,
    UnconfiguredPinUvAuth,
    TrialKeys,
    E,
>;

#[cfg(not(feature = "setup"))]
#[inline(never)]
pub fn open<F: Flash + Clone, E: EntropySource>(
    flash: F,
    presence: Presence,
    entropy: E,
) -> Result<Dispatcher<F, E>, ManagedKeyError> {
    let records = JournalPages::new(flash, FixedPageRegion::new(2048, 1024, 2))
        .map_err(|_| ManagedKeyError::Hardware)?;
    let mut records = Storage::new(records);
    for index in 0..manekey::ctaphid::storage::MAX_RECORDS {
        records
            .load_record_checked(index)
            .map_err(|_| ManagedKeyError::CorruptStorage)?;
    }
    Ok(TrustedDispatcher::new_with_transports(
        records,
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        TrialKeys,
        entropy,
        &[b"usb"],
    ))
}

pub struct Presence {
    button: PA0<Input<PullUp>>,
    led: PC13<Output<PushPull>>,
    wait: TimedPresenceState,
}

impl Presence {
    pub fn new(button: PA0<Input<PullUp>>, mut led: PC13<Output<PushPull>>) -> Self {
        led.set_high();
        Self {
            button,
            led,
            wait: TimedPresenceConfig::low_active_button("PA0", 30, 20_000).state(),
        }
    }
}

impl UserPresence for Presence {
    fn is_present(&mut self) -> bool {
        self.button.is_low()
    }

    fn begin_wait(&mut self) {
        self.wait.begin_wait(crate::time::now_ms());
        self.led.set_low();
    }

    fn poll(&mut self) -> PresenceStatus {
        let status = self.wait.poll(crate::time::now_ms(), self.button.is_low());
        if !matches!(status, PresenceStatus::Pending) {
            self.led.set_high();
        }
        status
    }

    fn cancel(&mut self) {
        self.wait.cancel();
        self.led.set_high();
    }

    fn wait_for_presence(&mut self) -> bool {
        self.wait.is_confirmed() || self.button.is_low()
    }
}
