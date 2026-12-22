// SPDX-License-Identifier: AGPL-3.0-only

use crate::backend::{
    FilePinStorage, FileStorage, HostPresence, HostPresenceControl, HostTokenClock, OsEntropy,
};
#[cfg(feature = "host-signatures")]
use manekey::ctaphid::{
    credential::CredentialAlgorithm, key_store::AssetPrivateKeyStore, storage::MAX_RECORDS,
};
use manekey::{
    boundary::host_worker::{HostWorker, WorkerCancellation},
    crypto_service::SignatureAlgorithm,
    ctaphid::{
        key_store::FlashPrivateKeyStore,
        pin_uv_auth::{JournaledPinUvAuthStorage, StoredPinUvAuthProvider},
        storage::Storage,
        trusted::TrustedDispatcher,
        user_verification::UnavailableUserVerification,
    },
};
#[cfg(feature = "host-signatures")]
use manekey_host_runtime::{HostAssets, HostSignatures};
use std::{io, path::Path, time::Duration};


pub fn read_confirmations(control: HostPresenceControl) {
    crate::confirmation::read_input(control);
}


pub fn with_card_confirmation<T>(
    control: HostPresenceControl,
    serve: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use std::sync::mpsc;

    let input = control.clone();
    std::thread::spawn(move || read_confirmations(input));
    std::thread::scope(|scope| {
        let (stop, stopped) = mpsc::channel::<()>();
        scope.spawn(move || {
            let mut last = None;
            loop {
                let pending = control.pending_request();
                if pending != last
                    && let Some(request) = pending
                {
                    control.print_prompt(request);
                }
                last = pending;
                if stopped.recv_timeout(Duration::from_millis(10))
                    != Err(mpsc::RecvTimeoutError::Timeout)
                {
                    break;
                }
            }
        });
        let result = serve();
        drop(stop);
        result
    })
}


pub fn open(
    directory: &Path,
    rsa: SignatureAlgorithm,
    token_transport: manekey::ctaphid::pin_uv_auth::TokenTransport,
) -> io::Result<(HostWorker, HostPresenceControl, FileStorage)> {
    crate::storage_gate::check_fido(directory)?;
    let root = FileStorage::open(directory)?;
    let credentials = FileStorage::open(directory.join("credentials"))?;
    let pin = StoredPinUvAuthProvider::new_with_clock(
        JournaledPinUvAuthStorage::new(FilePinStorage::open(directory)?),
        HostTokenClock::new(),
    )
    .with_reset_window(0)
    .with_token_transport(token_transport);
    #[cfg(feature = "pin-policy-experimental")]
    let pin = pin.with_pin_policy();
    #[cfg(feature = "persistent-puat-experimental")]
    let pin = manekey::ctaphid::pin_uv_auth::PersistentPinUvAuthProvider::new(
        pin,
        crate::persistent::FilePersistentTokens::open(directory)?,
    );
    let (presence, control) = HostPresence::new(30_000);
    let cancellation = WorkerCancellation::new();
    let storage = Storage::new(credentials);
    let entropy = OsEntropy::open()?;
    #[cfg(feature = "host-signatures")]
    let mut storage = storage;
    #[cfg(feature = "host-signatures")]
    let mut entropy = entropy;
    #[cfg(feature = "host-signatures")]
    let keys = {
        let asset_path = directory.join("assets");
        for index in 0..MAX_RECORDS {
            if let Some(record) = storage
                .load_record_checked(index)
                .map_err(|_| io::Error::other("invalid credential storage"))?
            {
                if matches!(
                    record.credential.algorithm,
                    CredentialAlgorithm::Ed25519
                        | CredentialAlgorithm::Rs256
                        | CredentialAlgorithm::MlDsa65
                        | CredentialAlgorithm::MlDsa87
                ) && !asset_path.join("root").exists()
                {
                    return Err(io::Error::other("asset root missing for saved credentials"));
                }
            }
        }
        let assets = HostAssets::open(&asset_path, HostSignatures, &mut entropy)
            .map_err(|e| io::Error::other(format!("asset open failed: {e:?}")))?;
        let mut keys = AssetPrivateKeyStore::<_, _, 3104>::new(FlashPrivateKeyStore, assets, rsa)
            .ok_or_else(|| io::Error::other("invalid RSA profile"))?
            .with_cancellation(cancellation.clone());
        keys.reconcile(&mut storage)
            .map_err(|_| io::Error::other("asset reconciliation failed"))?;
        keys
    };
    #[cfg(not(feature = "host-signatures"))]
    let keys = {
        let _ = rsa;
        FlashPrivateKeyStore
    };
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        storage,
        presence,
        UnavailableUserVerification,
        pin,
        keys,
        entropy,
        manekey::transport::USB_TRANSPORTS,
        control.clone(),
    );
    let worker = HostWorker::spawn(dispatcher, cancellation, Duration::from_secs(120))?;
    Ok((worker, control, root))
}
