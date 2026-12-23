

use super::{CreatedCredential, KeyLifecycleError, PrivateKeyStore};
use crate::{
    application::{ApplicationId, ObjectId},
    authorization::{
        AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
        VerificationStatus,
    },
    crypto_service::{SignatureAlgorithm, SignatureAssets, SigningRequest},
    ctaphid::{
        credential::CredentialAlgorithm,
        entropy::EntropySource,
        storage::{MAX_RECORDS, Storage, StorageBackend},
    },
};
use zeroize::Zeroize;

pub trait CancellationContext {
    fn cancelled(&self) -> bool;
}
pub struct NoCancellation;
impl CancellationContext for NoCancellation {
    fn cancelled(&self) -> bool {
        false
    }
}
pub struct AssetPrivateKeyStore<K, A, const INPUT: usize, C = NoCancellation> {
    fallback: K,
    assets: A,
    rsa: SignatureAlgorithm,
    message: [u8; INPUT],
    created: Option<CreatedCredential>,
    cancellation: C,
    session: AuthorizationSession,
}
impl<K, A, const N: usize> AssetPrivateKeyStore<K, A, N> {
    pub fn new(fallback: K, assets: A, rsa: SignatureAlgorithm) -> Option<Self> {
        matches!(
            rsa,
            SignatureAlgorithm::Rs2562048 | SignatureAlgorithm::Rs2563072
        )
        .then_some(Self {
            fallback,
            assets,
            rsa,
            message: [0; N],
            created: None,
            cancellation: NoCancellation,
            session: AuthorizationSession::new(ApplicationId::Fido, 0),
        })
    }
}
impl<K, A, const N: usize, C> AssetPrivateKeyStore<K, A, N, C> {
    pub fn with_cancellation<D>(self, cancellation: D) -> AssetPrivateKeyStore<K, A, N, D> {
        AssetPrivateKeyStore {
            fallback: self.fallback,
            assets: self.assets,
            rsa: self.rsa,
            message: self.message,
            created: self.created,
            cancellation,
            session: self.session,
        }
    }
    fn new_algorithm(&self, a: CredentialAlgorithm) -> Option<SignatureAlgorithm> {
        match a {
            CredentialAlgorithm::Ed25519 => Some(SignatureAlgorithm::Ed25519),
            CredentialAlgorithm::Rs256 => Some(self.rsa),
            CredentialAlgorithm::MlDsa65 => Some(SignatureAlgorithm::MlDsa65),
            CredentialAlgorithm::MlDsa87 => Some(SignatureAlgorithm::MlDsa87),
            _ => None,
        }
    }
}
impl<K: PrivateKeyStore, A: SignatureAssets, const N: usize, C: CancellationContext>
    AssetPrivateKeyStore<K, A, N, C>
{
    fn resolve(&self, a: CredentialAlgorithm, handle: &[u8; 32]) -> Option<SignatureAlgorithm> {
        self.new_algorithm(a)?;
        let actual = self
            .assets
            .algorithm_for(ApplicationId::Fido, handle)
            .ok()?;
        (actual.cose() == a.cose_algorithm()).then_some(actual)
    }
    pub fn reconcile<B: StorageBackend>(
        &mut self,
        storage: &mut Storage<B>,
    ) -> Result<(), KeyLifecycleError> {
        let mut references = heapless::Vec::<(SignatureAlgorithm, [u8; 32]), MAX_RECORDS>::new();
        storage.for_each_record_checked(
            |_| KeyLifecycleError::BackendFailure,
            |record| {
                let c = record.credential;
                if self.new_algorithm(c.algorithm).is_some() {
                    let a = self
                        .resolve(c.algorithm, &c.key_material)
                        .ok_or(KeyLifecycleError::InvalidHandle)?;
                    references
                        .push((a, c.key_material))
                        .map_err(|_| KeyLifecycleError::BackendFailure)?;
                }
                Ok(())
            },
        )?;
        self.assets
            .collect(ApplicationId::Fido, &references)
            .map_err(|_| KeyLifecycleError::BackendFailure)
    }
}
// This adapter is called only after the CTAP handler authorizes the exact FIDO operation.
// The internal grant is a scoped service handoff, not another UI or evidence of local UV.
struct AuthorizedFidoCall;
impl VerificationProvider for AuthorizedFidoCall {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn cancel(&mut self) {}
}
impl<K: PrivateKeyStore, A: SignatureAssets, const N: usize, C: CancellationContext> PrivateKeyStore
    for AssetPrivateKeyStore<K, A, N, C>
{
    fn uses_none_attestation(&self, algorithm: CredentialAlgorithm) -> bool {
        self.new_algorithm(algorithm).is_none() && self.fallback.uses_none_attestation(algorithm)
    }
    fn operation_cancelled(&self) -> bool {
        self.cancellation.cancelled() || self.fallback.operation_cancelled()
    }
    fn begin_transaction(&mut self) {
        self.session.disconnect();
        self.created = None;
        self.fallback.begin_transaction();
    }
    fn take_created_credential(&mut self) -> Option<CreatedCredential> {
        self.created
            .take()
            .or_else(|| self.fallback.take_created_credential())
    }
    fn supports_algorithm(&self, a: CredentialAlgorithm) -> bool {
        self.fallback.supports_algorithm(a)
            || self.new_algorithm(a).is_some_and(|a| {
                self.assets.supports_algorithm(a)
                    && a.signature_len() <= crate::ctaphid::ctap2::buffers::CREDENTIAL_SIGNATURE_LEN
                    && a.public_key_max() <= crate::ctaphid::ctap2::buffers::CREDENTIAL_COSE_KEY_LEN
                    && N >= crate::ctaphid::ctap2::buffers::ATTESTED_AUTH_DATA_LEN + 32
            })
    }
    fn supports_hmac_secret(&self, a: CredentialAlgorithm) -> bool {
        if self.new_algorithm(a).is_some() {
            self.supports_algorithm(a)
        } else {
            self.fallback.supports_hmac_secret(a)
        }
    }
    fn create_key_material<E: EntropySource>(
        &mut self,
        id: &[u8; 16],
        e: &mut E,
    ) -> Option<[u8; 32]> {
        self.create_key_material_for_algorithm(CredentialAlgorithm::Es256, id, e)
    }
    fn create_key_material_for_algorithm<E: EntropySource>(
        &mut self,
        a: CredentialAlgorithm,
        id: &[u8; 16],
        e: &mut E,
    ) -> Option<[u8; 32]> {
        if self.operation_cancelled() || !self.supports_algorithm(a) {
            return None;
        }
        let material = if let Some(algorithm) = self.new_algorithm(a) {
            let mut generated = None;
            for object in 0..MAX_RECORDS {
                match self
                    .assets
                    .create(ApplicationId::Fido, ObjectId(object as u16), algorithm, e)
                {
                    Ok(handle) => {
                        generated = Some(handle);
                        break;
                    }
                    Err(crate::crypto_service::CryptoError::Busy) => continue,
                    Err(_) => return None,
                }
            }
            generated?
        } else {
            self.fallback.create_key_material_for_algorithm(a, id, e)?
        };
        self.created = Some(CreatedCredential {
            id: *id,
            algorithm: a,
            material,
        });
        if self.operation_cancelled() {
            let _ = self.release_key_material(a, &material);
            return None;
        }
        Some(material)
    }
    fn release_key_material(
        &mut self,
        a: CredentialAlgorithm,
        material: &[u8; 32],
    ) -> Result<(), KeyLifecycleError> {
        let result = if self.new_algorithm(a).is_some() {
            let actual = self
                .resolve(a, material)
                .ok_or(KeyLifecycleError::InvalidHandle)?;
            self.assets
                .release(ApplicationId::Fido, actual, material)
                .map_err(|_| KeyLifecycleError::BackendFailure)
        } else {
            self.fallback.release_key_material(a, material)
        };
        if result.is_ok()
            && self
                .created
                .as_ref()
                .is_some_and(|c| c.algorithm == a && &c.material == material)
        {
            self.created = None;
        }
        result
    }
    fn reset_credential_keys(&mut self) -> Result<(), KeyLifecycleError> {
        self.session.disconnect();
        self.assets
            .reset(ApplicationId::Fido)
            .map_err(|_| KeyLifecycleError::BackendFailure)?;
        self.created = None;
        self.fallback.reset_credential_keys()
    }
    fn public_key_xy(&mut self, material: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        self.fallback.public_key_xy(material)
    }
    fn write_public_key_cose<'a>(
        &mut self,
        a: CredentialAlgorithm,
        material: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        if self.new_algorithm(a).is_some() {
            let actual = self.resolve(a, material)?;
            let n = self
                .assets
                .public_key_cose(ApplicationId::Fido, actual, material, output)
                .ok()?;
            Some(&output[..n])
        } else {
            self.fallback.write_public_key_cose(a, material, output)
        }
    }
    fn sign<'a>(
        &mut self,
        material: &[u8; 32],
        auth: &[u8],
        hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        self.sign_for_algorithm(CredentialAlgorithm::Es256, material, auth, hash, output)
    }
    fn sign_for_algorithm<'a>(
        &mut self,
        a: CredentialAlgorithm,
        material: &[u8; 32],
        auth: &[u8],
        hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        if self.operation_cancelled() {
            output.zeroize();
            return None;
        }
        let n = if self.new_algorithm(a).is_some() {
            let actual = self.resolve(a, material)?;
            let object = crate::crypto_service::asset_handle::AssetHeader::decode(material)
                .ok()?
                .object;
            let len = auth.len().checked_add(32)?;
            let Some(payload) = crate::ctaphid::webauthn_payload::WebAuthnPayload::new(auth, hash)
            else {
                output.zeroize();
                return None;
            };
            if len > N {
                output.zeroize();
                return None;
            }
            self.message[..auth.len()].copy_from_slice(auth);
            self.message[auth.len()..len].copy_from_slice(hash);
            let result = (|| {
                let scope = self.session.begin(Operation::Sign, Some(object)).ok()?;
                let policy = crate::authorization::purpose::PurposePolicy::new(
                    ApplicationId::Fido,
                    object,
                    &[Operation::Sign],
                    &[crate::authorization::purpose::SignaturePurpose::WebAuthn],
                );
                if !payload.permitted_by(&policy, scope) {
                    return None;
                }
                let request =
                    SigningRequest::new(&self.session, actual, *material, &self.message[..len])
                        .ok()?;
                let mut flow = VerificationFlow::new(AuthorizedFidoCall);
                flow.begin(scope, 0, 1).ok()?;
                let grant = flow.poll(scope, 0).ok()??;
                self.assets
                    .sign_request(&self.session, grant, 0, &request, output)
                    .ok()
            })();
            self.message[..len].zeroize();
            self.session.finish();
            match result {
                Some(len) => len,
                None => {
                    output.zeroize();
                    return None;
                }
            }
        } else {
            match self
                .fallback
                .sign_for_algorithm(a, material, auth, hash, output)
            {
                Some(signature) => signature.len(),
                None => {
                    output.zeroize();
                    return None;
                }
            }
        };
        if self.operation_cancelled() {
            output.zeroize();
            return None;
        }
        Some(&output[..n])
    }
    fn hmac_secret_cred_random(&mut self, m: &[u8; 32], v: bool) -> Option<[u8; 32]> {
        self.fallback.hmac_secret_cred_random(m, v)
    }
    fn evaluate_credential_prf(
        &mut self,
        a: CredentialAlgorithm,
        m: &[u8; 32],
        v: bool,
        salt: &[u8; 32],
    ) -> Option<[u8; 32]> {
        if self.new_algorithm(a).is_some() {
            let actual = self.resolve(a, m)?;
            self.assets
                .prf(ApplicationId::Fido, actual, m, v, salt)
                .ok()
        } else {
            self.fallback.evaluate_credential_prf(a, m, v, salt)
        }
    }
}
