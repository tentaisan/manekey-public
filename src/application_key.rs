

use crate::{
    application::{ApplicationId, ObjectError, ObjectId},
    authorization::{AuthorizationGrant, Operation, RequestScope},
    ctaphid::{
        credential::CredentialAlgorithm,
        key_store::{KEY_MATERIAL_LEN, PrivateKeyStore},
    },
};


pub struct FidoKeyOperation<'a, K> {
    backend: &'a mut K,
    material: &'a [u8; KEY_MATERIAL_LEN],
    object: ObjectId,
    algorithm: CredentialAlgorithm,
}

impl<'a, K: PrivateKeyStore> FidoKeyOperation<'a, K> {
    pub fn new(
        backend: &'a mut K,
        material: &'a [u8; KEY_MATERIAL_LEN],
        object: ObjectId,
        algorithm: CredentialAlgorithm,
    ) -> Result<Self, ObjectError> {
        if !backend.supports_algorithm(algorithm) {
            return Err(ObjectError::Unsupported);
        }
        Ok(Self {
            backend,
            material,
            object,
            algorithm,
        })
    }

    pub fn public_key_cose<'b>(&mut self, output: &'b mut [u8]) -> Result<&'b [u8], ObjectError> {
        self.backend
            .write_public_key_cose(self.algorithm, self.material, output)
            .ok_or(ObjectError::Io)
    }


    pub fn sign_credential<'b>(
        &mut self,
        auth_data: &[u8],
        client_data_hash: &[u8; 32],
        output: &'b mut [u8],
        grant: AuthorizationGrant,
        live_scope: RequestScope,
        now_ms: u64,
    ) -> Result<&'b [u8], ObjectError> {
        if live_scope.application != ApplicationId::Fido
            || live_scope.operation != Operation::Sign
            || live_scope.object != Some(self.object)
        {
            return Err(ObjectError::Denied);
        }
        grant
            .consume(live_scope, now_ms)
            .map_err(|_| ObjectError::Denied)?;
        self.backend
            .sign_for_algorithm(
                self.algorithm,
                self.material,
                auth_data,
                client_data_hash,
                output,
            )
            .ok_or(ObjectError::Io)
    }
}
