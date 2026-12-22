

use super::{CryptoError, SignatureAlgorithm, SignatureAssets, SigningRequest};
use crate::{
    application::{ApplicationId, ObjectId},
    authorization::{
        AuthorizationGrant, AuthorizationSession, Operation,
        purpose::{PurposePolicy, SignaturePurpose},
    },
};

fn string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes(input.get(..4)?.try_into().ok()?) as usize;
    let rest = input.get(4..)?;
    let value = rest.get(..length)?;
    *input = rest.get(length..)?;
    Some(value)
}


pub fn validate_payload(encoded: &[u8], namespace: &[u8]) -> bool {
    if namespace.is_empty() || namespace.len() > 255 || encoded.len() > 512 {
        return false;
    }
    let Some(mut fields) = encoded.strip_prefix(b"SSHSIG") else {
        return false;
    };
    if string(&mut fields) != Some(namespace) || string(&mut fields) != Some(&[][..]) {
        return false;
    }
    let length = match string(&mut fields) {
        Some(b"sha256") => 32,
        Some(b"sha512") => 64,
        _ => return false,
    };
    string(&mut fields).is_some_and(|digest| digest.len() == length) && fields.is_empty()
}


pub struct SshSignatureAssets<A> {
    assets: A,
    owner: ApplicationId,
    algorithm: SignatureAlgorithm,
    handle: [u8; 32],
    namespace: &'static [u8],
    policy: PurposePolicy,
}
impl<A: SignatureAssets> SshSignatureAssets<A> {
    pub fn new(
        assets: A,
        owner: ApplicationId,
        object: ObjectId,
        algorithm: SignatureAlgorithm,
        handle: [u8; 32],
        namespace: &'static [u8],
    ) -> Result<Self, CryptoError> {
        if namespace.is_empty()
            || namespace.len() > 255
            || assets.algorithm_for(owner, &handle)? != algorithm
            || super::asset_handle::AssetHeader::decode(&handle)?.object != object
        {
            return Err(CryptoError::Denied);
        }
        Ok(Self {
            assets,
            owner,
            algorithm,
            handle,
            namespace,
            policy: PurposePolicy::new(
                owner,
                object,
                &[Operation::Sign],
                &[SignaturePurpose::SshSignature],
            ),
        })
    }
    pub fn public_key(&mut self, output: &mut [u8]) -> Result<usize, CryptoError> {
        self.assets
            .public_key(self.owner, self.algorithm, &self.handle, output)
    }
    pub fn sign(
        &mut self,
        encoded: &[u8],
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now_ms: u64,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.fill(0);
        let scope = session.current().ok_or(CryptoError::Denied)?;
        if !validate_payload(encoded, self.namespace)
            || !self.policy.matches(scope, SignaturePurpose::SshSignature)
        {
            return Err(CryptoError::Denied);
        }
        let request = SigningRequest::new(session, self.algorithm, self.handle, encoded)?;
        match self
            .assets
            .sign_request(session, grant, now_ms, &request, output)
        {
            Ok(length) if length == self.algorithm.signature_len() && length <= output.len() => {
                Ok(length)
            }
            Ok(_) => {
                output.fill(0);
                Err(CryptoError::Backend)
            }
            Err(error) => {
                output.fill(0);
                Err(error)
            }
        }
    }
}
