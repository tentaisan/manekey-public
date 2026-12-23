

use super::{
    AuthorizationError, AuthorizationGrant, AuthorizationSession, Operation, RequestScope,
};
use crate::application::{ApplicationId, ObjectId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignaturePurpose {
    WebAuthn,
    SshAuthentication,
    SshSignature,
    DocumentSignature,
    GenericSignature,
}



pub struct PurposePolicy {
    owner: ApplicationId,
    object: ObjectId,
    operations: &'static [Operation],
    purposes: &'static [SignaturePurpose],
}

impl PurposePolicy {
    pub const fn new(
        owner: ApplicationId,
        object: ObjectId,
        operations: &'static [Operation],
        purposes: &'static [SignaturePurpose],
    ) -> Self {
        Self {
            owner,
            object,
            operations,
            purposes,
        }
    }


    pub fn matches(&self, scope: RequestScope, validated_purpose: SignaturePurpose) -> bool {
        scope.application == self.owner
            && scope.object == Some(self.object)
            && self.operations.contains(&scope.operation)
            && self.purposes.contains(&validated_purpose)
    }


    pub fn authorize(
        &self,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        validated_purpose: SignaturePurpose,
        now_ms: u64,
    ) -> Result<(), AuthorizationError> {
        let scope = session.current().ok_or(AuthorizationError::Denied)?;
        if !self.matches(scope, validated_purpose) {
            return Err(AuthorizationError::Denied);
        }
        grant.consume(scope, now_ms)
    }
}
