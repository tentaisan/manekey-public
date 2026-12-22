





#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationResult {

    Verified,

    Denied,

    Unavailable,
}

impl VerificationResult {

    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}






/// Reports identity verification independently of presence.
pub trait UserVerification {
    fn supports_uv(&self) -> bool {
        false
    }

    fn verify(&mut self) -> VerificationResult;

    fn verify_request(&mut self, _request: LocalVerificationRequest) -> VerificationResult {
        self.verify()
    }

    fn cancel(&mut self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalVerificationOperation {
    MakeCredential,
    GetAssertion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalVerificationRequest {
    pub operation: LocalVerificationOperation,
    pub rp_id_hash: [u8; 32],
    pub client_data_hash: [u8; 32],
}


pub trait VerificationContext {
    fn scope(&self) -> Option<crate::authorization::RequestScope>;
    fn now_ms(&self) -> u64;
}


pub struct GrantedUserVerification<C> {
    context: C,
    request: LocalVerificationRequest,
    grant: Option<crate::authorization::AuthorizationGrant>,
}

impl<C: VerificationContext> GrantedUserVerification<C> {
    pub fn new(
        context: C,
        request: LocalVerificationRequest,
        grant: crate::authorization::AuthorizationGrant,
    ) -> Self {
        Self {
            context,
            request,
            grant: Some(grant),
        }
    }
}

impl<C: VerificationContext> UserVerification for GrantedUserVerification<C> {
    fn supports_uv(&self) -> bool {
        true
    }
    fn verify(&mut self) -> VerificationResult {
        self.cancel();
        VerificationResult::Denied
    }

    fn verify_request(&mut self, request: LocalVerificationRequest) -> VerificationResult {
        use crate::{application::ApplicationId, authorization::Operation};
        let Some(grant) = self.grant.take() else {
            return VerificationResult::Denied;
        };
        let Some(scope) = self.context.scope() else {
            return VerificationResult::Denied;
        };
        let operation = match request.operation {
            LocalVerificationOperation::MakeCredential => Operation::Write,
            LocalVerificationOperation::GetAssertion => Operation::Sign,
        };
        if request != self.request
            || scope.application != ApplicationId::Fido
            || scope.operation != operation
        {
            return VerificationResult::Denied;
        }
        if grant.consume(scope, self.context.now_ms()).is_ok() {
            VerificationResult::Verified
        } else {
            VerificationResult::Denied
        }
    }

    fn cancel(&mut self) {
        self.grant = None;
    }
}


pub struct UnavailableUserVerification;

impl UserVerification for UnavailableUserVerification {
    fn verify(&mut self) -> VerificationResult {
        VerificationResult::Unavailable
    }
}






/// Identity-verification bypass for explicit test profiles, not genuine UV.
pub struct AlwaysVerified;

impl UserVerification for AlwaysVerified {
    fn supports_uv(&self) -> bool {
        true
    }
    fn verify(&mut self) -> VerificationResult {
        VerificationResult::Verified
    }
}
