

use crate::application::{ApplicationId, ObjectId};
use core::cell::Cell;

pub mod challenge;
pub mod pin;
pub mod purpose;
pub mod request_queue;


pub struct AuthorizationSession {
    application: ApplicationId,
    connection: u32,
    generation: Cell<u64>,
    sequence: Cell<u64>,
    current: Cell<Option<RequestScope>>,
    exhausted: Cell<bool>,
}

impl AuthorizationSession {
    pub const fn new(application: ApplicationId, connection: u32) -> Self {
        Self {
            application,
            connection,
            generation: Cell::new(0),
            sequence: Cell::new(0),
            current: Cell::new(None),
            exhausted: Cell::new(false),
        }
    }

    pub fn begin(
        &self,
        operation: Operation,
        object: Option<ObjectId>,
    ) -> Result<RequestScope, AuthorizationError> {
        if self.exhausted.get() {
            return Err(AuthorizationError::Denied);
        }
        if self.current.get().is_some() {
            return Err(AuthorizationError::Busy);
        }
        let Some(request) = self.sequence.get().checked_add(1) else {
            self.exhausted.set(true);
            return Err(AuthorizationError::Denied);
        };
        self.sequence.set(request);
        let scope = RequestScope {
            application: self.application,
            connection: self.connection,
            generation: self.generation.get(),
            request,
            operation,
            object,
        };
        self.current.set(Some(scope));
        Ok(scope)
    }

    pub fn current(&self) -> Option<RequestScope> {
        self.current.get()
    }

    pub fn finish(&self) {
        self.current.set(None);
    }

    pub fn disconnect(&self) {
        self.finish();
        match self.generation.get().checked_add(1) {
            Some(generation) => self.generation.set(generation),
            None => self.exhausted.set(true),
        }
    }
}

pub trait AuthorizationClock {
    fn now_ms(&self) -> u64;
}

impl<C: AuthorizationClock> crate::ctaphid::user_verification::VerificationContext
    for (&AuthorizationSession, &C)
{
    fn scope(&self) -> Option<RequestScope> {
        self.0.current()
    }
    fn now_ms(&self) -> u64 {
        self.1.now_ms()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    ReadState,
    Write,
    Delete,
    Reset,
    Sign,
    GenerateKey,
    ReadPublicKey,
    SignPrehash,
    Agree,
    DeriveKey,
    Encapsulate,
    Decapsulate,
    Seal,
    Open,
    ImportPublic,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestScope {
    pub application: ApplicationId,
    pub connection: u32,
    pub generation: u64,
    pub request: u64,
    pub operation: Operation,
    pub object: Option<ObjectId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationStatus {
    Pending,
    Verified,
    Denied,
    Unavailable,
}


pub trait VerificationProvider {
    fn begin(&mut self, scope: RequestScope) -> VerificationStatus;
    fn poll(&mut self) -> VerificationStatus;
    fn cancel(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
    Busy,
    Denied,
    Unavailable,
    Expired,
    WrongRequest,
    NotVerified,
}


#[derive(Debug)]
pub struct AuthorizationGrant {
    scope: RequestScope,
    issued: u64,
    expires: u64,
}


pub fn consume_grant(
    grant: AuthorizationGrant,
    live: RequestScope,
    owner: ApplicationId,
    operation: Operation,
    object: Option<ObjectId>,
    now_ms: u64,
) -> Result<(), AuthorizationError> {
    if live.application != owner || live.operation != operation || live.object != object {
        return Err(AuthorizationError::Denied);
    }
    grant.consume(live, now_ms)
}

impl AuthorizationGrant {

    pub fn validate(&self, scope: RequestScope, now_ms: u64) -> Result<(), AuthorizationError> {
        if self.scope != scope {
            return Err(AuthorizationError::WrongRequest);
        }
        if now_ms < self.issued || now_ms >= self.expires {
            return Err(AuthorizationError::Expired);
        }
        Ok(())
    }

    pub fn consume(self, scope: RequestScope, now_ms: u64) -> Result<(), AuthorizationError> {
        self.validate(scope, now_ms)
    }
}


pub struct VerificationFlow<P> {
    provider: P,
    pending: Option<(RequestScope, u64, u64)>,
    verified: bool,
}

impl<P: VerificationProvider> VerificationFlow<P> {
    pub const fn new(provider: P) -> Self {
        Self {
            provider,
            pending: None,
            verified: false,
        }
    }

    pub fn begin(
        &mut self,
        scope: RequestScope,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Result<VerificationStatus, AuthorizationError> {
        if self.pending.is_some() {
            return Err(AuthorizationError::Busy);
        }
        let expires = now_ms
            .checked_add(timeout_ms)
            .filter(|_| timeout_ms != 0)
            .ok_or(AuthorizationError::Expired)?;
        self.pending = Some((scope, now_ms, expires));
        let status = self.provider.begin(scope);
        self.verified = status == VerificationStatus::Verified;
        self.accept_status(status)
    }

    fn accept_status(
        &mut self,
        status: VerificationStatus,
    ) -> Result<VerificationStatus, AuthorizationError> {
        match status {
            VerificationStatus::Denied => {
                self.cancel();
                Err(AuthorizationError::Denied)
            }
            VerificationStatus::Unavailable => {
                self.cancel();
                Err(AuthorizationError::Unavailable)
            }
            status => Ok(status),
        }
    }


    pub fn poll(
        &mut self,
        scope: RequestScope,
        now_ms: u64,
    ) -> Result<Option<AuthorizationGrant>, AuthorizationError> {
        let (pending, issued, expires) = self.pending.ok_or(AuthorizationError::NotVerified)?;
        if pending != scope {
            return Err(AuthorizationError::WrongRequest);
        }
        if now_ms < issued || now_ms >= expires {
            self.cancel();
            return Err(AuthorizationError::Expired);
        }
        let status = if self.verified {
            VerificationStatus::Verified
        } else {
            self.provider.poll()
        };
        match self.accept_status(status)? {
            VerificationStatus::Verified => {
                self.pending = None;
                self.verified = false;
                self.provider.cancel();
                Ok(Some(AuthorizationGrant {
                    scope,
                    issued: now_ms,
                    expires,
                }))
            }
            _ => Ok(None),
        }
    }

    pub fn cancel(&mut self) {
        self.pending = None;
        self.verified = false;
        self.provider.cancel();
    }
}
