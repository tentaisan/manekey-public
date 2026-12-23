
use crate::composite_maintenance::{Command, NativeRequest, Shared, is_public_fixture};
use embassy_sync::blocking_mutex::raw::RawMutex;
use manekey::{
    application::ApplicationId,
    authorization::{
        AuthorizationGrant, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus, request_queue::Status,
    },
    presence::{PresenceStatus, UserPresence},
};

struct ConfirmedSetup;

impl VerificationProvider for ConfirmedSetup {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }

    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }

    fn cancel(&mut self) {}
}

pub struct SetupWorker<P> {
    presence: P,
    request: Option<NativeRequest>,
    public_fixture_only: bool,
}

impl<P: UserPresence> SetupWorker<P> {
    pub fn new(presence: P, public_fixture_only: bool) -> Self {
        Self {
            presence,
            request: None,
            public_fixture_only,
        }
    }


    pub fn is_waiting_for_presence(&self) -> bool {
        self.request.is_some()
    }



    pub fn poll_with_card_authorization<M: RawMutex>(
        &mut self,
        queue: &Shared<M>,
        now_ms: u64,
        preflight: impl FnOnce() -> bool,
        initialize: impl FnOnce(
            &NativeRequest,
            &AuthorizationSession,
            AuthorizationGrant,
            &AuthorizationSession,
            AuthorizationGrant,
        ) -> bool,
    ) {
        self.poll_with_card_authorization_clock(
            queue,
            || now_ms,
            preflight,
            |request, piv, piv_grant, pgp, pgp_grant, _| {
                initialize(request, piv, piv_grant, pgp, pgp_grant)
            },
        );
    }



    pub fn poll_with_card_authorization_clock<M: RawMutex>(
        &mut self,
        queue: &Shared<M>,
        now: impl FnOnce() -> u64,
        preflight: impl FnOnce() -> bool,
        initialize: impl FnOnce(
            &NativeRequest,
            &AuthorizationSession,
            AuthorizationGrant,
            &AuthorizationSession,
            AuthorizationGrant,
            u64,
        ) -> bool,
    ) {
        self.poll(queue, preflight, |request| {
            let now_ms = now();
            let piv = AuthorizationSession::new(ApplicationId::Piv, 1);
            let pgp = AuthorizationSession::new(ApplicationId::OpenPgp, 1);
            let grants = || {
                let piv_scope = piv.begin(Operation::Write, None).ok()?;
                let pgp_scope = pgp.begin(Operation::Write, None).ok()?;
                let mut piv_flow = VerificationFlow::new(ConfirmedSetup);
                let mut pgp_flow = VerificationFlow::new(ConfirmedSetup);
                piv_flow.begin(piv_scope, now_ms, 60_000).ok()?;
                pgp_flow.begin(pgp_scope, now_ms, 60_000).ok()?;
                Some((
                    piv_flow.poll(piv_scope, now_ms).ok()??,
                    pgp_flow.poll(pgp_scope, now_ms).ok()??,
                ))
            };
            let Some((piv_grant, pgp_grant)) = grants() else {
                return false;
            };
            initialize(request, &piv, piv_grant, &pgp, pgp_grant, now_ms)
        });
    }




    pub fn poll<M: RawMutex>(
        &mut self,
        queue: &Shared<M>,
        preflight: impl FnOnce() -> bool,
        initialize: impl FnOnce(&NativeRequest) -> bool,
    ) {
        if self.request.is_none() {
            let Some(request) = queue.take() else { return };
            if !matches!(request.command, Command::InitializeComposite { .. })
                || self.public_fixture_only != is_public_fixture(&request.command)
            {
                queue.complete(request.owner, request.ticket, Status::Denied);
                return;
            }
            if !preflight() {
                queue.complete(request.owner, request.ticket, Status::Failed);
                return;
            }
            self.presence.begin_wait();
            self.request = Some(request);
        }
        let request = self.request.as_ref().unwrap();
        if !queue.is_live(request.owner, request.ticket) {
            self.presence.cancel();
            self.request = None;
            return;
        }
        match self.presence.poll() {
            PresenceStatus::Pending => return,
            PresenceStatus::TimedOut => {
                queue.complete(request.owner, request.ticket, Status::Denied);
            }
            PresenceStatus::Confirmed => {
                if initialize(request) {
                    queue.seal_after_success(request.owner, request.ticket);
                } else {
                    queue.complete(request.owner, request.ticket, Status::Failed);
                }
            }
        }
        self.presence.cancel();
        self.request = None;
    }
}
