
use crate::presence::{PresenceCondition, PresenceStatus, UserPresence};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapStatus {
    Waiting,
    Ready,
    Failed,
}


pub struct PhysicalBootstrap<R, S, P> {
    pending: Option<(R, S)>,
    presence: P,
    prompted: bool,
    started: bool,
    status: BootstrapStatus,
}

impl<R, S, P: UserPresence> PhysicalBootstrap<R, S, P> {
    pub const fn new(resource: R, preflight: S, presence: P) -> Self {
        Self {
            pending: Some((resource, preflight)),
            presence,
            prompted: false,
            started: false,
            status: BootstrapStatus::Waiting,
        }
    }

    pub fn poll(
        &mut self,
        revalidate: impl FnOnce(&S) -> bool,
        initialize: impl FnOnce(R, S) -> bool,
        mut show_presence: impl FnMut(bool),
    ) -> BootstrapStatus {
        if self.status != BootstrapStatus::Waiting {
            return self.status;
        }
        if !self.started {
            if !self.prompted {
                self.prompted = true;
                show_presence(true);
            }
            // A button already held while the device enters this flow is not
            // a new user confirmation. The timed wait begins after release.
            if self.presence.is_present() {
                return BootstrapStatus::Waiting;
            }
            if !self.presence.begin_confirmation(PresenceCondition::Touch) {
                show_presence(false);
                self.pending = None;
                self.status = BootstrapStatus::Failed;
                return self.status;
            }
            self.started = true;
        }
        match self.presence.poll() {
            PresenceStatus::Pending => return BootstrapStatus::Waiting,
            PresenceStatus::TimedOut => {
                self.presence.cancel();
                show_presence(false);
                self.pending = None;
                self.status = BootstrapStatus::Failed;
            }
            PresenceStatus::Confirmed => {
                self.presence.cancel();
                show_presence(false);
                self.status = match self.pending.take() {
                    Some((resource, state)) => {
                        if revalidate(&state) && initialize(resource, state) {
                            BootstrapStatus::Ready
                        } else {
                            BootstrapStatus::Failed
                        }
                    }
                    None => BootstrapStatus::Failed,
                };
            }
        }
        self.status
    }
}
