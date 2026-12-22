use super::{ApduHandler, ApduOutcome, ApduReply, parse_apdu, selection_succeeded, status};
use crate::application::ApplicationId;


pub struct ApduRegistration<'a, C> {
    aid: &'static [u8],
    owner: ApplicationId,
    profile: &'static str,
    handler: &'a mut dyn ApduHandler<C>,
}




impl<'a, C> ApduRegistration<'a, C> {
    pub fn new(
        aid: &'static [u8],
        owner: ApplicationId,
        profile: &'static str,
        handler: &'a mut dyn ApduHandler<C>,
    ) -> Self {
        Self {
            aid,
            owner,
            profile,
            handler,
        }
    }
    pub const fn aid(&self) -> &'static [u8] {
        self.aid
    }
    pub const fn owner(&self) -> ApplicationId {
        self.owner
    }
    pub const fn profile(&self) -> &'static str {
        self.profile
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    Empty,
    InvalidAid,
    EmptyProfile,
    DuplicateAid,
    DuplicateOwner,
}


pub struct StaticApduRouter<'a, C, const N: usize> {
    apps: [ApduRegistration<'a, C>; N],
    selected: Option<usize>,
    selection_pending: bool,
}

impl<'a, C, const N: usize> StaticApduRouter<'a, C, N> {
    pub fn new(apps: [ApduRegistration<'a, C>; N]) -> Result<Self, RegistrationError> {
        if N == 0 {
            return Err(RegistrationError::Empty);
        }
        for (index, app) in apps.iter().enumerate() {
            if !(5..=16).contains(&app.aid.len()) {
                return Err(RegistrationError::InvalidAid);
            }
            if app.profile.is_empty() {
                return Err(RegistrationError::EmptyProfile);
            }
            for other in &apps[..index] {
                if other.aid == app.aid {
                    return Err(RegistrationError::DuplicateAid);
                }
                if other.owner == app.owner {
                    return Err(RegistrationError::DuplicateOwner);
                }
            }
        }
        Ok(Self {
            apps,
            selected: None,
            selection_pending: false,
        })
    }
    pub fn registrations(&self) -> &[ApduRegistration<'a, C>] {
        &self.apps
    }
}

impl<C, const N: usize> ApduHandler<C> for StaticApduRouter<'_, C, N> {
    fn handle_apdu<'b>(&'b mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'b> {
        if self.selection_pending || self.owns_pending(context) {
            return status(0x6985);
        }
        let command = match parse_apdu(apdu) {
            Ok(command) => command,
            Err(word) => return status(word),
        };
        let selecting = command.ins == 0xa4 && command.p1 == 4;
        if selecting {
            if command.cla != 0 || command.p2 != 0 {
                return status(0x6a86);
            }
            let next = self.apps.iter().position(|app| app.aid == command.data);
            if next.is_none() || self.selected != next {
                self.disconnect(context);
                if self.owns_pending(context) {
                    return status(0x6985);
                }
            }
            self.selected = next;
        }
        let result = match self.selected {
            Some(index) => self.apps[index].handler.handle_apdu(context, apdu),
            None => status(0x6a82),
        };
        if selecting {
            match &result {
                ApduOutcome::Deferred => self.selection_pending = true,
                ApduOutcome::Reply(reply) if selection_succeeded(reply.status_word) => {}
                _ => self.selected = None,
            }
        }
        result
    }
    fn poll_deferred<'b>(&'b mut self, context: &mut C) -> Option<ApduReply<'b>> {
        let result = self
            .apps
            .get_mut(self.selected?)?
            .handler
            .poll_deferred(context);
        if self.selection_pending
            && let Some(reply) = &result
        {
            self.selection_pending = false;
            if !selection_succeeded(reply.status_word) {
                self.selected = None;
            }
        }
        result
    }
    fn poll_cancel(&mut self, context: &mut C) {
        for app in &mut self.apps {
            app.handler.poll_cancel(context);
        }
    }
    fn response_consumed(&mut self, context: &mut C) {
        for app in &mut self.apps {
            app.handler.response_consumed(context);
        }
    }
    fn owns_pending(&self, context: &C) -> bool {
        self.apps
            .iter()
            .any(|app| app.handler.owns_pending(context))
    }
    fn disconnect(&mut self, context: &mut C) {
        self.selected = None;
        self.selection_pending = false;
        for app in &mut self.apps {
            app.handler.disconnect(context);
        }
    }
    fn cancel_exchange(&mut self, context: &mut C) {
        if let Some(index) = self.selected {
            self.apps[index].handler.cancel_exchange(context);
        }
        if self.selection_pending {
            self.selection_pending = false;
            self.selected = None;
        }
    }
}
