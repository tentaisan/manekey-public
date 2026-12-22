

use super::apdu::{ApduHandler, ApduOutcome, ApduReply, parse_apdu};

mod registry;
pub use registry::{ApduRegistration, RegistrationError, StaticApduRouter};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    First,
    Second,
}


pub struct ApduRouter<A, B> {
    first: A,
    second: B,
    first_aid: &'static [u8],
    first_aliases: &'static [&'static [u8]],
    second_aid: &'static [u8],
    second_aliases: &'static [&'static [u8]],
    second_prefix: bool,
    selected: Option<Selection>,
    selection_pending: bool,
    deferred_select: Option<([u8; 25], u8)>,
    disconnected: bool,
}

impl<A, B> ApduRouter<A, B> {



    pub fn init_in_place<'d>(
        destination: &'d mut core::mem::MaybeUninit<Self>,
        first_aid: &'static [u8],
        second_aid: &'static [u8],
        initialize_first: impl for<'a> FnOnce(&'a mut core::mem::MaybeUninit<A>) -> &'a mut A,
        initialize_second: impl for<'a> FnOnce(&'a mut core::mem::MaybeUninit<B>) -> &'a mut B,
    ) -> Option<&'d mut Self> {
        if !(5..=16).contains(&first_aid.len())
            || !(5..=16).contains(&second_aid.len()) || first_aid == second_aid {
            return None;
        }
        let pointer = destination.as_mut_ptr();
        unsafe {
            let first = &mut *core::ptr::addr_of_mut!((*pointer).first).cast::<core::mem::MaybeUninit<A>>();
            let expected = first.as_mut_ptr();
            assert!(core::ptr::eq(initialize_first(first), expected));
            let second = &mut *core::ptr::addr_of_mut!((*pointer).second).cast::<core::mem::MaybeUninit<B>>();
            let expected = second.as_mut_ptr();
            assert!(core::ptr::eq(initialize_second(second), expected));
            core::ptr::addr_of_mut!((*pointer).first_aid).write(first_aid);
            core::ptr::addr_of_mut!((*pointer).first_aliases).write(&[]);
            core::ptr::addr_of_mut!((*pointer).second_aid).write(second_aid);
            core::ptr::addr_of_mut!((*pointer).second_aliases).write(&[]);
            core::ptr::addr_of_mut!((*pointer).second_prefix).write(false);
            core::ptr::addr_of_mut!((*pointer).selected).write(None);
            core::ptr::addr_of_mut!((*pointer).selection_pending).write(false);
            core::ptr::addr_of_mut!((*pointer).deferred_select).write(None);
            core::ptr::addr_of_mut!((*pointer).disconnected).write(false);
            Some(destination.assume_init_mut())
        }
    }
    pub fn new(
        first: A,
        first_aid: &'static [u8],
        second: B,
        second_aid: &'static [u8],
    ) -> Option<Self> {
        if !(5..=16).contains(&first_aid.len())
            || !(5..=16).contains(&second_aid.len())
            || first_aid == second_aid
        {
            return None;
        }
        Some(Self {
            first,
            second,
            first_aid,
            first_aliases: &[],
            second_aid,
            second_aliases: &[],
            second_prefix: false,
            selected: None,
            selection_pending: false,
            deferred_select: None,
            disconnected: false,
        })
    }



    pub fn with_clean_initial_session(mut self) -> Self {
        self.disconnected = true;
        self
    }


    pub fn set_clean_initial_session(&mut self) {
        self.disconnected = true;
    }



    pub fn with_first_aliases(mut self, aliases: &'static [&'static [u8]]) -> Option<Self> {
        self.set_first_aliases(aliases).then_some(self)
    }


    pub fn set_first_aliases(&mut self, aliases: &'static [&'static [u8]]) -> bool {
        if self.second_prefix && aliases.iter().any(|aid| aid.starts_with(self.second_aid)) {
            return false;
        }
        if !valid_aliases(
            aliases,
            self.first_aid,
            self.second_aid,
            self.second_aliases,
        ) {
            return false;
        }
        self.first_aliases = aliases;
        true
    }

    pub fn with_second_aliases(mut self, aliases: &'static [&'static [u8]]) -> Option<Self> {
        self.set_second_aliases(aliases).then_some(self)
    }


    pub fn set_second_aliases(&mut self, aliases: &'static [&'static [u8]]) -> bool {
        if !valid_aliases(aliases, self.second_aid, self.first_aid, self.first_aliases) {
            return false;
        }
        self.second_aliases = aliases;
        true
    }


    pub fn with_second_aid_prefix(mut self) -> Option<Self> {
        self.set_second_aid_prefix().then_some(self)
    }


    pub fn set_second_aid_prefix(&mut self) -> bool {
        if self.first_aid.starts_with(self.second_aid)
            || self
                .first_aliases
                .iter()
                .any(|aid| aid.starts_with(self.second_aid))
        {
            return false;
        }
        self.second_prefix = true;
        true
    }
}

fn valid_aliases(aliases: &[&[u8]], own: &[u8], other: &[u8], other_aliases: &[&[u8]]) -> bool {
    aliases.iter().enumerate().all(|(index, aid)| {
        (5..=16).contains(&aid.len())
            && *aid != own
            && *aid != other
            && !other_aliases.contains(aid)
            && !aliases[..index].contains(aid)
    })
}

fn status(word: u16) -> ApduOutcome<'static> {
    ApduOutcome::Reply(ApduReply {
        data: &[],
        status_word: word,
    })
}

fn selection_succeeded(word: u16) -> bool {
    // 6285 selects an invalidated DF; retain its route for ACTIVATE, not authorization.
    word == 0x9000 || word == 0x6285 || word & 0xff00 == 0x6100
}

impl<C, A: ApduHandler<C>, B: ApduHandler<C>> ApduHandler<C> for ApduRouter<A, B> {
    fn handle_apdu<'a>(&'a mut self, context: &mut C, apdu: &[u8]) -> ApduOutcome<'a> {
        if self.selection_pending || self.deferred_select.is_some() {
            return status(0x6985);
        }
        let command = match parse_apdu(apdu) {
            Ok(command) => command,
            Err(word) => return status(word),
        };
        let selecting = command.ins == 0xa4 && command.p1 == 4;
        if selecting {
            if command.cla != 0 {
                return status(0x6a86);
            }
            if self.owns_pending(context) {
                return status(0x6985);
            }
            let next =
                if command.data == self.first_aid || self.first_aliases.contains(&command.data) {
                    Some(Selection::First)
                } else if command.data == self.second_aid
                    || self.second_aliases.contains(&command.data)
                    || (self.second_prefix
                        && command.data.starts_with(self.second_aid)
                        && command.data.len() <= 16)
                {
                    Some(Selection::Second)
                } else {
                    None
                };
            if command.p2 != 0
                && !(command.p2 == 0x0c && self.second_prefix && next == Some(Selection::Second))
            {
                return status(0x6a86);
            }
            // Reselecting this AP delegates its security status to the AP itself.
            // A different or unknown AID revokes the old context before dispatch.
            if next.is_none() || self.selected != next {
                self.disconnect(context);
                if self.owns_pending(context) {
                    if next.is_some() && apdu.len() <= 25 {
                        let mut saved = [0; 25];
                        saved[..apdu.len()].copy_from_slice(apdu);
                        self.deferred_select = Some((saved, apdu.len() as u8));
                        return ApduOutcome::Deferred;
                    }
                    return status(0x6985);
                }
            }
            self.selected = next;
        }
        if self.selected.is_some() {
            self.disconnected = false;
        }
        let result = match self.selected {
            Some(Selection::First) => self.first.handle_apdu(context, apdu),
            Some(Selection::Second) => self.second.handle_apdu(context, apdu),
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

    fn poll_deferred<'a>(&'a mut self, context: &mut C) -> Option<ApduReply<'a>> {
        if let Some((saved, len)) = self.deferred_select.take() {
            self.first.poll_cancel(context);
            self.second.poll_cancel(context);
            if self.first.owns_pending(context) || self.second.owns_pending(context) {
                self.deferred_select = Some((saved, len));
                return None;
            }
            return match self.handle_apdu(context, &saved[..len as usize]) {
                ApduOutcome::Reply(reply) => Some(reply),
                ApduOutcome::Deferred | ApduOutcome::Ignored => None,
            };
        }
        let result = match self.selected {
            Some(Selection::First) => self.first.poll_deferred(context),
            Some(Selection::Second) => self.second.poll_deferred(context),
            None => None,
        };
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
        self.first.poll_cancel(context);
        self.second.poll_cancel(context);
    }

    fn response_consumed(&mut self, context: &mut C) {
        self.first.response_consumed(context);
        self.second.response_consumed(context);
    }

    fn owns_pending(&self, context: &C) -> bool {
        self.deferred_select.is_some()
            || self.first.owns_pending(context)
            || self.second.owns_pending(context)
    }

    fn disconnect(&mut self, context: &mut C) {
        self.deferred_select = None;
        if self.disconnected {
            return;
        }
        match self.selected.take() {
            Some(Selection::First) => self.first.disconnect(context),
            Some(Selection::Second) => self.second.disconnect(context),
            None => {
                self.first.disconnect(context);
                self.second.disconnect(context);
            }
        }
        self.selection_pending = false;
        self.disconnected = true;
    }

    fn cancel_exchange(&mut self, context: &mut C) {
        self.deferred_select = None;
        match self.selected {
            Some(Selection::First) => self.first.cancel_exchange(context),
            Some(Selection::Second) => self.second.cancel_exchange(context),
            None => {}
        }
        if self.selection_pending {
            self.selection_pending = false;
            self.selected = None;
        }
    }
}
