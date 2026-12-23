


use super::apdu_mailbox::ApduContext;
use crate::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};



pub struct DirectApdu<H, C> {
    handler: H,
    context: C,
    active: bool,
    cancelling: bool,
    poisoned: bool,
    commit_guard: Option<fn() -> bool>,
    revoke: bool,
}

impl<H, C> DirectApdu<H, C> {
    pub const fn new(handler: H, context: C) -> Self {
        Self {
            handler,
            context,
            active: false,
            cancelling: false,
            poisoned: false,
            commit_guard: None,
            revoke: false,
        }
    }


    pub fn with_commit_guard(mut self, guard: fn() -> bool) -> Self {
        self.commit_guard = Some(guard);
        self
    }


    pub fn set_commit_guard(&mut self, guard: fn() -> bool) {
        assert!(!self.active && !self.cancelling && !self.poisoned);
        self.commit_guard = Some(guard);
    }


    pub fn init_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        handler: H,
        context: C,
    ) -> &mut Self {
        Self::init_handler_in_place(destination, |slot| slot.write(handler), context)
    }


    pub fn init_handler_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'a> FnOnce(&'a mut core::mem::MaybeUninit<H>) -> &'a mut H,
        context: C,
    ) -> &mut Self {
        let ptr = destination.as_mut_ptr();
        // Each field is written exactly once before the initialized reference is created.
        unsafe {
            let handler = &mut *core::ptr::addr_of_mut!((*ptr).handler).cast();
            let expected = core::ptr::addr_of_mut!((*ptr).handler);
            assert!(core::ptr::eq(initialize(handler), expected));
            core::ptr::addr_of_mut!((*ptr).context).write(context);
            core::ptr::addr_of_mut!((*ptr).active).write(false);
            core::ptr::addr_of_mut!((*ptr).cancelling).write(false);
            core::ptr::addr_of_mut!((*ptr).poisoned).write(false);
            core::ptr::addr_of_mut!((*ptr).commit_guard).write(None);
            core::ptr::addr_of_mut!((*ptr).revoke).write(false);
            &mut *ptr
        }
    }
}

impl<H: ApduHandler<C>, C: ApduContext> DirectApdu<H, C> {

    pub fn with_idle_context<R>(&mut self, run: impl FnOnce(&mut C) -> R) -> Option<R> {
        if self.active
            || self.cancelling
            || self.poisoned
            || self.handler.owns_pending(&self.context)
        {
            return None;
        }
        self.handler.disconnect(&mut self.context);
        self.handler.poll_cancel(&mut self.context);
        if self.handler.owns_pending(&self.context) {
            self.cancelling = true;
            return None;
        }
        Some(run(&mut self.context))
    }

    fn cleanup(&mut self) {
        if self.cancelling {
            if self.revoke {
                self.handler.disconnect(&mut self.context);
                self.revoke = false;
            }
            self.handler.poll_cancel(&mut self.context);
            if !self.handler.owns_pending(&self.context) {
                if self.active && self.context.finish_apdu(false).is_err() {
                    self.poisoned = true;
                }
                self.active = false;
                self.cancelling = false;
            }
        }
    }
}

impl<H: ApduHandler<C>, C: ApduContext> ApduHandler<()> for DirectApdu<H, C> {
    fn handle_apdu<'a>(&'a mut self, _: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        if self.poisoned
            || self.active
            || self.cancelling
            || self.handler.owns_pending(&self.context)
        {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: if self.poisoned { 0x6581 } else { 0x6985 },
            });
        }
        if let Err(status_word) = self.context.begin_apdu(command) {
            self.poisoned |= self.context.is_poisoned();
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word,
            });
        }
        self.active = true;
        match self.handler.handle_apdu(&mut self.context, command) {
            ApduOutcome::Reply(reply) => {
                self.active = false;
                if self.commit_guard.is_some_and(|guard| !guard()) {
                    self.cancelling = true;
                    self.revoke = true;
                    return match self.context.finish_apdu(false) {
                        Ok(()) => ApduOutcome::Reply(ApduReply {
                            data: &[],
                            status_word: 0x6985,
                        }),
                        Err(status_word) => {
                            self.poisoned = true;
                            ApduOutcome::Reply(ApduReply {
                                data: &[],
                                status_word,
                            })
                        }
                    };
                }
                match self.context.finish_apdu(true) {
                    Ok(()) => ApduOutcome::Reply(reply),
                    Err(status_word) => {
                        self.poisoned = true;
                        ApduOutcome::Reply(ApduReply {
                            data: &[],
                            status_word,
                        })
                    }
                }
            }
            ApduOutcome::Deferred => ApduOutcome::Deferred,
            ApduOutcome::Ignored => {
                self.active = false;
                match self.context.finish_apdu(false) {
                    Ok(()) => ApduOutcome::Ignored,
                    Err(status_word) => {
                        self.poisoned = true;
                        ApduOutcome::Reply(ApduReply {
                            data: &[],
                            status_word,
                        })
                    }
                }
            }
        }
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        if !self.active || self.cancelling || self.poisoned {
            return None;
        }
        let reply = self.handler.poll_deferred(&mut self.context)?;
        self.active = false;
        if self.commit_guard.is_some_and(|guard| !guard()) {
            self.cancelling = true;
            self.revoke = true;
            return Some(match self.context.finish_apdu(false) {
                Ok(()) => ApduReply {
                    data: &[],
                    status_word: 0x6985,
                },
                Err(status_word) => {
                    self.poisoned = true;
                    ApduReply {
                        data: &[],
                        status_word,
                    }
                }
            });
        }
        match self.context.finish_apdu(true) {
            Ok(()) => Some(reply),
            Err(status_word) => {
                self.poisoned = true;
                Some(ApduReply {
                    data: &[],
                    status_word,
                })
            }
        }
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        self.cleanup();
    }
    fn response_consumed(&mut self, _: &mut ()) {
        self.handler.response_consumed(&mut self.context);
    }
    fn owns_pending(&self, _: &()) -> bool {
        self.active || self.cancelling || self.poisoned || self.handler.owns_pending(&self.context)
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.handler.disconnect(&mut self.context);
        if self.active || self.handler.owns_pending(&self.context) {
            self.cancelling = true;
            self.cleanup();
        }
    }
    fn cancel_exchange(&mut self, _: &mut ()) {
        self.handler.cancel_exchange(&mut self.context);
        if self.active || self.handler.owns_pending(&self.context) {
            self.cancelling = true;
            self.cleanup();
        }
    }
}
