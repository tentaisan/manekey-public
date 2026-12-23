


use super::{ApduHandler, ApduOutcome, ApduReply};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionId(pub u8);

pub struct Sessions<A> {
    handler: A,
    owner: Option<SessionId>,
    closing: bool,
}

impl<A> Sessions<A> {
    pub const fn new(handler: A) -> Self {
        Self {
            handler,
            owner: None,
            closing: false,
        }
    }
    pub const fn owner(&self) -> Option<SessionId> {
        self.owner
    }
    pub fn handle_apdu<'a, C>(
        &'a mut self,
        session: SessionId,
        ctx: &mut C,
        command: &[u8],
    ) -> ApduOutcome<'a>
    where
        A: ApduHandler<C>,
    {
        if self.closing
            || self.owner.is_some_and(|owner| owner != session)
            || (self.owner.is_none() && self.handler.owns_pending(ctx))
        {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        self.owner = Some(session);
        self.handler.handle_apdu(ctx, command)
    }
    pub fn poll_deferred<'a, C>(
        &'a mut self,
        session: SessionId,
        ctx: &mut C,
    ) -> Option<ApduReply<'a>>
    where
        A: ApduHandler<C>,
    {
        if self.closing || self.owner != Some(session) {
            return None;
        }
        self.handler.poll_deferred(ctx)
    }
    pub fn owns_pending<C>(&self, session: SessionId, ctx: &C) -> bool
    where
        A: ApduHandler<C>,
    {
        self.owner == Some(session) && self.any_pending(ctx)
    }

    pub fn any_pending<C>(&self, ctx: &C) -> bool
    where
        A: ApduHandler<C>,
    {
        self.closing || self.handler.owns_pending(ctx)
    }
    pub fn disconnect<C>(&mut self, session: SessionId, ctx: &mut C)
    where
        A: ApduHandler<C>,
    {
        if self.owner == Some(session) && !self.closing {
            self.closing = true;
            self.handler.disconnect(ctx);
        }
    }
    pub fn cancel_exchange<C>(&mut self, session: SessionId, ctx: &mut C)
    where
        A: ApduHandler<C>,
    {
        if self.owner == Some(session) && !self.closing {
            self.closing = true;
            self.handler.cancel_exchange(ctx);
        }
    }
    pub fn poll_cancel<C>(&mut self, session: SessionId, ctx: &mut C)
    where
        A: ApduHandler<C>,
    {
        if self.owner != Some(session) {
            return;
        }
        self.settle(ctx);
    }



    pub fn poll_cleanup<C>(&mut self, ctx: &mut C)
    where
        A: ApduHandler<C>,
    {
        if self.closing {
            self.settle(ctx);
        }
    }

    fn settle<C>(&mut self, ctx: &mut C)
    where
        A: ApduHandler<C>,
    {
        self.handler.poll_cancel(ctx);
        if self.closing && !self.handler.owns_pending(ctx) {
            self.owner = None;
            self.closing = false;
        }
    }
}
