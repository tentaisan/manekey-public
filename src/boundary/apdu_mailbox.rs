
use super::mailbox::{
    CompactMailboxEndpoint, CompactWorkerSession, MailboxEndpoint, MailboxError, MailboxState,
    WorkerMailbox, WorkerSession,
};
use crate::frontend::apdu::{
    ApduHandler, ApduOutcome, ApduReply, ExternalApduBackend, ExternalOutcome, ExternalReply,
};
use portable_atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use zeroize::{Zeroize, Zeroizing};

const IDLE: u8 = 0;
const OPEN: u8 = 1;
const ABORTED: u8 = 2;
const COMMITTING: u8 = 3;
const DONE: u8 = 4;
const FAULT: u8 = 5;


pub fn pump_mailbox_when_fido_idle<A, C, const R: usize, const S: usize>(
    busy: bool,
    worker: &mut Worker<A, C, R, S>,
    shared: &Shared<R, S>,
    clock: fn() -> u32,
    fault: &core::sync::atomic::AtomicBool,
) -> Result<bool, MailboxError>
where
    A: ApduHandler<C>,
    C: ApduContext,
{
    use core::sync::atomic::Ordering;
    if busy || fault.load(Ordering::Acquire) {
        Ok(false)
    } else {
        let result = worker.pump(shared, clock);
        if result.is_err() {
            fault.store(true, Ordering::Release);
        }
        result
    }
}




























pub trait ApduContext {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16>;
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16>;


    fn is_poisoned(&self) -> bool {
        false
    }
}

pub trait ApduEndpoint {
    type Session<'a>
    where
        Self: 'a;
    fn state(&self) -> Result<MailboxState, MailboxError>;
    fn submit(&self, request: &[u8]) -> Result<(), MailboxError>;
    fn begin<'a>(&'a self, out: &mut [u8]) -> Result<(Self::Session<'a>, usize), MailboxError>;
    fn publish(&self, session: Self::Session<'_>, response: &[u8]) -> Result<(), MailboxError>;
    fn receive(&self, out: &mut [u8]) -> Result<(u32, usize), MailboxError>;
}
impl<const R: usize, const S: usize> ApduEndpoint for MailboxEndpoint<R, S> {
    type Session<'a> = ();
    fn state(&self) -> Result<MailboxState, MailboxError> {
        self.state()
    }
    fn submit(&self, request: &[u8]) -> Result<(), MailboxError> {
        self.submit(request)
    }
    fn begin<'a>(&'a self, out: &mut [u8]) -> Result<((), usize), MailboxError> {
        Ok(((), self.take_request(out)?))
    }
    fn publish(&self, _: (), response: &[u8]) -> Result<(), MailboxError> {
        self.publish_response(response)
    }
    fn receive(&self, out: &mut [u8]) -> Result<(u32, usize), MailboxError> {
        self.take_status_response(out)
    }
}
impl<const R: usize, const S: usize, const N: usize> ApduEndpoint
    for CompactMailboxEndpoint<R, S, N>
{
    type Session<'a> = CompactWorkerSession<'a, R, S, N>;
    fn state(&self) -> Result<MailboxState, MailboxError> {
        WorkerMailbox::state(self)
    }
    fn submit(&self, request: &[u8]) -> Result<(), MailboxError> {
        self.submit_operation(trusted_boundary::operation::SUBMIT_CBOR, request)
    }
    fn begin<'a>(&'a self, out: &mut [u8]) -> Result<(Self::Session<'a>, usize), MailboxError> {
        WorkerMailbox::begin(self, out)
    }
    fn publish(&self, session: Self::Session<'_>, response: &[u8]) -> Result<(), MailboxError> {
        session.publish_status_response(trusted_boundary::status::OK, response)
    }
    fn receive(&self, out: &mut [u8]) -> Result<(u32, usize), MailboxError> {
        self.take_status_response(out)
    }
}

pub struct Shared<const R: usize, const S: usize, E: ApduEndpoint = MailboxEndpoint<R, S>> {
    endpoint: E,
    gate: AtomicU8,
    deadline: AtomicU32,
    reset: AtomicBool,
}
impl<const R: usize, const S: usize> Default for Shared<R, S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const R: usize, const S: usize> Shared<R, S> {
    pub const fn new() -> Self {
        Self::with_endpoint(MailboxEndpoint::new())
    }
}
impl<const R: usize, const S: usize, E: ApduEndpoint> Shared<R, S, E> {
    pub const fn with_endpoint(endpoint: E) -> Self {
        Self {
            endpoint,
            gate: AtomicU8::new(IDLE),
            deadline: AtomicU32::new(0),
            reset: AtomicBool::new(false),
        }
    }
    fn live(&self, now: u32) -> bool {
        self.gate.load(Ordering::Acquire) == OPEN
            && !self.reset.load(Ordering::Acquire)
            && (self.deadline.load(Ordering::Acquire).wrapping_sub(now) as i32) > 0
    }


    pub fn request_is_live(&self, now: u32) -> bool {
        self.live(now)
    }





    fn abort(&self) {
        let _ = self
            .gate
            .compare_exchange(OPEN, ABORTED, Ordering::AcqRel, Ordering::Acquire);
    }



    pub fn revoke_open_request(&self) -> bool {
        self.gate
            .compare_exchange(OPEN, ABORTED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }




    pub fn acknowledge_reset_without_worker(&self) -> Result<bool, MailboxError> {
        if self.endpoint.state()? != MailboxState::Idle || self.gate.load(Ordering::Acquire) != IDLE
        {
            return Ok(false);
        }
        Ok(self.reset.swap(false, Ordering::AcqRel))
    }
}


pub struct Frontend<'a, const R: usize, const S: usize, E: ApduEndpoint = MailboxEndpoint<R, S>> {
    shared: &'a Shared<R, S, E>,
    clock: fn() -> u32,
    timeout: u32,
    timeout_selector: Option<fn(&[u8]) -> Option<u32>>,
    pending: bool,
    discarded: bool,
    poisoned: bool,
    response: Zeroizing<[u8; S]>,
}
impl<'a, const R: usize, const S: usize, E: ApduEndpoint> Frontend<'a, R, S, E> {

    pub fn is_poisoned(&self) -> bool {
        self.poisoned || self.shared.gate.load(Ordering::Acquire) == FAULT
    }
    pub fn new(
        shared: &'a Shared<R, S, E>,
        clock: fn() -> u32,
        timeout: u32,
    ) -> Result<Self, MailboxError> {
        if R < 4 || S < 2 || timeout == 0 || timeout > i32::MAX as u32 {
            return Err(MailboxError::InvalidTransition);
        }
        Ok(Self {
            shared,
            clock,
            timeout,
            timeout_selector: None,
            pending: false,
            discarded: false,
            poisoned: false,
            response: Zeroizing::new([0; S]),
        })
    }

    pub fn with_timeout_selector(mut self, selector: fn(&[u8]) -> Option<u32>) -> Self {
        self.timeout_selector = Some(selector);
        self
    }
    fn revoke(&mut self) {
        self.shared.reset.store(true, Ordering::Release);
        self.shared.abort();
        self.discarded = self.pending;
        self.response.zeroize();
    }
    fn receive(&mut self) -> Result<Option<(u16, usize)>, MailboxError> {
        if self.shared.gate.load(Ordering::Acquire) == FAULT {
            return Err(MailboxError::InvalidState);
        }
        if !self.pending || self.shared.endpoint.state()? != MailboxState::ResponseReady {
            return Ok(None);
        }
        let (status, n) = self.shared.endpoint.receive(&mut self.response[..])?;
        self.pending = false;
        self.shared.gate.store(IDLE, Ordering::Release);
        if status != 0 || n < 2 || n > S {
            return Err(MailboxError::InvalidTransition);
        }
        let sw = u16::from_be_bytes([self.response[n - 2], self.response[n - 1]]);
        Ok(Some((sw, n - 2)))
    }
}
impl<const R: usize, const S: usize, E: ApduEndpoint> ApduHandler<()> for Frontend<'_, R, S, E> {
    fn handle_apdu<'a>(&'a mut self, _: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        let timeout = if (4..=R).contains(&command.len()) {
            self.timeout_selector
                .and_then(|select| select(command))
                .unwrap_or(self.timeout)
        } else {
            self.timeout
        };
        let status = if self.poisoned || self.shared.gate.load(Ordering::Acquire) == FAULT {
            0x6581
        } else if self.pending || self.shared.reset.load(Ordering::Acquire) {
            0x6985
        } else if command.len() < 4 || command.len() > R {
            0x6700
        } else if timeout == 0 || timeout > i32::MAX as u32 {
            0x6581
        } else if self.shared.endpoint.state() != Ok(MailboxState::Idle)
            || self
                .shared
                .gate
                .compare_exchange(IDLE, OPEN, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            0x6985
        } else {
            self.shared
                .deadline
                .store((self.clock)().wrapping_add(timeout), Ordering::Release);
            if self.shared.endpoint.submit(command).is_err() {
                self.poisoned = true;
                0x6581
            } else {
                self.response.zeroize();
                self.pending = true;
                self.discarded = false;
                return ApduOutcome::Deferred;
            }
        };
        ApduOutcome::Reply(ApduReply {
            data: &[],
            status_word: status,
        })
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        if self.pending
            && !self.shared.live((self.clock)())
            && self.shared.gate.load(Ordering::Acquire) != DONE
            && self.shared.gate.load(Ordering::Acquire) != COMMITTING
        {
            self.shared.abort();
        }
        match self.receive() {
            Ok(Some((status_word, n))) if !self.discarded => Some(ApduReply {
                data: &self.response[..n],
                status_word,
            }),
            Ok(_) => None,
            Err(_) => {
                self.poisoned = true;
                Some(ApduReply {
                    data: &[],
                    status_word: 0x6581,
                })
            }
        }
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        if self.discarded && self.receive().is_err() {
            self.poisoned = true;
        }
    }
    fn owns_pending(&self, _: &()) -> bool {
        self.poisoned
            || self.pending
            || self.shared.reset.load(Ordering::Acquire)
            || self.shared.gate.load(Ordering::Acquire) == FAULT
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.revoke();
    }
    fn cancel_exchange(&mut self, _: &mut ()) {
        self.revoke();
    }
}
impl<const R: usize, const S: usize, E: ApduEndpoint> Drop for Frontend<'_, R, S, E> {
    fn drop(&mut self) {
        self.revoke();
    }
}


pub struct FrontendInto<'a, const R: usize, const S: usize, E: ApduEndpoint = MailboxEndpoint<R, S>>
{
    shared: &'a Shared<R, S, E>,
    clock: fn() -> u32,
    timeout: u32,
    timeout_selector: Option<fn(&[u8]) -> Option<u32>>,
    pending: bool,
    discarded: bool,
    poisoned: bool,
}
impl<'a, const R: usize, const S: usize, E: ApduEndpoint> FrontendInto<'a, R, S, E> {
    pub fn new(
        shared: &'a Shared<R, S, E>,
        clock: fn() -> u32,
        timeout: u32,
    ) -> Result<Self, MailboxError> {
        if R < 4 || S < 2 || timeout == 0 || timeout > i32::MAX as u32 {
            return Err(MailboxError::InvalidTransition);
        }
        Ok(Self {
            shared,
            clock,
            timeout,
            timeout_selector: None,
            pending: false,
            discarded: false,
            poisoned: false,
        })
    }
    pub fn with_timeout_selector(mut self, selector: fn(&[u8]) -> Option<u32>) -> Self {
        self.timeout_selector = Some(selector);
        self
    }
    fn revoke(&mut self) {
        self.shared.reset.store(true, Ordering::Release);
        self.shared.abort();
        self.discarded = self.pending;
    }
    fn receive(&mut self, out: &mut [u8]) -> Result<Option<ExternalReply>, MailboxError> {
        if self.shared.gate.load(Ordering::Acquire) == FAULT {
            return Err(MailboxError::InvalidState);
        }
        if !self.pending || self.shared.endpoint.state()? != MailboxState::ResponseReady {
            return Ok(None);
        }
        if out.len() < S {
            return Err(MailboxError::InvalidTransition);
        }
        let (status, n) = self.shared.endpoint.receive(&mut out[..S])?;
        self.pending = false;
        self.shared.gate.store(IDLE, Ordering::Release);
        if status != 0 || n < 2 || n > S {
            return Err(MailboxError::InvalidTransition);
        }
        let status_word = u16::from_be_bytes([out[n - 2], out[n - 1]]);
        out[n - 2..n].zeroize();
        Ok(Some(ExternalReply {
            length: n - 2,
            status_word,
        }))
    }
}
impl<const R: usize, const S: usize, E: ApduEndpoint> ExternalApduBackend
    for FrontendInto<'_, R, S, E>
{
    fn handle_into(&mut self, command: &[u8], out: &mut [u8]) -> ExternalOutcome {
        out.zeroize();
        let timeout = if (4..=R).contains(&command.len()) {
            self.timeout_selector
                .and_then(|select| select(command))
                .unwrap_or(self.timeout)
        } else {
            self.timeout
        };
        let status = if self.poisoned
            || out.len() < S
            || self.shared.gate.load(Ordering::Acquire) == FAULT
        {
            0x6581
        } else if self.pending || self.shared.reset.load(Ordering::Acquire) {
            0x6985
        } else if command.len() < 4 || command.len() > R {
            0x6700
        } else if timeout == 0 || timeout > i32::MAX as u32 {
            0x6581
        } else if self.shared.endpoint.state() != Ok(MailboxState::Idle)
            || self
                .shared
                .gate
                .compare_exchange(IDLE, OPEN, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            0x6985
        } else {
            self.shared
                .deadline
                .store((self.clock)().wrapping_add(timeout), Ordering::Release);
            if self.shared.endpoint.submit(command).is_err() {
                self.poisoned = true;
                0x6581
            } else {
                self.pending = true;
                self.discarded = false;
                return ExternalOutcome::Deferred;
            }
        };
        ExternalOutcome::Reply(ExternalReply {
            length: 0,
            status_word: status,
        })
    }
    fn poll_into(&mut self, out: &mut [u8]) -> Option<ExternalReply> {
        if self.pending
            && !self.shared.live((self.clock)())
            && self.shared.gate.load(Ordering::Acquire) != DONE
            && self.shared.gate.load(Ordering::Acquire) != COMMITTING
        {
            self.shared.abort();
        }
        match self.receive(out) {
            Ok(Some(reply)) if !self.discarded => Some(reply),
            Ok(Some(_)) => {
                out.zeroize();
                None
            }
            Ok(None) => None,
            Err(_) => {
                out.zeroize();
                self.poisoned = true;
                Some(ExternalReply {
                    length: 0,
                    status_word: 0x6581,
                })
            }
        }
    }
    fn poll_cancel_into(&mut self, out: &mut [u8]) {
        if self.discarded {
            if self.receive(out).is_err() {
                self.poisoned = true;
            }
            out.zeroize();
        }
    }
    fn owns_pending_external(&self) -> bool {
        self.poisoned
            || self.pending
            || self.shared.reset.load(Ordering::Acquire)
            || self.shared.gate.load(Ordering::Acquire) == FAULT
    }
    fn disconnect_external(&mut self) {
        self.revoke();
    }
    fn cancel_external(&mut self) {
        self.revoke();
    }
}
impl<const R: usize, const S: usize, E: ApduEndpoint> Drop for FrontendInto<'_, R, S, E> {
    fn drop(&mut self) {
        self.revoke();
    }
}



pub struct Worker<A, C, const R: usize, const S: usize, P = (), const RESPONSE_STORAGE: usize = S> {
    handler: A,
    context: C,
    request: Zeroizing<[u8; R]>,
    response: Zeroizing<[u8; RESPONSE_STORAGE]>,
    active: bool,
    poisoned: bool,
    session: Option<P>,
    shared_id: usize,
    cleanup_status: Option<u16>,
    cleanup_started: bool,
}
impl<A: ApduHandler<C>, C: ApduContext, const R: usize, const S: usize> Worker<A, C, R, S> {
    pub fn new(handler: A, context: C) -> Self {
        Self::with_session(handler, context)
    }
}
impl<A: ApduHandler<C>, C: ApduContext, const R: usize, const S: usize, P> Worker<A, C, R, S, P> {
    pub fn with_session(handler: A, context: C) -> Self {
        Self::with_response_storage(handler, context)
    }
}
impl<
    A: ApduHandler<C>,
    C: ApduContext,
    const R: usize,
    const S: usize,
    P,
    const RESPONSE_STORAGE: usize,
> Worker<A, C, R, S, P, RESPONSE_STORAGE>
{

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn is_idle<E: ApduEndpoint>(&self, shared: &Shared<R, S, E>) -> bool {
        !self.poisoned
            && !self.active
            && self.session.is_none()
            && shared.gate.load(Ordering::Acquire) == IDLE
            && !shared.reset.load(Ordering::Acquire)
            && shared.endpoint.state() == Ok(MailboxState::Idle)
            && !self.handler.owns_pending(&self.context)
    }


    pub fn idle_request_scratch<E: ApduEndpoint>(
        &mut self,
        shared: &Shared<R, S, E>,
    ) -> Option<&mut [u8; R]> {
        if self.poisoned
            || self.active
            || shared.reset.load(Ordering::Acquire)
            || shared.endpoint.state() != Ok(MailboxState::Idle)
            || self.handler.owns_pending(&self.context)
        {
            return None;
        }
        self.request.zeroize();
        Some(&mut *self.request)
    }
    pub fn with_response_storage(handler: A, context: C) -> Self {
        Self {
            handler,
            context,
            request: Zeroizing::new([0; R]),
            response: Zeroizing::new([0; RESPONSE_STORAGE]),
            active: false,
            poisoned: false,
            session: None,
            shared_id: 0,
            cleanup_status: None,
            cleanup_started: false,
        }
    }

    pub fn init_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        handler: A,
        context: C,
    ) -> &mut Self {
        Self::init_handler_in_place(destination, |slot| slot.write(handler), context)
    }


    pub fn init_handler_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'a> FnOnce(&'a mut core::mem::MaybeUninit<A>) -> &'a mut A,
        context: C,
    ) -> &mut Self {
        let ptr = destination.as_mut_ptr();
        // The destination is exclusive and `handler` is still uninitialized.
        let handler = unsafe {
            &mut *core::ptr::addr_of_mut!((*ptr).handler).cast::<core::mem::MaybeUninit<A>>()
        };
        let expected = handler.as_mut_ptr();
        assert!(core::ptr::eq(initialize(handler), expected));
        // Each field is initialized before the reference is exposed.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).context).write(context);
            // Zeroizing is repr(transparent); zero is valid for both byte arrays.
            core::ptr::addr_of_mut!((*ptr).request).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).response).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).active).write(false);
            core::ptr::addr_of_mut!((*ptr).poisoned).write(false);
            core::ptr::addr_of_mut!((*ptr).session).write(None);
            core::ptr::addr_of_mut!((*ptr).shared_id).write(0);
            core::ptr::addr_of_mut!((*ptr).cleanup_status).write(None);
            core::ptr::addr_of_mut!((*ptr).cleanup_started).write(false);
            &mut *ptr
        }
    }

    pub fn idle_context<E: ApduEndpoint>(&mut self, shared: &Shared<R, S, E>) -> Option<&mut C> {
        if self.poisoned
            || self.active
            || shared.reset.load(Ordering::Acquire)
            || shared.endpoint.state() != Ok(MailboxState::Idle)
        {
            return None;
        }
        self.handler.disconnect(&mut self.context);
        self.handler.poll_cancel(&mut self.context);
        if self.handler.owns_pending(&self.context) {
            return None;
        }
        Some(&mut self.context)
    }
    pub fn pump<'a, E: ApduEndpoint<Session<'a> = P>>(
        &mut self,
        shared: &'a Shared<R, S, E>,
        clock: fn() -> u32,
    ) -> Result<bool, MailboxError> {
        self.pump_inner(shared, clock, || {})
    }










    fn pump_inner<'a, E: ApduEndpoint<Session<'a> = P>>(
        &mut self,
        shared: &'a Shared<R, S, E>,
        clock: fn() -> u32,
        before_commit: impl FnOnce(),
    ) -> Result<bool, MailboxError> {
        if S < 2 {
            return Err(MailboxError::InvalidTransition);
        }
        if RESPONSE_STORAGE < S && !(RESPONSE_STORAGE == 0 && R >= S) {
            self.poisoned = true;
            let state = shared.endpoint.state()?;
            if state == MailboxState::Idle {
                let _ =
                    shared
                        .gate
                        .compare_exchange(IDLE, FAULT, Ordering::AcqRel, Ordering::Acquire);
            } else if state == MailboxState::RequestReady {
                if let Ok((session, _)) = shared.endpoint.begin(&mut self.request[..]) {
                    self.request.zeroize();
                    drop(session);
                    shared.gate.store(FAULT, Ordering::Release);
                }
            }
            return Err(MailboxError::InvalidState);
        }
        let shared_id = core::ptr::from_ref(shared) as usize;
        if self.session.is_some() && self.shared_id != shared_id {
            self.poisoned = true;
            return Err(MailboxError::InvalidTransition);
        }
        if !self.active && shared.endpoint.state()? == MailboxState::Idle {
            if shared.reset.load(Ordering::Acquire) {
                self.handler.disconnect(&mut self.context);
                self.handler.poll_cancel(&mut self.context);
                if !self.handler.owns_pending(&self.context) {
                    shared.reset.store(false, Ordering::Release);
                }
            }
            return Ok(false);
        }
        let mut valid = !self.poisoned;
        let mut result = None;
        if !self.active && self.session.is_some() {
            valid = false;
            result = Some((self.cleanup_status.unwrap_or(0x6985), 0));
        } else if !self.active {
            if shared.endpoint.state()? != MailboxState::RequestReady {
                return Ok(false);
            }
            let (session, n) = match shared.endpoint.begin(&mut self.request[..]) {
                Ok(value) => value,
                Err(MailboxError::InvalidTransition)
                    if shared.endpoint.state()? != MailboxState::RequestReady =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            };
            self.session = Some(session);
            self.shared_id = shared_id;
            let begun = if valid && shared.live(clock()) {
                self.context.begin_apdu(&self.request[..n])
            } else {
                Err(0x6985)
            };
            match begun {
                Ok(()) => {
                    self.active = true;
                    let mut consumed = false;
                    result = match self
                        .handler
                        .handle_apdu(&mut self.context, &self.request[..n])
                    {
                        ApduOutcome::Reply(reply) if reply.data.len() <= S - 2 => {
                            consumed = true;
                            self.request.zeroize();
                            let response = if RESPONSE_STORAGE == 0 {
                                &mut self.request[..]
                            } else {
                                &mut self.response[..]
                            };
                            response[..reply.data.len()].copy_from_slice(reply.data);
                            Some((reply.status_word, reply.data.len()))
                        }
                        ApduOutcome::Deferred => None,
                        ApduOutcome::Reply(_) => {
                            consumed = true;
                            valid = false;
                            Some((0x6f00, 0))
                        }
                        ApduOutcome::Ignored => {
                            valid = false;
                            Some((0x6f00, 0))
                        }
                    };
                    if consumed {
                        self.handler.response_consumed(&mut self.context);
                    }
                }
                Err(status) => {
                    self.poisoned |= self.context.is_poisoned();
                    valid = false;
                    result = Some((status, 0));
                }
            }
            if RESPONSE_STORAGE != 0 || result.is_none() || !valid {
                self.request.zeroize();
            }
        } else if !self.poisoned && !self.cleanup_started && shared.live(clock()) {
            if let Some(reply) = self.handler.poll_deferred(&mut self.context) {
                result = Some(if reply.data.len() <= S - 2 {
                    let response = if RESPONSE_STORAGE == 0 {
                        &mut self.request[..]
                    } else {
                        &mut self.response[..]
                    };
                    response[..reply.data.len()].copy_from_slice(reply.data);
                    (reply.status_word, reply.data.len())
                } else {
                    valid = false;
                    (0x6f00, 0)
                });
                self.handler.response_consumed(&mut self.context);
            }
        }
        if result.is_none() && !self.poisoned && !self.cleanup_started && shared.live(clock()) {
            return Ok(false);
        }
        if valid && result.is_some() {
            before_commit();
        }
        let commit = valid
            && result.is_some()
            && shared.live(clock())
            && shared
                .gate
                .compare_exchange(OPEN, COMMITTING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        let mut result = result.unwrap_or((0x6985, 0));
        if !commit {
            if !self.cleanup_started {
                self.handler.disconnect(&mut self.context);
                self.cleanup_started = true;
            }
            self.handler.poll_cancel(&mut self.context);
            if self.handler.owns_pending(&self.context) {
                if !self.active {
                    self.cleanup_status = Some(result.0);
                }
                return Ok(false);
            }
        }
        if self.active {
            if let Err(status) = self.context.finish_apdu(commit) {
                self.poisoned = true;
                result = (status, 0);
                self.handler.disconnect(&mut self.context);
            } else if !commit {
                result = (0x6985, 0);
            }
            self.active = false;
        }
        let response = if RESPONSE_STORAGE == 0 {
            &mut self.request[..]
        } else {
            &mut self.response[..]
        };
        if !commit || self.poisoned {
            response.zeroize();
            result.1 = 0;
        }
        response[result.1..result.1 + 2].copy_from_slice(&result.0.to_be_bytes());
        shared.gate.store(DONE, Ordering::Release);
        let Some(session) = self.session.take() else {
            self.poisoned = true;
            return Err(MailboxError::InvalidState);
        };
        self.cleanup_status = None;
        self.cleanup_started = false;
        let published = shared.endpoint.publish(session, &response[..result.1 + 2]);
        response.zeroize();
        if let Err(error) = published {
            self.poisoned = true;
            return Err(error);
        }
        Ok(true)
    }
}
