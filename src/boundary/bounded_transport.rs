
use super::mailbox::{MailboxClientTransport, MailboxError};

pub trait MonotonicClock {
    fn now(&self) -> u64;
}
impl<F: Fn() -> u64> MonotonicClock for F {
    fn now(&self) -> u64 {
        self()
    }
}

pub struct BoundedTransport<
    T,
    C,
    const OPERATION: u32,
    const REQUEST_MAX: usize,
    const TIMEOUT: u64,
> {
    inner: T,
    clock: C,
    interval: Option<(u64, u64)>,
    poisoned: bool,
}
impl<T, C, const OPERATION: u32, const REQUEST_MAX: usize, const TIMEOUT: u64>
    BoundedTransport<T, C, OPERATION, REQUEST_MAX, TIMEOUT>
{

    pub const fn new(inner: T, clock: C) -> Self {
        Self {
            inner,
            clock,
            interval: None,
            poisoned: false,
        }
    }
    fn fail<R>(&mut self) -> Result<R, MailboxError> {
        self.poisoned = true;
        Err(MailboxError::InvalidState)
    }
}
impl<
    T: MailboxClientTransport,
    C: MonotonicClock,
    const OPERATION: u32,
    const REQUEST_MAX: usize,
    const TIMEOUT: u64,
> MailboxClientTransport for BoundedTransport<T, C, OPERATION, REQUEST_MAX, TIMEOUT>
{
    fn submit_operation(&mut self, operation: u32, request: &[u8]) -> Result<(), MailboxError> {
        if self.poisoned
            || self.interval.is_some()
            || operation != OPERATION
            || request.len() > REQUEST_MAX
        {
            return self.fail();
        }
        let start = self.clock.now();
        let Some(end) = start.checked_add(TIMEOUT) else {
            return self.fail();
        };
        if self.inner.submit_operation(operation, request).is_err() {
            return self.fail();
        }
        self.interval = Some((start, end));
        Ok(())
    }
    fn try_receive_response(
        &mut self,
        response: &mut [u8],
    ) -> Result<Option<(u32, usize)>, MailboxError> {
        let Some((start, end)) = self.interval else {
            return self.fail();
        };
        let now = self.clock.now();
        if self.poisoned || now < start || now >= end {
            return self.fail();
        }
        match self.inner.try_receive_response(response) {
            Ok(Some(result)) => {
                self.interval = None;
                Ok(Some(result))
            }
            Ok(None) => Ok(None),
            Err(_) => self.fail(),
        }
    }
}
