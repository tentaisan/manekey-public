// Modified by ManeKey for product packaging. See the port NOTICE.



use core::sync::atomic::{AtomicU32, Ordering};

const HANDLE_LIMIT: u16 = 20;
const FAULT: u32 = 1 << 31;

pub(crate) struct RejectedHandles(AtomicU32);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RejectError<E> {
    InvalidOrDuplicate,
    Disconnect(E),
}

impl RejectedHandles {
    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    pub(crate) fn reject(&self, handle: u16) -> bool {
        if handle >= HANDLE_LIMIT {
            return false;
        }
        let bit = 1u32 << handle;
        self.0.fetch_or(bit, Ordering::AcqRel) & bit == 0
    }

    pub(crate) fn reject_and_disconnect<E>(
        &self,
        handle: u16,
        disconnect: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), RejectError<E>> {
        if !self.reject(handle) {
            self.0.fetch_or(FAULT, Ordering::AcqRel);
            return Err(RejectError::InvalidOrDuplicate);
        }
        disconnect().map_err(|err| {
            self.0.fetch_or(FAULT, Ordering::AcqRel);
            RejectError::Disconnect(err)
        })
    }

    pub(crate) fn faulted(&self) -> bool {
        self.0.load(Ordering::Acquire) & FAULT != 0
    }

    pub(crate) fn contains(&self, handle: u16) -> bool {
        handle < HANDLE_LIMIT && self.0.load(Ordering::Acquire) & (1u32 << handle) != 0
    }

    pub(crate) fn disconnected(&self, handle: u16) -> bool {
        if handle >= HANDLE_LIMIT {
            return false;
        }
        let bit = 1u32 << handle;
        self.0.fetch_and(!bit, Ordering::AcqRel) & bit != 0
    }
}
