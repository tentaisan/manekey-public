
use crate::paired_idle::Owner;
use core::cell::RefCell;
use critical_section::Mutex;
use manekey::paired_journal::Banks;

const QUIET_MS: u32 = 100;

struct State {
    quiet_since: Option<u32>,
    attempted: bool,
    in_flight: bool,
    invalidated: bool,
    faulted: bool,
}

pub(crate) struct Runtime<B: Banks + 'static, const N: usize> {
    owner: &'static Owner<B, N>,
    mutation_permitted: bool,
    state: Mutex<RefCell<State>>,
}
impl<B: Banks + 'static, const N: usize> Runtime<B, N> {
    pub(crate) const fn new(owner: &'static Owner<B, N>, mutation_permitted: bool) -> Self {
        Self {
            owner,
            mutation_permitted,
            state: Mutex::new(RefCell::new(State {
                quiet_since: None,
                attempted: false,
                in_flight: false,
                invalidated: false,
                faulted: false,
            })),
        }
    }
    pub(crate) fn frontend(
        &self,
        reset: bool,
        cancel: bool,
        transport_activity: bool,
    ) -> Result<(), ()> {
        if reset || cancel || transport_activity {
            self.invalidate()?;
        }
        Ok(())
    }
    pub(crate) fn worker_finished(&self, had_request: bool) -> Result<(), ()> {
        if had_request {
            self.invalidate()?;
        }
        Ok(())
    }
    fn invalidate(&self) -> Result<(), ()> {
        let in_flight = critical_section::with(|cs| {
            let mut state = self.state.borrow(cs).borrow_mut();
            state.quiet_since = None;
            state.attempted = false;
            if state.in_flight {
                state.invalidated = true;
            }
            state.in_flight
        });
        if !in_flight {
            self.owner.cancel(None)?;
        }
        Ok(())
    }

    pub(crate) fn idle(&self, admitted: bool, now_ms: u32) -> Result<bool, ()> {
        if !self.mutation_permitted {
            return Ok(false);
        }
        let start = critical_section::with(|cs| {
            let mut state = self.state.borrow(cs).borrow_mut();
            if state.faulted {
                return Err(());
            }
            if !admitted {
                state.quiet_since = None;
                return Ok(false);
            }
            if state.in_flight || state.attempted {
                return Ok(false);
            }
            let since = *state.quiet_since.get_or_insert(now_ms);
            if now_ms.wrapping_sub(since) < QUIET_MS {
                return Ok(false);
            }
            state.attempted = true;
            state.in_flight = true;
            state.invalidated = false;
            Ok(true)
        })?;
        if !start {
            return Ok(false);
        }
        let result = self.owner.prepare(true);
        let invalidated = critical_section::with(|cs| {
            let mut state = self.state.borrow(cs).borrow_mut();
            state.in_flight = false;
            if result.is_err() {
                state.faulted = true;
            }
            state.invalidated
        });
        if invalidated {
            self.owner.cancel(None)?;
            return result.map(|_| false);
        }
        result
    }
}
