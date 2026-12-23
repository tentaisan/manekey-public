
use core::sync::atomic::{AtomicU8, Ordering};

const IDLE: u8 = 0;
const OWNED: u8 = 1;
const QUARANTINED: u8 = 2;

pub(crate) const VOLATILE_3AP_START: u32 = 0x64000;
pub(crate) const VOLATILE_3AP_END: u32 = 0x74000;
#[cfg(any(test, feature = "ble-single-journal-probe"))]
pub(crate) const SINGLE_JOURNAL_START: u32 = 0x62000;
#[cfg(any(test, feature = "ble-single-journal-probe"))]
pub(crate) const SINGLE_JOURNAL_END: u32 = 0x6a000;

pub(crate) struct Lease(AtomicU8);

impl Lease {
    pub const fn new() -> Self {
        Self(AtomicU8::new(IDLE))
    }

    pub fn acquire(&self) -> bool {
        self.0
            .compare_exchange(IDLE, OWNED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn release(&self) {
        let _ = self
            .0
            .compare_exchange(OWNED, IDLE, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn quarantine(&self) {
        self.0.store(QUARANTINED, Ordering::Release);
    }

    pub fn quarantined(&self) -> bool {
        self.0.load(Ordering::Acquire) == QUARANTINED
    }
}

pub(crate) fn valid_range(offset: u32, len: usize, start: u32, end: u32) -> bool {
    u32::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .is_some_and(|limit| offset >= start && limit <= end)
}


#[cfg(any(test, feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))]
pub(crate) fn valid_single_card_range(offset: u32, len: usize, piv: bool) -> bool {
    valid_range(offset, len, 0x62000, 0x6a000)
        || if piv {
            valid_range(offset, len, 0x6a000, 0x6e000)
        } else {
            valid_range(offset, len, 0x6e000, 0x74000)
        }
}

pub(crate) fn valid_erase_range(from: u32, to: u32, start: u32, end: u32) -> bool {
    from < to
        && from % 4096 == 0
        && to % 4096 == 0
        && valid_range(from, (to - from) as usize, start, end)
}

pub(crate) fn elapsed_at_least(start: u32, now: u32, duration: u32) -> bool {
    now.wrapping_sub(start) >= duration
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CompletionEvent {
    Success,
    FlashError,
    Empty,
    Unexpected,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CompletionAction {
    Complete,
    ReleaseError,
    PollAgain,
    Quarantine,
}

pub(crate) fn completion_action(event: CompletionEvent, timed_out: bool) -> CompletionAction {
    match event {
        CompletionEvent::Success => CompletionAction::Complete,
        CompletionEvent::FlashError => CompletionAction::ReleaseError,
        CompletionEvent::Empty if !timed_out => CompletionAction::PollAgain,
        CompletionEvent::Empty | CompletionEvent::Unexpected => CompletionAction::Quarantine,
    }
}


pub(crate) fn drive_completion(
    started: u32,
    timeout: u32,
    mut now: impl FnMut() -> u32,
    mut event: impl FnMut() -> CompletionEvent,
    mut pump: impl FnMut() -> bool,
) -> CompletionAction {
    loop {
        let observed = event();
        match completion_action(observed, elapsed_at_least(started, now(), timeout)) {
            CompletionAction::PollAgain => {
                if !pump() {
                    return CompletionAction::Quarantine;
                }
            }
            action => return action,
        }
    }
}
