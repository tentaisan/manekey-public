
extern crate alloc;
use crate::paired_lease::Slot;
use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};
use manekey::paired_journal::{Banks, ExclusiveReservation, PairedJournal};

pub(crate) struct JournalOwner<'a, B: Banks, const N: usize>(
    crate::paired_lease::Lease<'a, Box<PairedJournal<B, N>>>,
);
impl<'a, B: Banks, const N: usize> JournalOwner<'a, B, N> {
    pub(crate) fn new(lease: crate::paired_lease::Lease<'a, Box<PairedJournal<B, N>>>) -> Self {
        Self(lease)
    }
    pub(crate) fn finish(self) {
        self.0.finish();
    }
}
impl<B: Banks, const N: usize> Deref for JournalOwner<'_, B, N> {
    type Target = PairedJournal<B, N>;
    fn deref(&self) -> &Self::Target {
        self.0.get()
    }
}
impl<B: Banks, const N: usize> DerefMut for JournalOwner<'_, B, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.get_mut()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommitError {
    Failed,
    CleanupUnknown,
}

pub(crate) fn commit<B: Banks, const N: usize, R>(
    slot: &Slot<Box<PairedJournal<B, N>>>,
    reservation: &mut R,
    channel: usize,
    page: usize,
) -> Result<(), CommitError>
where
    for<'a> &'a mut R: ExclusiveReservation,
{
    let mut owner = JournalOwner(slot.acquire().map_err(|_| CommitError::CleanupUnknown)?);
    let result = match PairedJournal::prepare_owned_staged(owner, reservation, channel, page) {
        Ok(prepared) => {
            let (result, returned, _) = prepared.commit(channel, page);
            owner = returned;
            result
        }
        Err((error, returned, _)) => {
            owner = returned;
            Err(error)
        }
    };
    let cleanup = if result.is_err() {
        owner.cancel_matching_stage(channel, page)
    } else {
        Ok(())
    };
    owner.0.finish();
    if cleanup.is_err() {
        return Err(CommitError::CleanupUnknown);
    }
    result.map_err(|_| CommitError::Failed)
}
