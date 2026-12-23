
extern crate alloc;
use crate::{
    flash_reservation::{ControllerReservation, PairedReservation},
    paired_lease::Slot,
    paired_preerase::JournalOwner,
};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};
use manekey::paired_journal::{Banks, Error, OwnedPrepared, PairedJournal};

type Proof<B, const N: usize> = OwnedPrepared<B, N, JournalOwner<'static, B, N>, PairedReservation>;

pub(crate) struct Owner<B: Banks + 'static, const N: usize> {
    journal: Slot<Box<PairedJournal<B, N>>>,
    proof: Slot<Proof<B, N>>,
    incarnation: AtomicU32,
}
impl<B: Banks + 'static, const N: usize> Owner<B, N> {
    pub(crate) const fn new() -> Self {
        Self {
            journal: Slot::new(),
            proof: Slot::new(),
            incarnation: AtomicU32::new(0),
        }
    }
    pub(crate) fn initialize(&self, journal: Box<PairedJournal<B, N>>) -> Result<(), ()> {
        self.journal.initialize(journal)
    }
    pub(crate) fn journal(&self) -> &Slot<Box<PairedJournal<B, N>>> {
        &self.journal
    }


    pub(crate) fn prepare(&'static self, permitted: bool) -> Result<bool, ()> {
        if !permitted {
            return Ok(false);
        }
        if !self.proof.empty()? {
            return Ok(true);
        }
        let incarnation = self
            .incarnation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(())?;
        #[cfg(feature = "f411-physical-idle-candidate")]
        let reservation = PairedReservation::acquire_for_physical()?;
        #[cfg(not(feature = "f411-physical-idle-candidate"))]
        let reservation = PairedReservation::acquire()?;
        let _controller = ControllerReservation::acquire()?;
        let owner = JournalOwner::new(self.journal.acquire()?);
        match PairedJournal::prepare_owned(owner, reservation) {
            Ok(proof) => {
                self.incarnation.store(incarnation, Ordering::Release);
                self.proof.initialize(proof)?;
                Ok(true)
            }
            Err((_, owner, reservation)) => {
                owner.finish();
                drop(reservation);
                Err(())
            }
        }
    }

    pub(crate) fn available(&self) -> Result<bool, ()> {
        Ok(!self.proof.empty()?)
    }

    pub(crate) fn read(
        &self,
        channel: usize,
        page: usize,
        staged: Option<u32>,
        out: &mut [u8; N],
    ) -> Result<(), ()> {
        let _controller = ControllerReservation::acquire()?;
        let mut lease = self.proof.acquire()?;
        let result = if let Some(expected) = staged {
            if self.incarnation.load(Ordering::Acquire) != expected {
                Err(Error::Invalid)
            } else {
                lease.get().read_staged(channel, page, out)
            }
        } else {
            lease.get_mut().read(channel, page, out)
        };
        lease.finish();
        result.map_err(|_| ())
    }
    pub(crate) fn stage(&self, channel: usize, page: usize, bytes: &[u8; N]) -> Result<u32, ()> {
        let _controller = ControllerReservation::acquire()?;
        let mut lease = self.proof.acquire()?;
        let result = lease.get_mut().stage(channel, page, bytes);
        let incarnation = self.incarnation.load(Ordering::Acquire);
        lease.finish();
        result.map(|_| incarnation).map_err(|_| ())
    }
    pub(crate) fn commit(&self, incarnation: u32, channel: usize, page: usize) -> Result<(), ()> {
        let _controller = ControllerReservation::acquire()?;
        let lease = self.proof.acquire()?;
        if self.incarnation.load(Ordering::Acquire) != incarnation {
            lease.finish();
            return Err(());
        }
        let proof = lease.remove();
        let (result, owner, reservation) = proof.commit(channel, page);
        owner.finish();
        drop(reservation);
        result.map_err(|_: Error| ())
    }
    pub(crate) fn cancel(&self, incarnation: Option<u32>) -> Result<(), ()> {
        if self.proof.empty()? {
            return Ok(());
        }
        let lease = self.proof.acquire()?;
        if incarnation.is_some_and(|expected| self.incarnation.load(Ordering::Acquire) != expected)
        {
            lease.finish();
            return Err(());
        }
        let proof = lease.remove();
        let (owner, reservation) = proof.cancel();
        owner.finish();
        drop(reservation);
        Ok(())
    }
}
