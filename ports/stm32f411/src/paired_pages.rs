
use crate::{
    flash_reservation::{ControllerReservation, FlashReservation, PairedReservation},
    paired_idle::Owner,
    paired_preerase::{self, CommitError},
};
use manekey::{
    ctaphid::storage::{FLASH_SECTOR_SIZE, StorageBackend, StorageError},
    paired_journal::Banks,
};

enum Pending {
    Paired(usize, PairedReservation),
    Prepared(usize, u32),
}

pub(crate) struct PairedPages<B: Banks + 'static> {
    owner: &'static Owner<B, FLASH_SECTOR_SIZE>,
    channel: usize,
    pending: Option<Pending>,
}
impl<B: Banks + 'static> PairedPages<B> {
    pub(crate) const fn new(owner: &'static Owner<B, FLASH_SECTOR_SIZE>, channel: usize) -> Self {
        Self {
            owner,
            channel,
            pending: None,
        }
    }

    pub(crate) fn read(&mut self, page: usize, bytes: &mut [u8]) -> Result<(), ()> {
        let bytes: &mut [u8; FLASH_SECTOR_SIZE] = bytes.try_into().map_err(|_| ())?;
        if self.owner.available()? {
            let staged = match self.pending {
                Some(Pending::Prepared(p, incarnation)) if p == page => Some(incarnation),
                Some(Pending::Paired(_, _)) => return Err(()),
                _ => None,
            };
            return self.owner.read(self.channel, page, staged, bytes);
        }
        if matches!(self.pending, Some(Pending::Prepared(_, _))) {
            self.cancel()?;
            return Err(());
        }
        let (_combined, _controller) = if self.pending.is_some() {
            (None, Some(ControllerReservation::acquire()?))
        } else {
            (Some(FlashReservation::acquire()?), None)
        };
        let mut lease = self.owner.journal().acquire()?;
        let result = if matches!(self.pending, Some(Pending::Paired(p, _)) if p == page) {
            lease.get().read_staged(self.channel, page, bytes)
        } else {
            lease.get_mut().read(self.channel, page, bytes)
        };
        lease.finish();
        result.map_err(|_| ())
    }

    pub(crate) fn write(&mut self, page: usize, bytes: &[u8]) -> Result<(), ()> {
        let bytes: &[u8; FLASH_SECTOR_SIZE] = bytes.try_into().map_err(|_| ())?;
        if self.pending.is_some() {
            self.cancel()?;
        }
        if self.owner.available()? {
            let incarnation = self.owner.stage(self.channel, page, bytes)?;
            self.pending = Some(Pending::Prepared(page, incarnation));
            return Ok(());
        }
        #[cfg(feature = "f411-fido-request-physical-candidate")]
        let reservation = PairedReservation::acquire_for_physical()?;
        #[cfg(not(feature = "f411-fido-request-physical-candidate"))]
        let reservation = PairedReservation::acquire()?;
        let _controller = ControllerReservation::acquire()?;
        let mut lease = self.owner.journal().acquire()?;
        let result = lease.get_mut().stage(self.channel, page, bytes);
        lease.finish();
        result.map_err(|_| ())?;
        self.pending = Some(Pending::Paired(page, reservation));
        Ok(())
    }

    pub(crate) fn commit(&mut self, page: usize) -> Result<(), ()> {
        match self.pending.as_ref() {
            Some(Pending::Prepared(p, id)) if *p == page => {
                let id = *id;
                let result = self.owner.commit(id, self.channel, page);
                if result.is_err() {
                    self.owner.cancel(Some(id))?;
                }
                self.pending = None;
                result
            }
            Some(Pending::Paired(p, _)) if *p == page => {
                let _controller = ControllerReservation::acquire()?;
                let Some(Pending::Paired(_, mut reservation)) = self.pending.take() else {
                    unreachable!()
                };
                let result = paired_preerase::commit(
                    self.owner.journal(),
                    &mut reservation,
                    self.channel,
                    page,
                );
                if result == Err(CommitError::CleanupUnknown) {
                    core::mem::forget(reservation);
                }
                result.map_err(|_| ())
            }
            _ => {
                self.cancel()?;
                Err(())
            }
        }
    }

    pub(crate) fn cancel(&mut self) -> Result<(), ()> {
        match self.pending.as_ref() {
            Some(Pending::Prepared(_, id)) => {
                self.owner.cancel(Some(*id))?;
                self.pending = None;
            }
            Some(Pending::Paired(page, _)) => {
                let mut lease = self.owner.journal().acquire()?;
                let result = lease.get_mut().cancel_matching_stage(self.channel, *page);
                lease.finish();
                result.map_err(|_| ())?;
                self.pending = None;
            }
            None => {}
        }
        Ok(())
    }

    pub(crate) fn clear(&mut self) -> Result<(), ()> {
        self.cancel()?;
        if self.owner.available()? {
            return Err(());
        }
        let _paired = PairedReservation::acquire()?;
        let _controller = ControllerReservation::acquire()?;
        let mut lease = self.owner.journal().acquire()?;
        let result = lease.get_mut().clear(self.channel);
        lease.finish();
        result.map_err(|_| ())
    }
}
impl<B: Banks + 'static> Drop for PairedPages<B> {
    fn drop(&mut self) {
        if self.cancel().is_err() {
            if let Some(Pending::Paired(_, reservation)) = self.pending.take() {
                core::mem::forget(reservation);
            }
        }
    }
}
impl<B: Banks + 'static> StorageBackend for PairedPages<B> {
    fn read_page(
        &mut self,
        page: usize,
        bytes: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.read(page, bytes).map_err(|_| StorageError::ReadFailed)
    }
    fn write_page(
        &mut self,
        page: usize,
        bytes: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.write(page, bytes)
            .map_err(|_| StorageError::WriteFailed)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        self.commit(page).map_err(|_| StorageError::WriteFailed)
    }
    fn cancel_page(&mut self) -> Result<(), StorageError> {
        self.cancel().map_err(|_| StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        self.clear().map_err(|_| StorageError::WriteFailed)
    }
}
