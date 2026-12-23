
use core::ops::DerefMut;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const HEADER: usize = 64;
const MAGIC: &[u8; 8] = b"MKPAIR01";
const COMMIT: &[u8; 4] = b"CMIT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Invalid,
    Poisoned,
}



pub trait Banks {
    // Two exclusively owned, independently erasable banks, each at least HEADER + 2*N.
    // Offsets/lengths are multiples of four; backend owns geometry and ordered I/O.
    fn read(&mut self, bank: usize, offset: usize, bytes: &mut [u8]) -> Result<(), Error>;
    fn erase(&mut self, bank: usize) -> Result<(), Error>;

    fn erase_inactive(&mut self, _proof: InactiveErase<'_>) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn program(&mut self, bank: usize, offset: usize, bytes: &[u8]) -> Result<(), Error>;

    fn program_prepared(
        &mut self,
        _proof: PreparedProgram<'_>,
        _offset: usize,
        _bytes: &[u8],
    ) -> Result<(), Error> {
        Err(Error::Invalid)
    }

    fn supports_verify_erased(&self) -> bool {
        false
    }


    fn verify_erased(&mut self, _bank: usize) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}






pub unsafe trait ExclusiveReservation {

    fn permits_physical_erase(&self, _bank: usize) -> bool {
        false
    }
    fn permits_physical_program(&self, _bank: usize) -> bool {
        false
    }

    fn finish_physical_erase(&self, _bank: usize, _success: bool) {}
}


pub struct InactiveErase<'a> {
    bank: usize,
    reservation: &'a dyn ExclusiveReservation,
}
impl InactiveErase<'_> {
    pub fn bank(&self) -> usize {
        self.bank
    }
    pub fn permits_physical_erase(&self) -> bool {
        self.reservation.permits_physical_erase(self.bank)
    }
    pub fn finish_physical_erase(self, success: bool) {
        self.reservation.finish_physical_erase(self.bank, success);
    }
}


pub struct PreparedProgram<'a> {
    bank: usize,
    reservation: &'a dyn ExclusiveReservation,
}
impl PreparedProgram<'_> {
    pub fn bank(&self) -> usize {
        self.bank
    }
    pub fn permits_physical_program(&self) -> bool {
        self.reservation.permits_physical_program(self.bank)
    }

    pub fn reborrow(&mut self) -> PreparedProgram<'_> {
        PreparedProgram {
            bank: self.bank,
            reservation: self.reservation,
        }
    }
}



pub struct Prepared<'a, B: Banks, const N: usize, R: ExclusiveReservation> {
    journal: &'a mut PairedJournal<B, N>,
    _reservation: R,
    target: usize,
}




pub struct OwnedPrepared<
    B: Banks,
    const N: usize,
    O: DerefMut<Target = PairedJournal<B, N>>,
    R: ExclusiveReservation,
> {
    owner: Option<O>,
    reservation: Option<R>,
    target: usize,
}

impl<B: Banks, const N: usize, O: DerefMut<Target = PairedJournal<B, N>>, R: ExclusiveReservation>
    OwnedPrepared<B, N, O, R>
{
    pub fn read(&mut self, channel: usize, page: usize, bytes: &mut [u8; N]) -> Result<(), Error> {
        self.owner
            .as_mut()
            .expect("owned proof consumed")
            .read(channel, page, bytes)
    }
    pub fn stage(&mut self, channel: usize, page: usize, bytes: &[u8; N]) -> Result<(), Error> {
        self.owner
            .as_mut()
            .expect("owned proof consumed")
            .stage(channel, page, bytes)
    }
    pub fn read_staged(
        &self,
        channel: usize,
        page: usize,
        bytes: &mut [u8; N],
    ) -> Result<(), Error> {
        self.owner
            .as_ref()
            .expect("owned proof consumed")
            .read_staged(channel, page, bytes)
    }

    pub fn commit(mut self, channel: usize, page: usize) -> (Result<(), Error>, O, R) {
        let journal = self.owner.as_mut().expect("owned proof consumed");
        let result = journal.commit_prepared(
            channel,
            page,
            self.target,
            self.reservation.as_ref().expect("reservation consumed"),
        );
        let (owner, reservation) = self.release();
        (result, owner, reservation)
    }

    pub fn clear(mut self, channel: usize) -> (Result<(), Error>, O, R) {
        let journal = self.owner.as_mut().expect("owned proof consumed");
        let result = journal.clear_prepared(
            channel,
            self.target,
            self.reservation.as_ref().expect("reservation consumed"),
        );
        let (owner, reservation) = self.release();
        (result, owner, reservation)
    }


    pub fn cancel(mut self) -> (O, R) {
        self.release()
    }

    fn release(&mut self) -> (O, R) {
        if let Some(journal) = self.owner.as_mut() {
            if let Some((channel, page)) = journal.pending {
                let _ = journal.cancel_stage(channel, page);
            }
        }
        (
            self.owner.take().expect("owned proof consumed"),
            self.reservation.take().expect("reservation consumed"),
        )
    }
}

impl<B: Banks, const N: usize, O: DerefMut<Target = PairedJournal<B, N>>, R: ExclusiveReservation>
    Drop for OwnedPrepared<B, N, O, R>
{
    fn drop(&mut self) {
        if let Some(journal) = self.owner.as_mut() {
            if let Some((channel, page)) = journal.pending {
                let _ = journal.cancel_stage(channel, page);
            }
        }
    }
}

impl<B: Banks, const N: usize, R: ExclusiveReservation> Prepared<'_, B, N, R> {
    pub fn stage(&mut self, channel: usize, page: usize, bytes: &[u8; N]) -> Result<(), Error> {
        self.journal.stage(channel, page, bytes)
    }

    pub fn read_staged(
        &self,
        channel: usize,
        page: usize,
        bytes: &mut [u8; N],
    ) -> Result<(), Error> {
        self.journal.read_staged(channel, page, bytes)
    }


    pub fn commit(self, channel: usize, page: usize) -> Result<(), Error> {
        self.journal
            .commit_prepared(channel, page, self.target, &self._reservation)
    }


    pub fn clear(self, channel: usize) -> Result<(), Error> {
        self.journal
            .clear_prepared(channel, self.target, &self._reservation)
    }
}

impl<B: Banks, const N: usize, R: ExclusiveReservation> Drop for Prepared<'_, B, N, R> {
    fn drop(&mut self) {
        if let Some((channel, page)) = self.journal.pending {
            let _ = self.journal.cancel_stage(channel, page);
        }
    }
}

pub struct PairedJournal<B, const N: usize> {
    // SHA-256 detects corruption, not adversarial authenticity, confidentiality or rollback.
    // Physical power-loss behavior depends on the backend and needs separate validation.
    backend: B,
    active: Option<usize>,
    header: [u8; HEADER],
    pending: Option<(usize, usize)>,
    staged: Zeroizing<[u8; N]>,
    poisoned: bool,
}

impl<B: Banks, const N: usize> PairedJournal<B, N> {
    pub fn open(mut backend: B, owner: [u8; 8]) -> Result<Self, Error> {
        if N < 20 || N % 4 != 0 {
            return Err(Error::Invalid);
        }
        let mut active = None;
        let mut selected = [0xff; HEADER];
        let mut nonblank = false;
        for bank in 0..2 {
            let mut h = [0; HEADER];
            backend.read(bank, 0, &mut h)?;
            let mut scratch = Zeroizing::new([0; N]);
            let mut hash = Self::hash_header(&h);
            let mut blank = h.iter().all(|b| *b == 0xff);
            for channel in 0..2 {
                backend.read(bank, HEADER + channel * N, &mut *scratch)?;
                blank &= scratch.iter().all(|b| *b == 0xff);
                hash.update(&*scratch);
            }
            nonblank |= !blank;
            // A valid local bank never authorizes overwriting a foreign committed bank.
            if &h[..8] == MAGIC && &h[16..20] == COMMIT && h[56..] != owner {
                return Err(Error::Invalid);
            }
            if &h[..8] != MAGIC
                || h[56..] != owner
                || &h[16..20] != COMMIT
                || !h[20..22].iter().all(|p| *p <= 1 || *p == 0xff)
                || h[22..24] != [0xff; 2]
                || hash.finalize().as_slice() != &h[24..56]
            {
                continue;
            }
            let sequence = u64::from_le_bytes(h[8..16].try_into().unwrap());
            let previous = u64::from_le_bytes(selected[8..16].try_into().unwrap());
            if active.is_some() && sequence == previous {
                return Err(Error::Invalid);
            }
            if active.is_none() || sequence > previous {
                active = Some(bank);
                selected = h;
            }
        }
        if active.is_none() && nonblank {
            return Err(Error::Invalid);
        }
        if active.is_none() {
            selected[..8].copy_from_slice(MAGIC);
            selected[8..16].copy_from_slice(&0u64.to_le_bytes());
            selected[56..].copy_from_slice(&owner);
        }
        Ok(Self {
            backend,
            active,
            header: selected,
            pending: None,
            staged: Zeroizing::new([0xff; N]),
            poisoned: false,
        })
    }

    fn hash_header(h: &[u8; HEADER]) -> Sha256 {
        let mut hash = Sha256::new();
        hash.update(&h[..16]);
        hash.update(&h[20..24]);
        hash.update(&h[56..]);
        hash
    }


    pub fn has_committed_bank(&self) -> bool {
        self.active.is_some()
    }




    pub fn prepare_inactive<R: ExclusiveReservation>(
        &mut self,
        reservation: R,
    ) -> Result<Prepared<'_, B, N, R>, Error> {
        self.prepare_inner(reservation, None)
    }



    pub fn prepare_owned<O: DerefMut<Target = Self>, R: ExclusiveReservation>(
        owner: O,
        reservation: R,
    ) -> Result<OwnedPrepared<B, N, O, R>, (Error, O, R)> {
        Self::prepare_owned_inner(owner, reservation, None)
    }



    pub fn prepare_owned_staged<O: DerefMut<Target = Self>, R: ExclusiveReservation>(
        owner: O,
        reservation: R,
        channel: usize,
        page: usize,
    ) -> Result<OwnedPrepared<B, N, O, R>, (Error, O, R)> {
        Self::prepare_owned_inner(owner, reservation, Some((channel, page)))
    }

    fn prepare_owned_inner<O: DerefMut<Target = Self>, R: ExclusiveReservation>(
        mut owner: O,
        reservation: R,
        expected: Option<(usize, usize)>,
    ) -> Result<OwnedPrepared<B, N, O, R>, (Error, O, R)> {
        match owner.prepare_target(expected, &reservation) {
            Ok(target) => Ok(OwnedPrepared {
                owner: Some(owner),
                reservation: Some(reservation),
                target,
            }),
            Err(error) => Err((error, owner, reservation)),
        }
    }



    pub fn prepare_staged<R: ExclusiveReservation>(
        &mut self,
        channel: usize,
        page: usize,
        reservation: R,
    ) -> Result<Prepared<'_, B, N, R>, Error> {
        self.prepare_inner(reservation, Some((channel, page)))
    }

    fn prepare_inner<R: ExclusiveReservation>(
        &mut self,
        reservation: R,
        expected: Option<(usize, usize)>,
    ) -> Result<Prepared<'_, B, N, R>, Error> {
        let target = self.prepare_target(expected, &reservation)?;
        Ok(Prepared {
            journal: self,
            _reservation: reservation,
            target,
        })
    }

    fn prepare_target(
        &mut self,
        expected: Option<(usize, usize)>,
        reservation: &dyn ExclusiveReservation,
    ) -> Result<usize, Error> {
        if self.poisoned || self.pending != expected {
            return Err(if self.poisoned {
                Error::Poisoned
            } else {
                Error::Invalid
            });
        }
        let target = self.active.map_or(0, |bank| 1 - bank);
        if !self.backend.supports_verify_erased()
            || u64::from_le_bytes(self.header[8..16].try_into().unwrap()) == u64::MAX
        {
            return Err(Error::Invalid);
        }
        // Neither bank is known inactive until the first commit. Both must be
        // entirely blank before preparation can authorize future bank rotation.
        if self.active.is_none() {
            self.backend.verify_erased(target)?;
            self.backend.verify_erased(1 - target)?;
        }
        self.poisoned = true;
        self.backend.erase_inactive(InactiveErase {
            bank: target,
            reservation,
        })?;
        self.backend.verify_erased(target)?;
        self.poisoned = false;
        Ok(target)
    }


    pub fn cancel_matching_stage(&mut self, channel: usize, page: usize) -> Result<(), Error> {
        match self.pending {
            None => Ok(()),
            Some(owner) if owner == (channel, page) => self.cancel_stage(channel, page),
            Some(_) => Err(Error::Invalid),
        }
    }

    fn check(&self, channel: usize, page: usize) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if channel >= 2 || page >= 2 {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn commit_prepared(
        &mut self,
        channel: usize,
        page: usize,
        target: usize,
        reservation: &dyn ExclusiveReservation,
    ) -> Result<(), Error> {
        self.check(channel, page)?;
        if self.pending != Some((channel, page)) {
            return Err(Error::Invalid);
        }
        self.staged[16..20].copy_from_slice(COMMIT);
        self.publish_inner(channel, page as u8, Some((target, reservation)))
    }

    fn clear_prepared(
        &mut self,
        channel: usize,
        target: usize,
        reservation: &dyn ExclusiveReservation,
    ) -> Result<(), Error> {
        self.check(channel, 0)?;
        if self.pending.is_some() {
            return Err(Error::Invalid);
        }
        self.staged.fill(0xff);
        self.publish_inner(channel, 0xff, Some((target, reservation)))
    }

    pub fn read(&mut self, channel: usize, page: usize, bytes: &mut [u8; N]) -> Result<(), Error> {
        self.check(channel, page)?;
        bytes.fill(0xff);
        if let Some(bank) = self.active {
            if self.header[20 + channel] == page as u8 {
                self.backend.read(bank, HEADER + channel * N, bytes)?;
            }
        }
        Ok(())
    }

    pub fn stage(&mut self, channel: usize, page: usize, bytes: &[u8; N]) -> Result<(), Error> {
        self.check(channel, page)?;
        if self.pending.is_some() {
            return Err(Error::Invalid);
        }
        self.staged.copy_from_slice(bytes);
        self.pending = Some((channel, page));
        Ok(())
    }


    pub fn read_staged(
        &self,
        channel: usize,
        page: usize,
        bytes: &mut [u8; N],
    ) -> Result<(), Error> {
        self.check(channel, page)?;
        if self.pending != Some((channel, page)) {
            return Err(Error::Invalid);
        }
        bytes.copy_from_slice(&*self.staged);
        Ok(())
    }


    pub fn cancel_stage(&mut self, channel: usize, page: usize) -> Result<(), Error> {
        if self.pending != Some((channel, page)) {
            return Err(Error::Invalid);
        }
        self.pending = None;
        self.staged.zeroize();
        Ok(())
    }

    pub fn commit(&mut self, channel: usize, page: usize) -> Result<(), Error> {
        self.check(channel, page)?;
        if self.pending != Some((channel, page)) {
            return Err(Error::Invalid);
        }
        self.staged[16..20].copy_from_slice(COMMIT);
        self.publish(channel, page as u8)
    }

    pub fn clear(&mut self, channel: usize) -> Result<(), Error> {
        // Publishes logical deletion; old-bank bytes may remain, so this is not secure erase.
        self.check(channel, 0)?;
        if self.pending.is_some() {
            return Err(Error::Invalid);
        }
        self.staged.fill(0xff);
        self.publish(channel, 0xff)
    }

    fn publish(&mut self, channel: usize, page: u8) -> Result<(), Error> {
        self.publish_inner(channel, page, None)
    }

    fn publish_inner(
        &mut self,
        channel: usize,
        page: u8,
        prepared: Option<(usize, &dyn ExclusiveReservation)>,
    ) -> Result<(), Error> {
        if N <= 64 {
            self.publish_chunked::<64>(channel, page, prepared)
        } else if N <= 256 {
            self.publish_chunked::<256>(channel, page, prepared)
        } else if N <= 512 {
            self.publish_chunked::<512>(channel, page, prepared)
        } else {
            self.publish_chunked::<1024>(channel, page, prepared)
        }
    }

    fn publish_chunked<const CHUNK: usize>(
        &mut self,
        channel: usize,
        page: u8,
        prepared: Option<(usize, &dyn ExclusiveReservation)>,
    ) -> Result<(), Error> {
        self.poisoned = true;
        let sequence = u64::from_le_bytes(self.header[8..16].try_into().unwrap())
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        let target = self.active.map_or(0, |bank| 1 - bank);
        let mut h = self.header;
        h[8..16].copy_from_slice(&sequence.to_le_bytes());
        h[16..20].fill(0xff);
        h[20 + channel] = page;
        let peer = 1 - channel;
        let mut scratch = Zeroizing::new([0xff; CHUNK]);
        let mut hash = Self::hash_header(&h);
        for c in 0..2 {
            if c == channel {
                hash.update(&*self.staged);
            } else {
                for offset in (0..N).step_by(CHUNK) {
                    let len = (N - offset).min(CHUNK);
                    if let Some(bank) = self.active {
                        self.backend
                            .read(bank, HEADER + peer * N + offset, &mut scratch[..len])?;
                    }
                    hash.update(&scratch[..len]);
                }
            }
        }
        h[24..56].copy_from_slice(&hash.finalize());
        match prepared {
            Some((bank, _)) if bank == target => {}
            Some(_) => return Err(Error::Invalid),
            None => self.backend.erase(target)?,
        }
        fn program<B: Banks>(
            backend: &mut B,
            target: usize,
            prepared: Option<(usize, &dyn ExclusiveReservation)>,
            offset: usize,
            bytes: &[u8],
        ) -> Result<(), Error> {
            match prepared {
                Some((_, reservation)) => backend.program_prepared(
                    PreparedProgram {
                        bank: target,
                        reservation,
                    },
                    offset,
                    bytes,
                ),
                None => backend.program(target, offset, bytes),
            }
        }
        program(&mut self.backend, target, prepared, 0, &h)?;
        program(
            &mut self.backend,
            target,
            prepared,
            HEADER + channel * N,
            &*self.staged,
        )?;
        for offset in (0..N).step_by(CHUNK) {
            let len = (N - offset).min(CHUNK);
            if let Some(bank) = self.active {
                self.backend
                    .read(bank, HEADER + peer * N + offset, &mut scratch[..len])?;
            }
            program(
                &mut self.backend,
                target,
                prepared,
                HEADER + peer * N + offset,
                &scratch[..len],
            )?;
        }
        program(&mut self.backend, target, prepared, 16, COMMIT)?;
        let mut verify = [0; HEADER];
        self.backend.read(target, 0, &mut verify)?;
        h[16..20].copy_from_slice(COMMIT);
        if verify != h {
            return Err(Error::Io);
        }
        let mut check = Self::hash_header(&verify);
        for c in 0..2 {
            for offset in (0..N).step_by(CHUNK) {
                let len = (N - offset).min(CHUNK);
                self.backend
                    .read(target, HEADER + c * N + offset, &mut scratch[..len])?;
                check.update(&scratch[..len]);
            }
        }
        if check.finalize().as_slice() != &h[24..56] {
            return Err(Error::Io);
        }
        self.header = h;
        self.active = Some(target);
        self.pending = None;
        self.staged.fill(0xff);
        self.poisoned = false;
        Ok(())
    }

    pub fn into_backend(self) -> B {
        self.backend
    }
}
