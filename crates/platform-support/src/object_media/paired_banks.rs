
use super::Flash;
use manekey::paired_journal::{Banks, Error};

pub struct PairedBanks<F> {
    flash: F,
    starts: [u32; 2],
    size: usize,
}

impl<F: Flash> PairedBanks<F> {

    pub fn new<const N: usize>(flash: F, starts: [u32; 2], size: usize) -> Result<Self, Error> {
        let needed = N
            .checked_mul(2)
            .and_then(|n| n.checked_add(64))
            .ok_or(Error::Invalid)?;
        if N < 20 || N % 4 != 0 || size < needed || F::WRITE_SIZE == 0 || 4 % F::WRITE_SIZE != 0 {
            return Err(Error::Invalid);
        }
        let mut ends = [0usize; 2];
        for (index, start) in starts.into_iter().enumerate() {
            let end = (start as usize).checked_add(size).ok_or(Error::Invalid)?;
            let end32 = u32::try_from(end).map_err(|_| Error::Invalid)?;
            if start % 4 != 0 || end > flash.capacity() || !flash.erase_range_valid(start, end32) {
                return Err(Error::Invalid);
            }
            ends[index] = end;
        }
        if (starts[0] as usize) < ends[1] && (starts[1] as usize) < ends[0] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            flash,
            starts,
            size,
        })
    }

    fn address(&self, bank: usize, offset: usize, len: usize) -> Result<u32, Error> {
        let start = *self.starts.get(bank).ok_or(Error::Invalid)? as usize;
        if offset.checked_add(len).is_none_or(|end| end > self.size) {
            return Err(Error::Invalid);
        }
        u32::try_from(start.checked_add(offset).ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)
    }
}

impl<F: Flash> Banks for PairedBanks<F> {
    fn supports_verify_erased(&self) -> bool {
        true
    }
    fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        self.flash
            .read(self.address(bank, offset, out.len())?, out)
            .map_err(|_| Error::Io)
    }
    fn erase(&mut self, bank: usize) -> Result<(), Error> {
        let start = self.address(bank, 0, self.size)?;
        let end = u32::try_from(start as usize + self.size).map_err(|_| Error::Invalid)?;
        self.flash.erase(start, end).map_err(|_| Error::Io)
    }
    fn erase_inactive(
        &mut self,
        proof: manekey::paired_journal::InactiveErase<'_>,
    ) -> Result<(), Error> {
        let start = self.address(proof.bank(), 0, self.size)?;
        let end = u32::try_from(start as usize + self.size).map_err(|_| Error::Invalid)?;
        self.flash
            .erase_inactive(start, end, proof)
            .map_err(|_| Error::Io)
    }
    fn program(&mut self, bank: usize, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() || offset % 4 != 0 || bytes.len() % 4 != 0 {
            return Err(Error::Invalid);
        }
        self.flash
            .program(self.address(bank, offset, bytes.len())?, bytes)
            .map_err(|_| Error::Io)
    }
    fn program_prepared(
        &mut self,
        proof: manekey::paired_journal::PreparedProgram<'_>,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if bytes.is_empty() || offset % 4 != 0 || bytes.len() % 4 != 0 {
            return Err(Error::Invalid);
        }
        let address = self.address(proof.bank(), offset, bytes.len())?;
        self.flash
            .program_prepared(address, bytes, proof)
            .map_err(|_| Error::Io)
    }

    fn verify_erased(&mut self, bank: usize) -> Result<(), Error> {
        let mut block = [0; 256];
        for offset in (0..self.size).step_by(block.len()) {
            let len = (self.size - offset).min(block.len());
            self.read(bank, offset, &mut block[..len])?;
            if block[..len].iter().any(|byte| *byte != 0xff) {
                return Err(Error::Io);
            }
        }
        Ok(())
    }
}
