
use super::Flash;
use manekey::application::ObjectError;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct WordFlash<F, const P: usize>(F);

impl<F: Flash, const P: usize> WordFlash<F, P> {


    pub fn new_reprogrammable(flash: F) -> Result<Self, ObjectError> {
        if P < 4
            || !P.is_power_of_two()
            || F::WRITE_SIZE != P
            || F::ERASE_SIZE == 0
            || F::ERASE_SIZE % P != 0
            || flash.capacity() < F::ERASE_SIZE
            || flash.capacity() % P != 0
            || flash.capacity() > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self(flash))
    }

    fn bounds(&self, offset: u32, len: usize) -> Result<(), ObjectError> {
        if offset as usize % 4 != 0
            || len % 4 != 0
            || (offset as usize)
                .checked_add(len)
                .is_none_or(|end| end > self.capacity())
        {
            return Err(ObjectError::Io);
        }
        Ok(())
    }
}

impl<F: Flash, const P: usize> Flash for WordFlash<F, P> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0.read(offset, out)
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if start >= end
            || start as usize % Self::ERASE_SIZE != 0
            || end as usize % Self::ERASE_SIZE != 0
            || end as usize > self.capacity()
        {
            return Err(ObjectError::Io);
        }
        self.0.erase(start, end)
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.bounds(offset, data.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let start = offset as usize;
        let end = start + data.len();
        let mut page = Zeroizing::new([0; P]);
        let mut verified = Zeroizing::new([0; P]);
        // Reject forbidden transitions over the entire range before the first write.
        for base in (start / P * P..end).step_by(P) {
            self.0.read(base as u32, &mut page[..])?;
            let first = start.max(base);
            let last = end.min(base + P);
            for address in first..last {
                if page[address - base] & data[address - start] != data[address - start] {
                    return Err(ObjectError::Denied);
                }
            }
        }
        for base in (start / P * P..end).step_by(P) {
            self.0.read(base as u32, &mut page[..])?;
            let first = start.max(base);
            let last = end.min(base + P);
            page[first - base..last - base].copy_from_slice(&data[first - start..last - start]);
            self.0.program(base as u32, &page[..])?;
            self.0.read(base as u32, &mut verified[..])?;
            if page[..] != verified[..] {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.bounds(offset, data.len())?;
        let end = offset + data.len() as u32;
        if data.is_empty()
            || offset as usize % Self::ERASE_SIZE != 0
            || end as usize % Self::ERASE_SIZE != 0
        {
            return Err(ObjectError::Io);
        }
        self.erase(offset, end)?;
        self.program(offset, data)
    }
}
