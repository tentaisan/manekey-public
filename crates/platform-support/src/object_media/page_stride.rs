
use super::Flash;
use manekey::application::ObjectError;

#[derive(Clone)]
pub struct PageSlots<F, const PHYSICAL: usize, const LOGICAL: usize>(F);

impl<F: Flash, const P: usize, const L: usize> PageSlots<F, P, L> {


    pub fn new(flash: F) -> Result<Self, ObjectError> {
        if !P.is_power_of_two()
            || !L.is_power_of_two()
            || L > P
            || F::ERASE_SIZE != P
            || F::WRITE_SIZE == 0
            || L % F::WRITE_SIZE != 0
            || flash.capacity() < P
            || flash.capacity() % P != 0
            || flash.capacity() > u32::MAX as usize
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self(flash))
    }

    fn bounds(&self, offset: u32, len: usize) -> Result<usize, ObjectError> {
        let offset = offset as usize;
        if offset
            .checked_add(len)
            .is_none_or(|end| end > self.capacity())
        {
            return Err(ObjectError::Io);
        }
        Ok(offset)
    }
}

impl<F: Flash, const P: usize, const L: usize> Flash for PageSlots<F, P, L> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = L;
    fn capacity(&self) -> usize {
        self.0.capacity() / P * L
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let mut position = self.bounds(offset, out.len())?;
        let mut remaining = out;
        while !remaining.is_empty() {
            let count = remaining.len().min(L - position % L);
            let physical = position / L * P + position % L;
            self.0.read(physical as u32, &mut remaining[..count])?;
            remaining = &mut remaining[count..];
            position += count;
        }
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if start >= end
            || start as usize % L != 0
            || end as usize % L != 0
            || end as usize > self.capacity()
        {
            return Err(ObjectError::Io);
        }
        self.0.erase(
            (start as usize / L * P) as u32,
            (end as usize / L * P) as u32,
        )
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let mut position = self.bounds(offset, data.len())?;
        if position % F::WRITE_SIZE != 0 || data.len() % F::WRITE_SIZE != 0 {
            return Err(ObjectError::Io);
        }
        let mut remaining = data;
        while !remaining.is_empty() {
            let count = remaining.len().min(L - position % L);
            let physical = position / L * P + position % L;
            self.0.program(physical as u32, &remaining[..count])?;
            remaining = &remaining[count..];
            position += count;
        }
        Ok(())
    }


    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let position = self.bounds(offset, data.len())?;
        if position % L != 0 || data.len() != L {
            return Err(ObjectError::Io);
        }
        self.0.replace_padded::<P>((position / L * P) as u32, data)
    }
}
