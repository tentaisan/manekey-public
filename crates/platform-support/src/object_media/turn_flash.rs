
use super::Flash;
use manekey::application::ObjectError;

pub struct TurnFlash<F, T, const PROGRAM_CHUNK: usize> {
    flash: F,
    turn: T,
    program_valid: fn(u32, usize) -> bool,
}

impl<F, T, const PROGRAM_CHUNK: usize> TurnFlash<F, T, PROGRAM_CHUNK> {
    pub fn new(flash: F, turn: T, program_valid: fn(u32, usize) -> bool) -> Self {
        Self {
            flash,
            turn,
            program_valid,
        }
    }
}

impl<F: Flash, T: Fn(&mut dyn FnMut()) -> bool, const PROGRAM_CHUNK: usize>
    TurnFlash<F, T, PROGRAM_CHUNK>
{
    fn mutation(
        &self,
        mut operation: impl FnMut() -> Result<(), ObjectError>,
    ) -> Result<(), ObjectError> {
        let mut result = None;
        let mut repeated = false;
        let admitted = (self.turn)(&mut || {
            if result.is_some() {
                repeated = true;
            } else {
                result = Some(operation());
            }
        });
        if repeated || (!admitted && result.is_some()) {
            return Err(ObjectError::Io);
        }
        if !admitted {
            return Err(ObjectError::Denied);
        }
        result.unwrap_or(Err(ObjectError::Denied))
    }
}

impl<F: Flash, T: Fn(&mut dyn FnMut()) -> bool, const PROGRAM_CHUNK: usize> Flash
    for TurnFlash<F, T, PROGRAM_CHUNK>
{
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        self.flash.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.flash.read(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.flash.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        self.mutation(|| self.flash.erase(start, end))
    }
    fn erase_inactive(
        &self,
        start: u32,
        end: u32,
        proof: manekey::paired_journal::InactiveErase<'_>,
    ) -> Result<(), ObjectError> {
        if !self.flash.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        let mut proof = Some(proof);
        self.mutation(|| {
            self.flash
                .erase_inactive(start, end, proof.take().ok_or(ObjectError::Denied)?)
        })
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if !(self.program_valid)(offset, data.len())
            || F::WRITE_SIZE == 0
            || PROGRAM_CHUNK == 0
            || PROGRAM_CHUNK % F::WRITE_SIZE != 0
            || data.is_empty()
            || offset as usize % F::WRITE_SIZE != 0
            || data.len() % F::WRITE_SIZE != 0
            || (offset as usize)
                .checked_add(data.len())
                .is_none_or(|end| end > self.flash.capacity())
            || (offset as usize)
                .checked_add(data.len())
                .is_none_or(|end| end > u32::MAX as usize)
        {
            return Err(ObjectError::Denied);
        }
        for (index, chunk) in data.chunks(PROGRAM_CHUNK).enumerate() {
            let address = offset + (index * PROGRAM_CHUNK) as u32;
            self.mutation(|| self.flash.program(address, chunk))?;
        }
        Ok(())
    }
    fn program_prepared(
        &self,
        offset: u32,
        data: &[u8],
        mut proof: manekey::paired_journal::PreparedProgram<'_>,
    ) -> Result<(), ObjectError> {
        if !(self.program_valid)(offset, data.len())
            || F::WRITE_SIZE == 0
            || PROGRAM_CHUNK == 0
            || PROGRAM_CHUNK % F::WRITE_SIZE != 0
            || data.is_empty()
            || offset as usize % F::WRITE_SIZE != 0
            || data.len() % F::WRITE_SIZE != 0
            || (offset as usize)
                .checked_add(data.len())
                .is_none_or(|end| end > self.flash.capacity() || end > u32::MAX as usize)
        {
            return Err(ObjectError::Denied);
        }
        for (index, chunk) in data.chunks(PROGRAM_CHUNK).enumerate() {
            let address = offset + (index * PROGRAM_CHUNK) as u32;
            self.mutation(|| {
                self.flash
                    .program_prepared(address, chunk, proof.reborrow())
            })?;
        }
        Ok(())
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}
