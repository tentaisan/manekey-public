




use super::Flash;
use manekey::application::ObjectError;
use zeroize::Zeroizing;


pub trait BlankCheck {
    fn is_blank_unit(&self, offset: u32) -> Result<bool, ObjectError>;



    fn is_blank_range(&self, _offset: u32, _len: usize) -> Result<Option<bool>, ObjectError> {
        Ok(None)
    }
}

#[derive(Clone)]
pub struct BlankNormalized<F>(pub F);

impl<F: Flash + BlankCheck> Flash for BlankNormalized<F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        self.0.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let result = self.read_normalized(offset, out);
        if result.is_err() {
            out.fill(0);
        }
        result
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        self.0.erase(start, end)
    }
    fn program(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        self.0.program(offset, bytes)
    }
    fn replace(&self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        self.0.replace(offset, bytes)
    }
}

impl<F: Flash + BlankCheck> BlankNormalized<F> {
    fn read_normalized(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let start = offset as usize;
        let end = start.checked_add(out.len()).ok_or(ObjectError::Io)?;
        if F::WRITE_SIZE != 8 || end > self.0.capacity() || end > u32::MAX as usize {
            return Err(ObjectError::Io);
        }
        if start == end {
            return Ok(());
        }
        let first = start - start % 8;
        let last = end.checked_add(7).ok_or(ObjectError::Io)? & !7;
        if last > self.0.capacity() || last > u32::MAX as usize {
            return Err(ObjectError::Io);
        }
        if self.0.is_blank_range(first as u32, last - first)? == Some(true) {
            out.fill(0xff);
            return Ok(());
        }
        let mut word = Zeroizing::new([0u8; 8]);
        let mut pos = start;
        while pos < end {
            let aligned = pos - pos % 8;
            let unit_end = aligned.checked_add(8).ok_or(ObjectError::Io)?;
            if unit_end > self.0.capacity() || unit_end > u32::MAX as usize {
                return Err(ObjectError::Io);
            }
            if self.0.is_blank_unit(aligned as u32)? {
                word.fill(0xff);
            } else {
                self.0.read(aligned as u32, &mut *word)?;
            }
            let count = (end - pos).min(unit_end - pos);
            out[pos - start..pos - start + count]
                .copy_from_slice(&word[pos - aligned..pos - aligned + count]);
            pos += count;
        }
        Ok(())
    }
}
