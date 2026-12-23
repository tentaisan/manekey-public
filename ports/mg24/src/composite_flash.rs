
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;

use crate::{composite_layout, media_layout};

const OFFSET: u32 = composite_layout::START - media_layout::MEDIA_START;
const SIZE: u32 = composite_layout::END - composite_layout::START;

#[derive(Clone)]
pub struct Window<F, const BASE: u32, const LEN: u32>(F);
pub type Candidate<F> = Window<F, OFFSET, SIZE>;
pub type Legacy<F> = Window<F, 0, OFFSET>;
impl<F: Flash, const BASE: u32, const LEN: u32> Window<F, BASE, LEN> {


    pub fn new(inner: F) -> Result<Self, ObjectError> {
        if !((BASE == 0 && LEN == OFFSET) || (BASE == OFFSET && LEN == SIZE))
            || F::ERASE_SIZE != media_layout::ERASE_BYTES as usize
            || F::WRITE_SIZE == 0
            || BASE as usize % F::ERASE_SIZE != 0
            || BASE
                .checked_add(LEN)
                .is_none_or(|end| end as usize > inner.capacity())
        {
            return Err(ObjectError::Denied);
        }
        Ok(Self(inner))
    }
    fn translate(offset: u32, len: usize) -> Result<u32, ObjectError> {
        if (offset as usize)
            .checked_add(len)
            .is_none_or(|end| end > LEN as usize)
        {
            return Err(ObjectError::Io);
        }
        BASE.checked_add(offset).ok_or(ObjectError::Io)
    }
}
impl<F: Flash, const BASE: u32, const LEN: u32> Flash for Window<F, BASE, LEN> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    fn capacity(&self) -> usize {
        LEN as usize
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        if start >= end || end > LEN {
            return false;
        }
        match (BASE.checked_add(start), BASE.checked_add(end)) {
            (Some(first), Some(last)) => self.0.erase_range_valid(first, last),
            _ => false,
        }
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0.read(Self::translate(offset, out.len())?, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        self.0.erase(BASE + start, BASE + end)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.0.program(Self::translate(offset, data.len())?, data)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if data.len() != Self::ERASE_SIZE
            || !self.erase_range_valid(offset, offset.saturating_add(data.len() as u32))
        {
            return Err(ObjectError::Denied);
        }
        self.0.replace(Self::translate(offset, data.len())?, data)
    }
    fn replace_padded<const P: usize>(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if P != Self::ERASE_SIZE || !self.erase_range_valid(offset, offset.saturating_add(P as u32))
        {
            return Err(ObjectError::Denied);
        }
        self.0
            .replace_padded::<P>(Self::translate(offset, P)?, data)
    }
}
