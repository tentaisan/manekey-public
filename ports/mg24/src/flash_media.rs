
use crate::{
    media_layout as layout,
    msc_worker::{Error, Io, Worker},
};
use core::cell::RefCell;
use manekey::application::ObjectError;
use manekey_platform_support::object_media::{Flash as MediaFlash, page_stride::PageSlots};




pub trait Controller<I> {

    const MEDIA_BASE: u32 = layout::MEDIA_START;
    const MEDIA_BYTES: usize = (layout::MEDIA_END - layout::MEDIA_START) as usize;
    fn read_word(&mut self, io: &mut I, address: u32) -> Result<u32, Error>;
    fn program_word(&mut self, io: &mut I, address: u32, value: u32) -> Result<(), Error>;
    fn erase(&mut self, io: &mut I, address: u32) -> Result<(), Error>;
}



pub struct ItsCandidate(Worker);
impl ItsCandidate {
    pub const fn new(polls: u32) -> Self {
        Self(Worker::with_its_candidate(polls))
    }
}



#[cfg(feature = "composite-existing-offline")]
pub struct CompositeCandidate(Worker);
#[cfg(feature = "composite-existing-offline")]
impl CompositeCandidate {
    pub const fn new(polls: u32) -> Self {
        Self(Worker::with_composite_candidate(polls))
    }
}
#[cfg(feature = "composite-existing-offline")]
impl<I: Io> Controller<I> for CompositeCandidate {
    const MEDIA_BYTES: usize = (crate::composite_layout::END - layout::MEDIA_START) as usize;
    fn read_word(&mut self, io: &mut I, address: u32) -> Result<u32, Error> {
        self.0.read_word(io, address)
    }
    fn program_word(&mut self, io: &mut I, address: u32, value: u32) -> Result<(), Error> {
        self.0.program_word(io, address, value)
    }
    fn erase(&mut self, io: &mut I, address: u32) -> Result<(), Error> {
        self.0.erase(io, address)
    }
}



#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
pub struct RelocatedCandidate(Worker);
#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
impl RelocatedCandidate {
    pub const fn new(polls: u32) -> Self {
        Self(Worker::with_relocated_candidate(polls))
    }
}
#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
impl<I: Io> Controller<I> for RelocatedCandidate {
    const MEDIA_BASE: u32 = 0x0807_0000;
    const MEDIA_BYTES: usize = (crate::composite_layout::END - layout::MEDIA_START) as usize;
    fn read_word(&mut self, io: &mut I, address: u32) -> Result<u32, Error> {
        self.0.read_word(io, address)
    }
    fn program_word(&mut self, io: &mut I, address: u32, value: u32) -> Result<(), Error> {
        self.0.program_word(io, address, value)
    }
    fn erase(&mut self, io: &mut I, address: u32) -> Result<(), Error> {
        self.0.erase(io, address)
    }
}
impl<I: Io> Controller<I> for ItsCandidate {
    const MEDIA_BYTES: usize = (layout::ITS_END - layout::MEDIA_START) as usize;
    fn read_word(&mut self, io: &mut I, address: u32) -> Result<u32, Error> {
        self.0.read_word(io, address)
    }
    fn program_word(&mut self, io: &mut I, address: u32, value: u32) -> Result<(), Error> {
        self.0.program_word(io, address, value)
    }
    fn erase(&mut self, io: &mut I, address: u32) -> Result<(), Error> {
        self.0.erase(io, address)
    }
}
impl<I: Io> Controller<I> for Worker {
    fn read_word(&mut self, io: &mut I, address: u32) -> Result<u32, Error> {
        Worker::read_word(self, io, address)
    }
    fn program_word(&mut self, io: &mut I, address: u32, value: u32) -> Result<(), Error> {
        Worker::program_word(self, io, address, value)
    }
    fn erase(&mut self, io: &mut I, address: u32) -> Result<(), Error> {
        Worker::erase(self, io, address)
    }
}

pub struct State<I, C = Worker> {
    io: I,
    worker: C,
}
impl<I: Io> State<I> {
    pub const fn new(io: I, polls: u32) -> Self {
        Self {
            io,
            worker: Worker::new(polls),
        }
    }
}
impl<I, C: Controller<I>> State<I, C> {
    pub const fn with_controller(io: I, worker: C) -> Self {
        Self { io, worker }
    }



    pub fn into_parts(self) -> (I, C) {
        (self.io, self.worker)
    }
    fn program(&mut self, offset: u32, bytes: &[u8]) -> Result<(), ObjectError> {

        for (index, chunk) in bytes.chunks_exact(4).enumerate() {
            let address = C::MEDIA_BASE + offset + index as u32 * 4;
            let old = self
                .worker
                .read_word(&mut self.io, address)
                .map_err(|_| ObjectError::Io)?;
            let value = u32::from_le_bytes(chunk.try_into().unwrap());
            if old != value && old != u32::MAX {
                return Err(ObjectError::Denied);
            }
        }
        for (index, chunk) in bytes.chunks_exact(4).enumerate() {
            self.worker
                .program_word(
                    &mut self.io,
                    C::MEDIA_BASE + offset + index as u32 * 4,
                    u32::from_le_bytes(chunk.try_into().unwrap()),
                )
                .map_err(|_| ObjectError::Io)?;
        }
        Ok(())
    }
    fn erase(&mut self, start: u32, end: u32) -> Result<(), ObjectError> {
        for offset in (start..end).step_by(layout::ERASE_BYTES as usize) {
            self.worker
                .erase(&mut self.io, C::MEDIA_BASE + offset)
                .map_err(|_| ObjectError::Io)?;
        }
        Ok(())
    }
}

pub struct Flash<'a, I, C = Worker>(&'a RefCell<State<I, C>>);
impl<I, C> Copy for Flash<'_, I, C> {}
impl<I, C> Clone for Flash<'_, I, C> {
    fn clone(&self) -> Self {
        *self
    }
}
pub type LogicalFlash<'a, I, C = Worker> = PageSlots<Flash<'a, I, C>, 8192, 4096>;

impl<'a, I, C: Controller<I>> Flash<'a, I, C> {
    pub const fn new(state: &'a RefCell<State<I, C>>) -> Self {
        Self(state)
    }
    fn bounds(&self, offset: u32, len: usize) -> Result<(), ObjectError> {
        if (offset as usize)
            .checked_add(len)
            .is_none_or(|end| end > self.capacity())
        {
            return Err(ObjectError::Io);
        }
        Ok(())
    }
    fn program_bounds(&self, offset: u32, len: usize) -> Result<(), ObjectError> {
        self.bounds(offset, len)?;
        if offset % 4 != 0 || len % 4 != 0 {
            return Err(ObjectError::Io);
        }
        Ok(())
    }
}

impl<I, C: Controller<I>> MediaFlash for Flash<'_, I, C> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 8192;
    fn capacity(&self) -> usize {
        C::MEDIA_BYTES
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.bounds(offset, out.len())?;
        let mut state = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        let State { io, worker } = &mut *state;
        let mut consumed = 0;
        while consumed < out.len() {
            let address = C::MEDIA_BASE + offset + consumed as u32;
            let word = worker
                .read_word(io, address & !3)
                .map_err(|_| ObjectError::Io)?;
            let first = (address & 3) as usize;
            let count = (4 - first).min(out.len() - consumed);
            out[consumed..consumed + count]
                .copy_from_slice(&word.to_le_bytes()[first..first + count]);
            consumed += count;
        }
        Ok(())
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if start >= end || start % 8192 != 0 || end % 8192 != 0 {
            return Err(ObjectError::Io);
        }
        self.bounds(start, (end - start) as usize)?;
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .erase(start, end)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.program_bounds(offset, data.len())?;
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .program(offset, data)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.program_bounds(offset, data.len())?;
        if data.is_empty() || offset % 8192 != 0 || data.len() % 8192 != 0 {
            return Err(ObjectError::Io);
        }

        let mut state = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        state.erase(offset, offset + data.len() as u32)?;
        state.program(offset, data)
    }
    fn replace_padded<const P: usize>(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if P != 8192 || offset % 8192 != 0 || data.is_empty() || data.len() > P {
            return Err(ObjectError::Io);
        }
        self.bounds(offset, P)?;
        self.program_bounds(offset, data.len())?;


        let mut state = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        state.erase(offset, offset + P as u32)?;
        state.program(offset, data)
    }
}
