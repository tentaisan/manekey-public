
#[path = "media_layout.rs"]
mod layout;

pub trait Io {
    fn read_register(&mut self, offset: u32) -> u32;
    fn write_register(&mut self, offset: u32, value: u32);
    fn read_word(&mut self, address: u32) -> u32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Stopped,
    Bounds,
    Busy,
    Fault,
    Timeout,
    Transition,
    Verify,
}

pub struct Worker {
    stopped: bool,
    polls: u32,
    #[cfg(any(test, feature = "composite-tz-owner-offline"))]
    start: u32,
    end: u32,
}
impl Worker {
    pub const fn new(polls: u32) -> Self {
        Self {
            stopped: false,
            polls,
            #[cfg(any(test, feature = "composite-tz-owner-offline"))] start: layout::MEDIA_START,
            end: layout::MEDIA_END,
        }
    }


    pub(crate) const fn with_its_candidate(polls: u32) -> Self {
        Self {
            stopped: false,
            polls,
            #[cfg(any(test, feature = "composite-tz-owner-offline"))] start: layout::MEDIA_START,
            end: layout::ITS_END,
        }
    }



    #[cfg(feature = "composite-existing-offline")]
    pub(crate) const fn with_composite_candidate(polls: u32) -> Self {
        Self { stopped: false, polls, #[cfg(any(test, feature = "composite-tz-owner-offline"))] start: layout::MEDIA_START, end: layout::ITS_END + 10 * layout::ERASE_BYTES }
    }



    #[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
    pub(crate) const fn with_relocated_candidate(polls: u32) -> Self {
        const START: u32 = 0x0807_0000;
        const BYTES: u32 = layout::ITS_END + 10 * layout::ERASE_BYTES - layout::MEDIA_START;
        Self { stopped: false, polls, start: START, end: START + BYTES }
    }

    #[inline(always)]
    fn media_start(&self) -> u32 {
        #[cfg(any(test, feature = "composite-tz-owner-offline"))] { self.start }
        #[cfg(not(any(test, feature = "composite-tz-owner-offline")))] { layout::MEDIA_START }
    }

    #[inline(always)]
    fn idle(&self, io: &mut impl Io) -> Result<(), Error> {
        for _ in 0..self.polls {
            let status = io.read_register(0x1c);
            if status & 0x21 == 0 {


                return if status & 0x10016 != 0 {
                    Err(Error::Fault)
                } else {
                    Ok(())
                };
            }
        }
        Err(Error::Timeout)
    }

    #[inline(always)]
    fn ready(&mut self, io: &mut impl Io) -> Result<bool, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.polls == 0 {
            self.stopped = true;
            return Err(Error::Timeout);
        }
        let status = io.read_register(0x1c);
        if status & 0x21 != 0 || io.read_register(0x0c) & 1 != 0 {
            self.stopped = true;
            return Err(Error::Busy);
        }
        if status & 0x16 != 0 {
            self.stopped = true;
            return Err(Error::Fault);
        }
        Ok(status & 0x10000 != 0)
    }

    #[inline(always)]
    fn perform<I: Io>(
        &mut self,
        io: &mut I,
        operation: impl FnOnce(&mut Self, &mut I) -> Result<(), Error>,
    ) -> Result<(), Error> {

        let was_locked = self.ready(io)?;
        if was_locked {
            io.write_register(0x3c, 0x1b71);
        }
        io.write_register(0x100c, 1);
        let result = operation(self, io);


        if io.read_register(0x1c) & 0x21 != 0 {
            self.stopped = true;
            return Err(Error::Timeout);
        }
        io.write_register(0x200c, 1);
        if was_locked {
            io.write_register(0x3c, 0);
        }
        if result.is_err() {
            self.stopped = true;
        }
        result
    }

    #[inline(always)]
    pub fn erase(&mut self, io: &mut impl Io, address: u32) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let start = self.media_start();
        if address < start
            || address >= self.end
            || (address - start) % layout::ERASE_BYTES != 0
        {
            return Err(Error::Bounds);
        }
        self.perform(
            io,
            #[inline(always)]
            |owner, io| {
                io.write_register(0x14, address);
                owner.idle(io)?;
                io.write_register(0x10, 2);
                owner.idle(io)?;
                owner.idle(io)?;
                for offset in (0..layout::ERASE_BYTES).step_by(4) {
                    if io.read_word(address + offset) != u32::MAX {
                        return Err(Error::Verify);
                    }
                }
                Ok(())
            },
        )
    }

    #[inline(always)]
    pub fn read_word(&mut self, io: &mut impl Io, address: u32) -> Result<u32, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if address & 3 != 0 || !(self.media_start()..self.end).contains(&address) {
            return Err(Error::Bounds);
        }
        self.ready(io)?;
        Ok(io.read_word(address))
    }

    #[inline(always)]
    pub fn program_word(
        &mut self,
        io: &mut impl Io,
        address: u32,
        value: u32,
    ) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if address & 3 != 0 || !(self.media_start()..self.end).contains(&address) {
            return Err(Error::Bounds);
        }
        self.ready(io)?;
        let old = io.read_word(address);
        if old == value {
            return Ok(());
        }

        if old != u32::MAX {
            return Err(Error::Transition);
        }
        self.perform(
            io,
            #[inline(always)]
            |owner, io| {
                io.write_register(0x14, address);
                owner.idle(io)?;
                io.write_register(0x18, value);
                io.write_register(0x10, 4);
                owner.idle(io)?;
                owner.idle(io)?;
                if io.read_word(address) != value {
                    return Err(Error::Verify);
                }
                Ok(())
            },
        )
    }
}
