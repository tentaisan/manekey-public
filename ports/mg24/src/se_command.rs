


use core::sync::atomic::{AtomicU8, Ordering};

pub trait Mailbox {
    fn read(&mut self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Stopped,
    Invalid,
    Pending,
    Transmit,
    Receive,
    Timeout,
}


pub static OWNER: Owner = Owner::new();
pub struct Owner {
    state: AtomicU8,
}
pub struct Lease<'a> {
    owner: &'a Owner,
    completed: bool,
}


pub struct StorageReservation<'a> {
    owner: &'a Owner,
}
impl Owner {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    pub fn acquire_thread(&self, exception: u32) -> Option<Lease<'_>> {
        if exception != 0 {
            return None;
        }
        self.state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Lease {
            owner: self,
            completed: false,
        })
    }


    pub fn reserve_storage_thread(&self, exception: u32) -> Option<StorageReservation<'_>> {
        if exception != 0 {
            return None;
        }
        self.state
            .compare_exchange(0, 3, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(StorageReservation { owner: self })
    }
}
impl Drop for StorageReservation<'_> {
    fn drop(&mut self) {
        self.owner.state.store(0, Ordering::Release);
    }
}
impl Default for Owner {
    fn default() -> Self {
        Self::new()
    }
}
impl Lease<'_> {




    pub unsafe fn complete(mut self) {
        self.completed = true;
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.owner
            .state
            .store(if self.completed { 0 } else { 2 }, Ordering::Release);
    }
}

pub struct Transaction {
    stopped: bool,
}
impl Transaction {
    pub const fn new() -> Self {
        Self { stopped: false }
    }




    pub fn execute(
        &mut self,
        io: &mut impl Mailbox,
        words: &[u32],
        polls: u32,
    ) -> Result<u32, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let result = Self::inner(io, words, polls);
        self.stopped = result.is_err();
        result
    }
    fn inner(io: &mut impl Mailbox, words: &[u32], polls: u32) -> Result<u32, Error> {
        if !(3..=7).contains(&words.len()) || polls == 0 {
            return Err(Error::Invalid);
        }
        if io.read(0x44) & ((1 << 20) | (1 << 23)) != 0 {
            return Err(Error::Pending);
        }
        Self::wait(io, 0x40, polls, |s| s & (1 << 20) != 0, Error::Transmit)?;
        io.write(0x50, ((words.len() + 1) * 4) as u32);
        for word in words {
            Self::wait(io, 0x40, polls, |s| s & (1 << 21) == 0, Error::Transmit)?;
            io.write(0, *word);
        }
        Self::wait(io, 0x44, polls, |s| s & (1 << 20) != 0, Error::Receive)?;
        Ok(io.read(0x54))
    }
    fn wait(
        io: &mut impl Mailbox,
        offset: usize,
        polls: u32,
        ready: impl Fn(u32) -> bool,
        error: Error,
    ) -> Result<(), Error> {
        for _ in 0..polls {
            let status = io.read(offset);
            if status & (1 << 23) != 0 {
                return Err(error);
            }
            if ready(status) {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
}
impl Default for Transaction {
    fn default() -> Self {
        Self::new()
    }
}
