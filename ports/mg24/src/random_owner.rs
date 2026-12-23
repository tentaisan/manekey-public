




use core::{
    cell::UnsafeCell,
    mem,
    sync::atomic::{AtomicBool, Ordering},
};
use manekey::crypto_service::entropy::{EntropyError, EntropySource, SharedDrbg};
use zeroize::Zeroize;

pub struct RandomOwner<S: EntropySource> {
    busy: AtomicBool,
    state: UnsafeCell<RandomState<S>>,
}



#[repr(u8)]
enum RandomState<S: EntropySource> {
    Empty = 0,
    Ready(SharedDrbg<S>),
}



unsafe impl<S: EntropySource + Send> Sync for RandomOwner<S> {}

struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<S: EntropySource> RandomOwner<S> {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            state: UnsafeCell::new(RandomState::Empty),
        }
    }

    fn lock(&self) -> Result<Guard<'_>, EntropyError> {
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Guard(&self.busy))
            .map_err(|_| EntropyError::Unavailable)
    }



    pub fn initialize(&self, source: S) -> Result<(), EntropyError> {
        let _guard = self.lock()?;
        let state = unsafe { &mut *self.state.get() };
        if matches!(state, RandomState::Ready(_)) {
            return Err(EntropyError::Unavailable);
        }
        *state = RandomState::Ready(SharedDrbg::new(source)?);
        Ok(())
    }

    pub fn fill(&self, output: &mut [u8]) -> Result<(), EntropyError> {
        output.zeroize();
        let _guard = self.lock()?;
        let state = unsafe { &mut *self.state.get() };

        let RandomState::Ready(owner) = mem::replace(state, RandomState::Empty) else {
            return Err(EntropyError::Unavailable);
        };
        match owner.fill(output) {
            Ok(()) => {
                *state = RandomState::Ready(owner);
                Ok(())
            }
            Err(error) => {
                output.zeroize();
                Err(error)
            }
        }
    }




    pub fn fill_thread(&self, exception: u32, output: &mut [u8]) -> Result<(), EntropyError> {
        if exception != 0 {
            output.zeroize();
            return Err(EntropyError::Unavailable);
        }
        self.fill(output)
    }

    pub fn clear(&self) -> Result<(), EntropyError> {
        let _guard = self.lock()?;
        *unsafe { &mut *self.state.get() } = RandomState::Empty;
        Ok(())
    }
}

impl<S: EntropySource> Default for RandomOwner<S> {
    fn default() -> Self {
        Self::new()
    }
}
