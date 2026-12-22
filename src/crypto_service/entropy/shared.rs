

use core::cell::RefCell;
use zeroize::Zeroize;

use super::{EntropyError, EntropySource, HmacDrbgEntropy};







pub struct SharedDrbg<S: EntropySource> {
    state: RefCell<Option<HmacDrbgEntropy<S>>>,
    reseed_each_request: bool,
}

impl<S: EntropySource> SharedDrbg<S> {
    pub fn new(source: S) -> Result<Self, EntropyError> {
        Self::start(source, false)
    }


    pub fn new_reseeding(source: S) -> Result<Self, EntropyError> {
        Self::start(source, true)
    }

    fn start(source: S, reseed_each_request: bool) -> Result<Self, EntropyError> {
        Ok(Self {
            state: RefCell::new(Some(HmacDrbgEntropy::new(source)?)),
            reseed_each_request,
        })
    }



    pub fn fill(&self, output: &mut [u8]) -> Result<(), EntropyError> {
        let Ok(mut state) = self.state.try_borrow_mut() else {
            output.zeroize();
            return Err(EntropyError::Unavailable);
        };
        let result = match state.as_mut() {
            Some(drbg) if self.reseed_each_request => drbg.fill_reseeded(output),
            Some(drbg) => drbg.fill_entropy(output),
            None => Err(EntropyError::Unavailable),
        };
        if result.is_err() {
            output.zeroize();
            // Drop both DRBG state and the raw source; no implicit restart.
            *state = None;
        }
        result
    }



    pub fn clear(&self) -> Result<(), EntropyError> {
        let mut state = self
            .state
            .try_borrow_mut()
            .map_err(|_| EntropyError::Unavailable)?;
        *state = None;
        Ok(())
    }
}

impl<S: EntropySource> EntropySource for &SharedDrbg<S> {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.fill(output)
    }
}

impl<S: EntropySource> EntropySource for SharedDrbg<S> {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        self.fill(output)
    }
}
