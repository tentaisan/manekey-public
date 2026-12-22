

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    HealthCheckFailed,
}

pub trait WordSource {
    fn try_word(&mut self) -> Result<Option<u32>, Error>;
}

pub struct BoundedRng<S, const POLLS: usize> {
    source: S,
    started: bool,
    previous: Option<u32>,
    failed: Option<Error>,
}

impl<S: WordSource, const POLLS: usize> BoundedRng<S, POLLS> {
    pub const fn new(source: S) -> Self {
        assert!(POLLS > 0);
        Self {
            source,
            started: false,
            previous: None,
            failed: None,
        }
    }

    fn next_word(&mut self) -> Result<u32, Error> {
        for _ in 0..POLLS {
            if let Some(word) = self.source.try_word()? {
                return Ok(word);
            }
        }
        Err(Error::Unavailable)
    }

    fn fill_inner(&mut self, output: &mut [u8]) -> Result<(), Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if output.is_empty() {
            return Ok(());
        }
        if !self.started {
            let _ = self.next_word()?;
            self.started = true;
        }
        for chunk in output.chunks_mut(4) {
            let word = self.next_word()?;
            if word == 0 || self.previous == Some(word) {
                return Err(Error::HealthCheckFailed);
            }
            self.previous = Some(word);
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }

    pub fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        if let Err(error) = self.fill_inner(output) {
            output.fill(0);
            self.failed = Some(error);
            return Err(error);
        }
        Ok(())
    }
}
