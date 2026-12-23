
#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    InvalidInterval,
    ClockRegression,
    Io(E),
    Stopped,
}
pub trait DrainIo {
    type Error;

    fn tx_stopped(&mut self) -> Result<bool, Self::Error>;


    fn discard_batch(&mut self) -> Result<bool, Self::Error>;


    fn finish_if_idle(&mut self) -> Result<bool, Self::Error>;
}
pub struct Drain {
    last_activity: u64,
    observed: u64,
    idle_ticks: u64,
    stopped: bool,
}
impl Drain {
    pub fn new(now: u64, idle_ticks: u64) -> Result<Self, Error<core::convert::Infallible>> {
        if idle_ticks == 0 {
            return Err(Error::InvalidInterval);
        }
        Ok(Self {
            last_activity: now,
            observed: now,
            idle_ticks,
            stopped: false,
        })
    }


    pub fn step<I: DrainIo>(&mut self, now: u64, io: &mut I) -> Result<bool, Error<I::Error>> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if now < self.observed {
            self.stopped = true;
            return Err(Error::ClockRegression);
        }
        self.observed = now;
        let stopped = match io.tx_stopped() {
            Ok(value) => value,
            Err(error) => {
                self.stopped = true;
                return Err(Error::Io(error));
            }
        };
        let active = match io.discard_batch() {
            Ok(value) => value,
            Err(error) => {
                self.stopped = true;
                return Err(Error::Io(error));
            }
        };

        crate::composite_direct::uart_drain_diagnostic(
            u32::from(stopped) | (u32::from(active) << 1)
                | (u32::from(now - self.last_activity >= self.idle_ticks) << 2),
        );
        if !stopped || active {
            self.last_activity = now;
            return Ok(false);
        }
        if now - self.last_activity < self.idle_ticks {
            return Ok(false);
        }
        let finished = match io.finish_if_idle() {
            Ok(value) => value,
            Err(error) => {
                self.stopped = true;
                return Err(Error::Io(error));
            }
        };
        crate::composite_direct::uart_drain_diagnostic(5 | (u32::from(finished) << 3));
        if finished {
            self.stopped = true;
            Ok(true)
        } else {
            self.last_activity = now;
            Ok(false)
        }
    }
}
