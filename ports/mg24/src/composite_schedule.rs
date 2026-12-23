
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInterval,
    ClockRegression,
    TurnInFlight,
    NoTurn,
}



pub struct Schedule {
    completed: u64,
    observed: u64,
    minimum: u64,
    heartbeat: u64,
    in_flight: bool,
}
impl Schedule {
    pub fn new(now: u64, minimum: u64, heartbeat: u64) -> Result<Self, Error> {
        if minimum == 0 || heartbeat < minimum {
            return Err(Error::InvalidInterval);
        }
        Ok(Self {
            completed: now,
            observed: now,
            minimum,
            heartbeat,
            in_flight: false,
        })
    }


    pub fn begin_if_due(&mut self, now: u64, ready: bool) -> Result<bool, Error> {
        if now < self.observed {
            return Err(Error::ClockRegression);
        }
        self.observed = now;
        if self.in_flight {
            return Err(Error::TurnInFlight);
        }
        let elapsed = now - self.completed;
        if elapsed >= self.heartbeat || (ready && elapsed >= self.minimum) {
            self.in_flight = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }


    pub fn complete(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed {
            return Err(Error::ClockRegression);
        }
        if !self.in_flight {
            return Err(Error::NoTurn);
        }
        self.observed = now;
        self.completed = now;
        self.in_flight = false;
        Ok(())
    }
}
