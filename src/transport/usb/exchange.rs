
use zeroize::Zeroize;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    Busy,
    Closed,
    InvalidLength,
    OutputTooSmall,
    Stale,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Idle,
    Queued,
    Running,
    Committing,
    Response,
}


pub struct UsbExchange<const N: usize> {
    bytes: [u8; N],
    length: usize,
    serial: u64,
    active: Option<Ticket>,
    phase: Phase,
    revoked: bool,
    closed: bool,
}

impl<const N: usize> Default for UsbExchange<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> UsbExchange<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            length: 0,
            serial: 0,
            active: None,
            phase: Phase::Idle,
            revoked: false,
            closed: false,
        }
    }
    fn clear(&mut self) {
        self.bytes.zeroize();
        self.length = 0;
        self.active = None;
        self.revoked = false;
        self.phase = Phase::Idle;
    }
    pub fn enqueue(&mut self, bytes: &[u8]) -> Result<Ticket, ExchangeError> {
        if self.closed {
            return Err(ExchangeError::Closed);
        }
        if self.phase != Phase::Idle {
            return Err(ExchangeError::Busy);
        }
        if bytes.is_empty() || bytes.len() > N {
            return Err(ExchangeError::InvalidLength);
        }
        let Some(serial) = self.serial.checked_add(1) else {
            self.closed = true;
            return Err(ExchangeError::Closed);
        };
        self.serial = serial;
        let ticket = Ticket(serial);
        self.bytes[..bytes.len()].copy_from_slice(bytes);
        self.length = bytes.len();
        self.active = Some(ticket);
        self.phase = Phase::Queued;
        Ok(ticket)
    }
    pub fn take_request(
        &mut self,
        output: &mut [u8],
    ) -> Result<Option<(Ticket, usize)>, ExchangeError> {
        output.zeroize();
        if self.phase != Phase::Queued {
            return Ok(None);
        }
        if output.len() < self.length {
            return Err(ExchangeError::OutputTooSmall);
        }
        let length = self.length;
        output[..length].copy_from_slice(&self.bytes[..length]);
        self.bytes.zeroize();
        self.length = 0;
        self.phase = Phase::Running;
        Ok(Some((self.active.unwrap(), length)))
    }
    pub fn is_live(&self, ticket: Ticket) -> bool {
        !self.closed
            && !self.revoked
            && self.active == Some(ticket)
            && matches!(self.phase, Phase::Running | Phase::Committing)
    }


    pub fn begin_commit(&mut self, ticket: Ticket) -> bool {
        if self.phase != Phase::Running || !self.is_live(ticket) {
            return false;
        }
        self.phase = Phase::Committing;
        true
    }

    pub fn complete(&mut self, ticket: Ticket, response: &[u8]) -> Result<bool, ExchangeError> {
        if self.active != Some(ticket) || !matches!(self.phase, Phase::Running | Phase::Committing)
        {
            return Err(ExchangeError::Stale);
        }
        if self.revoked {
            self.clear();
            return Ok(false);
        }
        if response.is_empty() || response.len() > N {
            self.clear();
            self.closed = true;
            return Err(ExchangeError::InvalidLength);
        }
        self.bytes[..response.len()].copy_from_slice(response);
        self.length = response.len();
        self.phase = Phase::Response;
        Ok(true)
    }
    pub fn take_response(
        &mut self,
        output: &mut [u8],
    ) -> Result<Option<(Ticket, usize)>, ExchangeError> {
        output.zeroize();
        if self.phase != Phase::Response {
            return Ok(None);
        }
        if output.len() < self.length {
            return Err(ExchangeError::OutputTooSmall);
        }
        let length = self.length;
        let ticket = self.active.unwrap();
        output[..length].copy_from_slice(&self.bytes[..length]);
        self.clear();
        Ok(Some((ticket, length)))
    }

    pub fn invalidate(&mut self) {
        self.bytes.zeroize();
        self.length = 0;
        if matches!(self.phase, Phase::Running | Phase::Committing) {
            self.revoked = true;
        } else {
            self.clear();
        }
    }
    pub fn is_busy(&self) -> bool {
        self.phase != Phase::Idle
    }
}
impl<const N: usize> Drop for UsbExchange<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
