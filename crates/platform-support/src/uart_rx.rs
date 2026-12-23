


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Hardware,
    Overflow,
}

pub struct RxQueue<const N: usize> {
    bytes: [u8; N],
    head: usize,
    len: usize,
    fault: Option<Error>,
}

impl<const N: usize> RxQueue<N> {
    pub const fn new() -> Self {
        assert!(N > 0);
        Self {
            bytes: [0; N],
            head: 0,
            len: 0,
            fault: None,
        }
    }
    pub fn fail(&mut self, error: Error) {
        if self.fault.is_none() {
            self.fault = Some(error);
        }
        self.len = 0;
    }

    pub fn fault(&self) -> Option<Error> {
        self.fault
    }

    pub fn needs_service(&self) -> bool {
        self.fault.is_some() || self.len != 0
    }
    pub fn push(&mut self, byte: u8) {
        if self.fault.is_some() {
            return;
        }
        if self.len == N {
            self.fail(Error::Overflow);
            return;
        }
        self.bytes[(self.head + self.len) % N] = byte;
        self.len += 1;
    }
    pub fn pop(&mut self) -> Result<Option<u8>, Error> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        if self.len == 0 {
            return Ok(None);
        }
        let byte = self.bytes[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Ok(Some(byte))
    }
}
