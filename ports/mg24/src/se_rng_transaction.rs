



#[cfg(not(test))]
use manekey_mg24::se_command;
pub use se_command::Mailbox;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Stopped,
    Descriptor,
    Pending,
    Transmit,
    Receive,
    Response,
    Timeout,
}

pub struct TrngTransaction {
    stopped: bool,
}

impl TrngTransaction {
    pub const fn new() -> Self {
        Self { stopped: false }
    }



    pub fn execute(
        &mut self,
        io: &mut impl Mailbox,
        descriptor: u32,
        polls: u32,
    ) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        let result = Self::execute_inner(io, descriptor, polls);
        self.stopped = result.is_err();
        result
    }

    fn execute_inner(io: &mut impl Mailbox, descriptor: u32, polls: u32) -> Result<(), Error> {
        if descriptor & 3 != 0 || !(0x20020000..=0x20023fd4).contains(&descriptor) {
            return Err(Error::Descriptor);
        }
        let response = se_command::Transaction::new()
            .execute(io, &[0x07000000, 0, descriptor, 32], polls)
            .map_err(|error| match error {
                se_command::Error::Stopped => Error::Stopped,
                se_command::Error::Invalid | se_command::Error::Timeout => Error::Timeout,
                se_command::Error::Pending => Error::Pending,
                se_command::Error::Transmit => Error::Transmit,
                se_command::Error::Receive => Error::Receive,
            })?;
        if response & 0x000f0000 != 0 {
            return Err(Error::Response);
        }
        Ok(())
    }
}
