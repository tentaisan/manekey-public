





const MAX_PACKET: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Ticket {
    generation: u32,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Packet {
    pub connection: u8,
    pub characteristic: u16,
    len: u8,
    bytes: [u8; MAX_PACKET],
    pub ticket: Ticket,
}

const _: () = assert!(core::mem::offset_of!(Packet, ticket) == 72);
const _: () = assert!(core::mem::size_of::<Packet>() == 88);

impl Packet {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    Accepted,
    Backpressure,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Full,
    Busy,
    Stale,
    Fault,
}

pub struct Notification {
    generation: u32,
    sequence: u64,
    pending: Option<Packet>,
    in_flight: bool,
    fault: bool,
}

impl Notification {
    pub const fn new() -> Self {
        Self {
            generation: 0,
            sequence: 0,
            pending: None,
            in_flight: false,
            fault: false,
        }
    }



    pub fn reset(&mut self, generation: u32) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if generation == 0 || generation <= self.generation {
            return Err(Error::Invalid);
        }
        if self.in_flight {
            return Err(Error::Busy);
        }
        self.pending = None;
        self.generation = generation;
        Ok(())
    }

    pub fn push(
        &mut self,
        generation: u32,
        connection: u8,
        characteristic: u16,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if generation == 0
            || generation != self.generation
            || connection == u8::MAX
            || characteristic == 0
            || bytes.is_empty()
            || bytes.len() > MAX_PACKET
        {
            return Err(Error::Invalid);
        }
        if self.pending.is_some() {
            return Err(Error::Full);
        }
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.fault = true;
            return Err(Error::Fault);
        };
        let mut packet = Packet {
            connection,
            characteristic,
            len: bytes.len() as u8,
            bytes: [0; MAX_PACKET],
            ticket: Ticket {
                generation,
                sequence,
            },
        };
        packet.bytes[..bytes.len()].copy_from_slice(bytes);
        self.sequence = sequence;
        self.pending = Some(packet);
        Ok(())
    }



    pub fn cancel_pending(&mut self) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if self.in_flight {
            return Err(Error::Busy);
        }
        self.pending = None;
        Ok(())
    }



    pub fn claim(&mut self) -> Result<Option<Packet>, Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if self.in_flight {
            return Err(Error::Busy);
        }
        self.in_flight = self.pending.is_some();
        Ok(self.pending)
    }



    pub fn complete(&mut self, ticket: Ticket, result: Completion) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if result == Completion::Unknown {
            self.fault = true;
            return Err(Error::Fault);
        }
        if !self.in_flight || self.pending.as_ref().map(|p| p.ticket) != Some(ticket) {
            return Err(Error::Stale);
        }
        self.in_flight = false;
        if result == Completion::Accepted {
            self.pending = None;
        }
        Ok(())
    }
}

impl Default for Notification {
    fn default() -> Self {
        Self::new()
    }
}
