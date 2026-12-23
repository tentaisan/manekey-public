






use crate::{ble_event::NormalizedEvent, ble_gatt::Handles};
use zeroize::Zeroize;

pub const MAX_PAYLOAD: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    generation: u32,
    sequence: u64,
}

impl Ticket {
    pub const fn from_words(generation: u32, sequence_low: u32, sequence_high: u32) -> Self {
        Self {
            generation,
            sequence: (sequence_low as u64) | ((sequence_high as u64) << 32),
        }
    }

    pub const fn words(self) -> [u32; 3] {
        [
            self.generation,
            self.sequence as u32,
            (self.sequence >> 32) as u32,
        ]
    }
}

#[derive(Clone)]
pub struct Event {
    metadata: NormalizedEvent,
    payload: [u8; MAX_PAYLOAD],
    handles: Handles,
    pub ticket: Ticket,
}

impl Drop for Event {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

impl Event {
    pub fn metadata(&self) -> NormalizedEvent {
        self.metadata
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload[..usize::from(self.metadata.length)]
    }
    pub fn handles(&self) -> Handles {
        self.handles
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Full,
    Busy,
    Stale,
    Fault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Delivered,
    Backpressure,
    Unknown,
}

pub struct EventSlot {
    generation: u32,
    sequence: u64,
    pending: Option<Event>,
    in_flight: bool,
    fault: bool,
}

impl EventSlot {
    pub const fn new() -> Self {
        Self {
            generation: 0,
            sequence: 0,
            pending: None,
            in_flight: false,
            fault: false,
        }
    }



    pub fn available(&self) -> Result<bool, Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        Ok(self.generation != 0 && self.pending.is_none() && !self.in_flight)
    }

    pub fn admit(&self, generation: u32) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if generation == 0 || generation != self.generation {
            return Err(Error::Invalid);
        }
        if self.pending.is_some() || self.in_flight {
            return Err(Error::Full);
        }
        Ok(())
    }

    pub fn poison(&mut self) {
        self.fault = true;
    }



    pub fn reset(&mut self, generation: u32) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if generation == 0 || generation <= self.generation {
            return Err(Error::Invalid);
        }
        if self.pending.is_some() || self.in_flight {
            return Err(Error::Busy);
        }
        self.generation = generation;
        Ok(())
    }











    pub fn push_with_handles(
        &mut self,
        generation: u32,
        metadata: NormalizedEvent,
        payload: &[u8],
        handles: Handles,
    ) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if generation == 0
            || generation != self.generation
            || metadata.reserved != [0; 2]
            || payload.len() > MAX_PAYLOAD
            || usize::from(metadata.length) != payload.len()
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
        let mut event = Event {
            metadata,
            payload: [0; MAX_PAYLOAD],
            handles,
            ticket: Ticket {
                generation,
                sequence,
            },
        };
        event.payload[..payload.len()].copy_from_slice(payload);
        self.sequence = sequence;
        self.pending = Some(event);
        Ok(())
    }



    pub fn claim(&mut self) -> Result<Option<Event>, Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if self.in_flight {
            return Err(Error::Busy);
        }
        self.in_flight = self.pending.is_some();
        Ok(self.pending.clone())
    }

    pub fn claimed(&self, ticket: Ticket) -> Result<Event, Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        match self.pending.as_ref() {
            Some(event) if self.in_flight && event.ticket == ticket => Ok(event.clone()),
            _ => Err(Error::Stale),
        }
    }

    pub fn complete(&mut self, ticket: Ticket, completion: Completion) -> Result<(), Error> {
        if self.fault {
            return Err(Error::Fault);
        }
        if completion == Completion::Unknown {
            self.fault = true;
            return Err(Error::Fault);
        }
        if !self.in_flight || self.pending.as_ref().map(|event| event.ticket) != Some(ticket) {
            return Err(Error::Stale);
        }
        self.in_flight = false;
        if completion == Completion::Delivered {
            self.pending = None;
        }
        Ok(())
    }
}

impl Default for EventSlot {
    fn default() -> Self {
        Self::new()
    }
}
