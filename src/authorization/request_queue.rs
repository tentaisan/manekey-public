
use crate::application::ApplicationId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    owner: ApplicationId,
    generation: u64,
    request: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Idle,
    Queued,
    AwaitingConfirmation,
    Success,
    Denied,
    Failed,
}

pub struct Request<C> {
    pub ticket: Ticket,
    pub command: C,
}


pub struct RequestQueue<C> {
    owner: ApplicationId,
    generation: u64,
    sequence: u64,
    pending: Option<Request<C>>,
    active: Option<Ticket>,
    committing: Option<Ticket>,
    status: Status,
    exhausted: bool,
}
impl<C> RequestQueue<C> {
    pub const fn new(owner: ApplicationId) -> Self {
        Self {
            owner,
            generation: 0,
            sequence: 0,
            pending: None,
            active: None,
            committing: None,
            status: Status::Idle,
            exhausted: false,
        }
    }
    pub fn enqueue(&mut self, command: C) -> bool {
        if self.exhausted || self.is_busy() {
            return false;
        }
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.exhausted = true;
            return false;
        };
        self.sequence = sequence;
        let ticket = Ticket {
            owner: self.owner,
            generation: self.generation,
            request: sequence,
        };
        self.pending = Some(Request { ticket, command });
        self.status = Status::Queued;
        true
    }
    pub fn take(&mut self) -> Option<Request<C>> {
        let request = self.pending.take()?;
        self.active = Some(request.ticket);
        self.status = Status::AwaitingConfirmation;
        Some(request)
    }
    pub fn is_live(&self, ticket: Ticket) -> bool {
        !self.exhausted && self.active == Some(ticket)
    }
    pub fn complete(&mut self, ticket: Ticket, status: Status) -> bool {
        if self.committing.is_some()
            || !self.is_live(ticket)
            || !matches!(status, Status::Success | Status::Denied | Status::Failed)
        {
            return false;
        }
        self.active = None;
        self.status = status;
        true
    }
    pub const fn status(&self) -> Status {
        self.status
    }
    pub const fn is_busy(&self) -> bool {
        self.pending.is_some() || self.active.is_some() || self.committing.is_some()
    }

    pub fn successful_ticket(&self) -> Option<Ticket> {
        if self.exhausted || self.is_busy() || self.status != Status::Success {
            return None;
        }
        Some(Ticket {
            owner: self.owner,
            generation: self.generation,
            request: self.sequence,
        })
    }


    pub fn begin_commit(&mut self, ticket: Ticket) -> bool {
        if !self.is_live(ticket) || self.committing.is_some() {
            return false;
        }
        self.committing = Some(ticket);
        true
    }

    pub fn end_commit(&mut self, ticket: Ticket) -> bool {
        if self.committing != Some(ticket) {
            return false;
        }
        self.committing = None;
        true
    }
    pub fn cancel(&mut self) {
        self.pending = None;
        self.active = None;
        self.status = Status::Idle;
        match self.generation.checked_add(1) {
            Some(generation) => self.generation = generation,
            None => self.exhausted = true,
        }
    }
}
