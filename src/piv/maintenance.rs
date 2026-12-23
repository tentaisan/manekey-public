
pub use crate::authorization::request_queue::{Status, Ticket};
use crate::{application::ApplicationId, authorization::request_queue::RequestQueue};
use zeroize::Zeroizing;

pub const INITIALIZE: u16 = 0x0101;
pub const RESET: u16 = 0x0102;

pub enum Command {
    Initialize(Zeroizing<[u8; 48]>),
    Reset,
}

pub type Request = crate::authorization::request_queue::Request<Command>;

pub struct MaintenanceQueue {
    queue: RequestQueue<Command>,
}

impl Default for MaintenanceQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl MaintenanceQueue {
    pub const fn new() -> Self {
        Self {
            queue: RequestQueue::new(ApplicationId::Piv),
        }
    }

    pub fn enqueue(&mut self, operation: u16, data: &[u8]) -> bool {
        let command = match operation {
            INITIALIZE if data.len() == 48 => {
                let mut bytes = Zeroizing::new([0; 48]);
                bytes.copy_from_slice(data);
                Command::Initialize(bytes)
            }
            RESET if data.is_empty() => Command::Reset,
            _ => return false,
        };
        self.queue.enqueue(command)
    }
    pub fn take(&mut self) -> Option<Request> {
        self.queue.take()
    }
    pub fn is_live(&self, ticket: Ticket) -> bool {
        self.queue.is_live(ticket)
    }
    pub fn complete(&mut self, ticket: Ticket, status: Status) -> bool {
        self.queue.complete(ticket, status)
    }
    pub const fn status(&self) -> Status {
        self.queue.status()
    }

    pub fn cancel(&mut self) {
        self.queue.cancel();
    }
}
