
use super::composite_maintenance::ManagementFrontend;
use core::cell::RefCell;
use embassy_sync::blocking_mutex::{
    Mutex,
    raw::{CriticalSectionRawMutex, RawMutex},
};
use manekey::piv::maintenance::{MaintenanceQueue, Request as MaintenanceRequest, Status, Ticket};
#[cfg(feature = "maintenance-usb")]
pub type UsbHandler<'a> = super::maintenance_usb::UsbHandler<&'a Shared>;

pub const SUBMIT: u8 = 0x50;
pub const STATUS: u8 = 0x51;
pub const CANCEL: u8 = 0x52;

pub struct Shared<M: RawMutex = CriticalSectionRawMutex> {
    queue: Mutex<M, RefCell<MaintenanceQueue>>,
}
impl<M: RawMutex> Shared<M> {
    pub const fn new() -> Self {
        Self {
            queue: Mutex::new(RefCell::new(MaintenanceQueue::new())),
        }
    }
    pub fn take(&self) -> Option<MaintenanceRequest> {
        self.queue.lock(|q| q.borrow_mut().take())
    }
    pub fn is_live(&self, ticket: Ticket) -> bool {
        self.queue.lock(|q| q.borrow().is_live(ticket))
    }
    pub fn is_busy(&self) -> bool {
        self.queue.lock(|q| {
            matches!(
                q.borrow().status(),
                Status::Queued | Status::AwaitingConfirmation
            )
        })
    }
    pub fn complete(&self, ticket: Ticket, status: Status) -> bool {
        self.queue.lock(|q| q.borrow_mut().complete(ticket, status))
    }
    fn cancel(&self) {
        self.queue.lock(|q| q.borrow_mut().cancel());
    }
}
impl<M: RawMutex> Default for Shared<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: RawMutex> ManagementFrontend for &Shared<M> {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        self.queue.lock(|q| q.borrow_mut().enqueue(operation, data))
    }
    fn cancel(&self) {
        Shared::cancel(self);
    }
    fn status(&self, owner: u16) -> Option<Status> {
        if owner != 1 {
            return None;
        }
        Some(self.queue.lock(|q| q.borrow().status()))
    }
}
