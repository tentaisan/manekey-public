
#[cfg(feature = "maintenance-usb")]
pub use super::maintenance_usb::UsbHandler;
use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
};
use embassy_sync::blocking_mutex::{
    Mutex,
    raw::{CriticalSectionRawMutex, RawMutex},
};
use manekey::{
    application::ApplicationId,
    authorization::request_queue::{RequestQueue, Status, Ticket},
};
use zeroize::{Zeroize, Zeroizing};



pub enum Command {
    Initialize {
        bytes: Zeroizing<[u8; 256]>,
        length: usize,
    },
    Reset,
    #[cfg(feature = "composite-batch-maintenance")]
    InitializeComposite {
        piv: Zeroizing<[u8; 48]>,
        openpgp: Zeroizing<[u8; 256]>,
        openpgp_length: usize,
    },
}
pub struct NativeRequest {
    pub owner: ApplicationId,
    pub ticket: Ticket,
    pub command: Command,
}

#[cfg(feature = "composite-batch-maintenance")]
pub fn is_public_fixture(command: &Command) -> bool {
    match command {
        Command::InitializeComposite {
            piv,
            openpgp,
            openpgp_length,
        } => {
            piv[..8] == *b"12345678"
                && piv[8..16] == *b"12345678"
                && piv[16..].iter().all(|byte| *byte == 7)
                && *openpgp_length == 16
                && openpgp[..16]
                    == [
                        6, 8, b'1', b'2', b'3', b'4', b'5', b'6', b'1', b'2', b'3', b'4', b'5',
                        b'6', b'7', b'8',
                    ]
        }
        _ => false,
    }
}
struct State {
    queues: [RequestQueue<Command>; 2],
    sealed: bool,
}
pub struct Shared<M: RawMutex = CriticalSectionRawMutex>(Mutex<M, RefCell<State>>);
fn owner(index: usize) -> ApplicationId {
    if index == 0 {
        ApplicationId::Piv
    } else {
        ApplicationId::OpenPgp
    }
}
fn index(app: ApplicationId) -> Option<usize> {
    match app {
        ApplicationId::Piv => Some(0),
        ApplicationId::OpenPgp => Some(1),
        _ => None,
    }
}
impl<M: RawMutex> Shared<M> {
    pub const fn new() -> Self {
        Self(Mutex::new(RefCell::new(State {
            sealed: false,
            queues: [
                RequestQueue::new(ApplicationId::Piv),
                RequestQueue::new(ApplicationId::OpenPgp),
            ],
        })))
    }


    #[cfg(feature = "composite-batch-maintenance")]
    pub fn enqueue_composite_setup(&self, piv: &[u8; 48], pw1: &[u8], pw3: &[u8]) -> bool {
        if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
            return false;
        }
        let mut openpgp = Zeroizing::new([0u8; 256]);
        openpgp[0] = pw1.len() as u8;
        openpgp[1] = pw3.len() as u8;
        let split = 2 + pw1.len();
        let length = split + pw3.len();
        openpgp[2..split].copy_from_slice(pw1);
        openpgp[split..length].copy_from_slice(pw3);
        let command = Command::InitializeComposite {
            piv: Zeroizing::new(*piv),
            openpgp,
            openpgp_length: length,
        };
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            if state.sealed || state.queues.iter().any(RequestQueue::is_busy) {
                return false;
            }
            state.queues[0].enqueue(command)
        })
    }

    pub fn has_queued(&self) -> bool {
        self.0.lock(|state| {
            state
                .borrow()
                .queues
                .iter()
                .any(|queue| queue.status() == Status::Queued)
        })
    }
    pub fn take(&self) -> Option<NativeRequest> {
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            for (index, queue) in state.queues.iter_mut().enumerate() {
                if let Some(request) = queue.take() {
                    return Some(NativeRequest {
                        owner: owner(index),
                        ticket: request.ticket,
                        command: request.command,
                    });
                }
            }
            None
        })
    }


    pub fn take_mark_active(&self, active: &AtomicBool) -> Option<NativeRequest> {
        self.0.lock(|state| {
            if active.load(Ordering::Acquire) {
                return None;
            }
            let mut state = state.borrow_mut();
            for (index, queue) in state.queues.iter_mut().enumerate() {
                if let Some(request) = queue.take() {
                    active.store(true, Ordering::Release);
                    return Some(NativeRequest {
                        owner: owner(index),
                        ticket: request.ticket,
                        command: request.command,
                    });
                }
            }
            None
        })
    }
    pub fn is_live(&self, owner: ApplicationId, ticket: Ticket) -> bool {
        index(owner).is_some_and(|index| {
            self.0
                .lock(|state| state.borrow().queues[index].is_live(ticket))
        })
    }
    pub fn complete(&self, owner: ApplicationId, ticket: Ticket, status: Status) -> bool {
        index(owner).is_some_and(|index| {
            self.0
                .lock(|state| state.borrow_mut().queues[index].complete(ticket, status))
        })
    }


    pub fn seal_after_success(&self, owner: ApplicationId, ticket: Ticket) -> bool {
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            state.sealed = true;
            let completed = index(owner)
                .is_some_and(|index| state.queues[index].complete(ticket, Status::Success));
            if !completed {
                for queue in &mut state.queues {
                    queue.cancel();
                }
            }
            completed
        })
    }

    pub fn commit_if_live<T>(
        &self,
        owner: ApplicationId,
        ticket: Ticket,
        commit: impl FnOnce() -> T,
    ) -> Option<T> {
        let index = index(owner)?;
        if !self
            .0
            .lock(|state| state.borrow_mut().queues[index].begin_commit(ticket))
        {
            return None;
        }
        let result = commit();
        assert!(
            self.0
                .lock(|state| state.borrow_mut().queues[index].end_commit(ticket))
        );
        Some(result)
    }
    pub fn is_busy(&self) -> bool {
        self.0
            .lock(|state| state.borrow().queues.iter().any(RequestQueue::is_busy))
    }


    #[cfg(feature = "composite-batch-maintenance")]
    pub fn composite_setup_status(&self) -> (Status, bool) {
        let (status, busy, _) = self.composite_setup_observation();
        (status, busy)
    }
    #[cfg(feature = "composite-batch-maintenance")]
    pub fn composite_setup_observation(&self) -> (Status, bool, Option<Ticket>) {
        self.0.lock(|state| {
            let state = state.borrow();
            let busy = state.queues.iter().any(RequestQueue::is_busy);
            let ticket = if busy {
                None
            } else {
                state.queues[0].successful_ticket()
            };
            (state.queues[0].status(), busy, ticket)
        })
    }
    pub fn cancel(&self) {
        self.0.lock(|state| {
            for queue in &mut state.borrow_mut().queues {
                queue.cancel();
            }
        });
    }

    pub fn exchange(&self, input: &[u8], output: &mut [u8; 2]) -> bool {
        output.zeroize();
        let frontend = self;
        let value = match input {
            [0, low, high, data @ ..] => {
                u8::from(self.enqueue(u16::from_le_bytes([*low, *high]), data))
            }
            [1] => {
                self.cancel();
                1
            }
            [2, owner] => {
                let Some(status) = ManagementFrontend::status(&frontend, u16::from(*owner)) else {
                    return false;
                };
                output[1] = status as u8;
                1
            }
            [3] => {
                output[1] = u8::from(self.is_busy());
                1
            }
            _ => return false,
        };
        output[0] = value;
        true
    }
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        #[cfg(feature = "composite-batch-maintenance")]
        if operation == 0x0301 {
            if data.len() < 50 {
                return false;
            }
            let pw1_len = usize::from(data[48]);
            let pw3_len = usize::from(data[49]);
            if !(6..=127).contains(&pw1_len)
                || !(8..=127).contains(&pw3_len)
                || 50 + pw1_len + pw3_len != data.len()
            {
                return false;
            }
            let piv: &[u8; 48] = data[..48].try_into().unwrap();
            return self.enqueue_composite_setup(
                piv,
                &data[50..50 + pw1_len],
                &data[50 + pw1_len..],
            );
        }
        let (index, reset) = match operation {
            0x0101 => (0, false),
            0x0102 => (0, true),
            0x0201 => (1, false),
            0x0202 => (1, true),
            _ => return false,
        };
        let command = if reset {
            if !data.is_empty() {
                return false;
            }
            Command::Reset
        } else {
            if (index == 0 && data.len() != 48) || data.len() > 256 {
                return false;
            }
            if index == 1
                && (data.len() < 2
                    || !(6..=127).contains(&data[0])
                    || !(8..=127).contains(&data[1])
                    || usize::from(data[0]) + usize::from(data[1]) + 2 != data.len())
            {
                return false;
            }
            let mut bytes = Zeroizing::new([0; 256]);
            bytes[..data.len()].copy_from_slice(data);
            Command::Initialize {
                bytes,
                length: data.len(),
            }
        };
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            if state.sealed || state.queues.iter().any(RequestQueue::is_busy) {
                return false;
            }
            state.queues[index].enqueue(command)
        })
    }
}
impl<M: RawMutex> Default for Shared<M> {
    fn default() -> Self {
        Self::new()
    }
}


pub trait ManagementFrontend {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool;
    fn cancel(&self);
    fn status(&self, owner: u16) -> Option<Status>;
}


pub trait ManagementTransport {
    fn exchange(&self, input: &[u8]) -> Option<[u8; 2]>;
}


pub struct RemoteManagement<T> {
    transport: T,
    cancel_pending: core::cell::Cell<bool>,
}
impl<T: ManagementTransport> RemoteManagement<T> {
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            cancel_pending: core::cell::Cell::new(false),
        }
    }
    pub fn call(&self, input: &[u8]) -> Option<[u8; 2]> {
        if self.cancel_pending.get() {
            if self.transport.exchange(&[1]) != Some([1, 0]) {
                return None;
            }
            self.cancel_pending.set(false);
        }
        self.transport.exchange(input)
    }
}
impl<T: ManagementTransport> ManagementFrontend for &RemoteManagement<T> {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        if data.len() > 256 {
            return false;
        }
        let mut request = Zeroizing::new([0; 259]);
        request[1..3].copy_from_slice(&operation.to_le_bytes());
        request[3..3 + data.len()].copy_from_slice(data);
        self.call(&request[..3 + data.len()]) == Some([1, 0])
    }
    fn cancel(&self) {
        self.cancel_pending.set(true);
        if self.transport.exchange(&[1]) == Some([1, 0]) {
            self.cancel_pending.set(false);
        }
    }
    fn status(&self, owner: u16) -> Option<Status> {
        let reply = self.call(&[2, u8::try_from(owner).ok()?])?;
        if reply[0] != 1 {
            return None;
        }
        Some(match reply[1] {
            0 => Status::Idle,
            1 => Status::Queued,
            2 => Status::AwaitingConfirmation,
            3 => Status::Success,
            4 => Status::Denied,
            5 => Status::Failed,
            _ => return None,
        })
    }
}

impl<M: RawMutex> ManagementFrontend for &Shared<M> {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        Shared::enqueue(self, operation, data)
    }
    fn cancel(&self) {
        Shared::cancel(self);
    }
    fn status(&self, owner: u16) -> Option<Status> {
        let index = match owner {
            1 => 0,
            2 => 1,
            _ => return None,
        };
        Some(self.0.lock(|state| state.borrow().queues[index].status()))
    }
}
