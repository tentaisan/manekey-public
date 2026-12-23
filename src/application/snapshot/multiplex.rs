









#[cfg(not(feature = "object-snapshot-interrupt-experimental"))]
use core::cell::RefCell;
#[cfg(feature = "object-snapshot-interrupt-experimental")]
#[path = "interrupt_cell.rs"]
mod interrupt_cell;
#[cfg(feature = "object-snapshot-interrupt-experimental")]
use interrupt_cell::InterruptCell as RefCell;
use zeroize::{Zeroize, Zeroizing};

use super::SnapshotStorage;
use crate::application::ObjectError;
#[cfg(feature = "object-snapshot-heap")]
extern crate alloc;

const MAGIC: &[u8; 8] = b"MKMUX002";
const HEADER: usize = 20;
const ABSENT: u32 = u32::MAX;

#[derive(Clone, Copy)]
pub enum Slot {
    Piv,
    OpenPgp,
    ManagedKeys,
}

impl Slot {
    fn index(self) -> usize {
        match self {
            Self::Piv => 0,
            Self::OpenPgp => 1,
            Self::ManagedKeys => 2,
        }
    }
}

struct State<S, const N: usize> {
    storage: S,
    #[cfg(not(feature = "object-snapshot-heap"))]
    image: Zeroizing<[u8; N]>,
    #[cfg(feature = "object-snapshot-heap")]
    image: Zeroizing<alloc::vec::Vec<u8>>,
    lengths: [Option<usize>; 3],
    claimed: [bool; 3],
    prepared: Option<usize>,
    poisoned: bool,
    batching: bool,
    batch_dirty: bool,
}




pub struct Multiplex<S, const N: usize>(RefCell<State<S, N>>);

#[cfg(feature = "object-snapshot-interrupt-experimental")]
fn apply_deferred<S: SnapshotStorage, const N: usize>(state: &mut State<S, N>, flags: u8) {
    for index in 0..3 {
        let cancelled = flags & (1 << index) != 0;
        let released = flags & (1 << (index + 3)) != 0;
        if (cancelled || released) && state.prepared == Some(index) {
            if !state.batching {
                state.storage.cancel_publish();
            }
            state.prepared = None;
        }
        if released {
            state.claimed[index] = false;
        }
    }
}

impl<S: SnapshotStorage, const N: usize> Multiplex<S, N> {
    pub fn open(mut storage: S) -> Result<Self, ObjectError> {
        if N < HEADER || N > u32::MAX as usize {
            return Err(ObjectError::Full);
        }
        #[cfg(not(feature = "object-snapshot-heap"))]
        let mut image = Zeroizing::new([0; N]);
        #[cfg(feature = "object-snapshot-heap")]
        let mut image = super::allocate_payload(
            storage
                .prepare_load_size_hint()
                .unwrap_or(N)
                .clamp(HEADER, N),
        )?;
        let (lengths, _loaded_size) = match storage.load(&mut image[..])? {
            None => ([None, None, None], 0),
            Some(size) => {
                if size < HEADER || size > N || size > image.len() || &image[..8] != MAGIC {
                    return Err(ObjectError::Corrupt);
                }
                let mut lengths = [None; 3];
                let mut end = HEADER;
                for (i, value) in lengths.iter_mut().enumerate() {
                    let offset = 8 + i * 4;
                    let length = u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap());
                    if length != ABSENT {
                        let length = length as usize;
                        end = end.checked_add(length).ok_or(ObjectError::Corrupt)?;
                        *value = Some(length);
                    }
                }
                if end != size {
                    return Err(ObjectError::Corrupt);
                }
                (lengths, size)
            }
        };
        #[cfg(feature = "object-snapshot-heap")]
        super::compact_payload(&mut image, _loaded_size)?;
        let state: State<S, N> = State {
            storage,
            image,
            lengths,
            claimed: [false; 3],
            prepared: None,
            poisoned: false,
            batching: false,
            batch_dirty: false,
        };
        #[cfg(not(feature = "object-snapshot-interrupt-experimental"))]
        let cell = RefCell::new(state);
        #[cfg(feature = "object-snapshot-interrupt-experimental")]
        let cell =
            RefCell::try_new(state, apply_deferred::<S, N>).map_err(|_| ObjectError::Full)?;
        Ok(Self(cell))
    }




    pub fn begin_batch(&mut self) -> Result<Batch<'_, S, N>, ObjectError> {
        let state = self.0.get_mut();
        if state.poisoned || state.batching || state.claimed.iter().any(|claimed| *claimed) {
            return Err(ObjectError::Denied);
        }
        state.batching = true;
        state.batch_dirty = false;
        Ok(Batch {
            manager: self,
            completed: false,
        })
    }

    pub fn client(&self, slot: Slot) -> Result<Client<'_, S, N>, ObjectError> {
        let index = slot.index();
        let mut state = self.0.try_borrow_mut().map_err(|_| ObjectError::Io)?;
        if state.poisoned
            || state.claimed[index]
            || state.prepared.is_some_and(|owner| owner != index)
        {
            return Err(ObjectError::Denied);
        }
        state.claimed[index] = true;
        Ok(Client {
            manager: self,
            index,
        })
    }
}


pub struct Batch<'a, S, const N: usize> {
    manager: &'a mut Multiplex<S, N>,
    completed: bool,
}
impl<S: SnapshotStorage, const N: usize> Batch<'_, S, N> {
    pub fn client(&self, slot: Slot) -> Result<Client<'_, S, N>, ObjectError> {
        self.manager.client(slot)
    }

    pub fn commit(mut self) -> Result<(), ObjectError> {
        let state = self.manager.0.get_mut();
        if state.poisoned || !state.batching || state.claimed.iter().any(|claimed| *claimed) {
            return Err(ObjectError::Denied);
        }
        if !state.batch_dirty {
            state.batching = false;
            self.completed = true;
            return Ok(());
        }
        state.poisoned = true;
        let total = state
            .lengths
            .iter()
            .try_fold(HEADER, |n, length| n.checked_add(length.unwrap_or(0)))
            .filter(|total| *total <= N)
            .ok_or(ObjectError::Corrupt)?;
        let State { storage, image, .. } = state;
        storage.publish(&image[..total])?;
        state.batching = false;
        state.batch_dirty = false;
        state.poisoned = false;
        self.completed = true;
        Ok(())
    }
}
impl<S, const N: usize> Drop for Batch<'_, S, N> {
    fn drop(&mut self) {
        if !self.completed {
            let state = self.manager.0.get_mut();
            state.poisoned = true;
            state.batching = false;
            state.batch_dirty = false;
            state.image.zeroize();
        }
    }
}

pub struct Client<'a, S: SnapshotStorage, const N: usize> {
    manager: &'a Multiplex<S, N>,
    index: usize,
}

impl<S: SnapshotStorage, const N: usize> Drop for Client<'_, S, N> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.manager.0.try_borrow_mut() {
            if state.prepared == Some(self.index) {
                if !state.batching {
                    state.storage.cancel_publish();
                }
                state.prepared = None;
            }
            state.claimed[self.index] = false;
        } else {
            #[cfg(feature = "object-snapshot-interrupt-experimental")]
            self.manager.0.defer(1 << (self.index + 3));
        }
    }
}

impl<S: SnapshotStorage, const N: usize> SnapshotStorage for Client<'_, S, N> {
    fn prepare_publish(&mut self) -> Result<(), ObjectError> {
        let mut state = self
            .manager
            .0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?;
        if state.poisoned || state.prepared.is_some() {
            return Err(ObjectError::Denied);
        }
        if !state.batching {
            state.storage.prepare_publish()?;
        }
        state.prepared = Some(self.index);
        Ok(())
    }
    fn cancel_publish(&mut self) {
        if let Ok(mut state) = self.manager.0.try_borrow_mut() {
            if state.prepared == Some(self.index) {
                if !state.batching {
                    state.storage.cancel_publish();
                }
                state.prepared = None;
            }
        } else {
            #[cfg(feature = "object-snapshot-interrupt-experimental")]
            self.manager.0.defer(1 << self.index);
        }
    }
    #[cfg(feature = "object-snapshot-heap")]
    fn load_size_hint(&self) -> Option<usize> {
        let state = self.manager.0.try_borrow().ok()?;
        if state.poisoned || state.prepared.is_some_and(|owner| owner != self.index) {
            return None;
        }
        Some(state.lengths[self.index].unwrap_or(0))
    }

    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        output.fill(0);
        let state = self.manager.0.try_borrow().map_err(|_| ObjectError::Io)?;
        if state.poisoned || state.prepared.is_some_and(|owner| owner != self.index) {
            return Err(ObjectError::Io);
        }
        let Some(length) = state.lengths[self.index] else {
            return Ok(None);
        };
        if length > output.len() {
            return Err(ObjectError::Full);
        }
        let offset = HEADER + state.lengths[..self.index].iter().flatten().sum::<usize>();
        output[..length].copy_from_slice(&state.image[offset..offset + length]);
        Ok(Some(length))
    }

    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        let mut state = self
            .manager
            .0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?;
        if state.poisoned {
            return Err(ObjectError::Io);
        }
        if state.prepared.is_some_and(|owner| owner != self.index) {
            return Err(ObjectError::Denied);
        }
        if state.prepared.is_none() {
            if !state.batching {
                state.storage.prepare_publish()?;
            }
            state.prepared = Some(self.index);
        }
        let result = (|| {
            let mut lengths = state.lengths;
            lengths[self.index] = Some(snapshot.len());
            let total = lengths
                .iter()
                .try_fold(HEADER, |n, len| n.checked_add(len.unwrap_or(0)))
                .filter(|total| *total <= N)
                .ok_or(ObjectError::Full)?;
            #[cfg(not(feature = "object-snapshot-heap"))]
            let mut next = Zeroizing::new([0; N]);
            #[cfg(feature = "object-snapshot-heap")]
            let mut next = super::allocate_payload(total)?;
            next[..8].copy_from_slice(MAGIC);
            let mut at = HEADER;
            for (i, len) in lengths.iter().enumerate() {
                let len32 = match len {
                    Some(len) => u32::try_from(*len).map_err(|_| ObjectError::Full)?,
                    None => ABSENT,
                };
                next[8 + i * 4..12 + i * 4].copy_from_slice(&len32.to_le_bytes());
                if let Some(len) = len {
                    if i == self.index {
                        next[at..at + len].copy_from_slice(snapshot);
                    } else {
                        let previous = HEADER + state.lengths[..i].iter().flatten().sum::<usize>();
                        next[at..at + len].copy_from_slice(&state.image[previous..previous + len]);
                    }
                    at += len;
                }
            }
            if state.batching {
                state.image = next;
                state.lengths = lengths;
                state.batch_dirty = true;
                return Ok(());
            }
            // An error can occur after commit. Require reopen instead of guessing.
            state.poisoned = true;
            #[cfg(feature = "object-snapshot-heap")]
            {
                // The new image is complete; on failure this manager stays closed.
                // Release the old plaintext before the provider allocates its work buffers.
                state.image = Zeroizing::new(alloc::vec::Vec::new());
            }
            state.storage.publish(&next[..total])?;
            state.image = next;
            state.lengths = lengths;
            state.poisoned = false;
            Ok(())
        })();
        if !state.batching {
            state.storage.cancel_publish();
        }
        state.prepared = None;
        result
    }
}
