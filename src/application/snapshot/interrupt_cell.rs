



extern crate alloc;
use alloc::vec::Vec;
use core::{
    cell::RefCell,
    ops::{Deref, DerefMut},
};

struct Slot<T> {
    value: Option<Vec<T>>,
    deferred: u8,
}

pub(super) struct InterruptCell<T> {
    slot: critical_section::Mutex<RefCell<Slot<T>>>,
    cleanup: fn(&mut T, u8),
}

impl<T> InterruptCell<T> {
    pub fn try_new(value: T, cleanup: fn(&mut T, u8)) -> Result<Self, ()> {
        let mut values = Vec::new();
        values.try_reserve_exact(1).map_err(|_| ())?;
        values.push(value);
        Ok(Self {
            slot: critical_section::Mutex::new(RefCell::new(Slot {
                value: Some(values),
                deferred: 0,
            })),
            cleanup,
        })
    }

    pub fn try_borrow(&self) -> Result<Guard<'_, T>, ()> {
        self.try_borrow_mut()
    }

    pub fn try_borrow_mut(&self) -> Result<Guard<'_, T>, ()> {
        let value = critical_section::with(|cs| self.slot.borrow(cs).borrow_mut().value.take());
        value
            .map(|value| Guard {
                cell: self,
                value: Some(value),
            })
            .ok_or(())
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self
            .slot
            .get_mut()
            .get_mut()
            .value
            .as_mut()
            .expect("exclusive snapshot access")[0]
    }

    pub fn defer(&self, flags: u8) {
        critical_section::with(|cs| self.slot.borrow(cs).borrow_mut().deferred |= flags);
        // If the previous owner already returned, take and drop a guard to drain.
        // Otherwise that owner will drain before making the state available.
        drop(self.try_borrow_mut());
    }
}

pub(super) struct Guard<'a, T> {
    cell: &'a InterruptCell<T>,
    value: Option<Vec<T>>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value.as_ref().expect("live snapshot guard")[0]
    }
}
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value.as_mut().expect("live snapshot guard")[0]
    }
}
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        let mut value = self.value.take().expect("live snapshot guard");
        loop {
            let deferred = critical_section::with(|cs| {
                let mut slot = self.cell.slot.borrow(cs).borrow_mut();
                assert!(slot.value.is_none());
                if slot.deferred == 0 {
                    slot.value = Some(core::mem::take(&mut value));
                    None
                } else {
                    Some(core::mem::take(&mut slot.deferred))
                }
            });
            let Some(deferred) = deferred else { break };
            (self.cell.cleanup)(&mut value[0], deferred);
        }
    }
}
