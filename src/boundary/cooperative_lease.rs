
use core::cell::RefCell;
use critical_section::Mutex;

enum State<T> {
    Empty,
    Ready(T),
    Busy,
    Fault,
}
pub struct Slot<T>(Mutex<RefCell<State<T>>>);
impl<T> Slot<T> {
    pub const fn new() -> Self {
        Self(Mutex::new(RefCell::new(State::Empty)))
    }
    pub fn initialize(&self, value: T) -> Result<(), ()> {
        critical_section::with(|cs| {
            let mut state = self.0.borrow(cs).borrow_mut();
            if !matches!(*state, State::Empty) {
                return Err(());
            }
            *state = State::Ready(value);
            Ok(())
        })
    }
    pub fn acquire(&self) -> Result<Lease<'_, T>, ()> {
        critical_section::with(|cs| {
            let mut state = self.0.borrow(cs).borrow_mut();
            if !matches!(*state, State::Ready(_)) {
                return Err(());
            }
            let State::Ready(value) = core::mem::replace(&mut *state, State::Busy) else {
                unreachable!()
            };
            Ok(Lease {
                slot: self,
                value: Some(value),
            })
        })
    }
    pub fn empty(&self) -> Result<bool, ()> {
        critical_section::with(|cs| match &*self.0.borrow(cs).borrow() {
            State::Empty => Ok(true),
            State::Ready(_) => Ok(false),
            State::Busy | State::Fault => Err(()),
        })
    }
}
pub struct Lease<'a, T> {
    slot: &'a Slot<T>,
    value: Option<T>,
}
impl<T> Lease<'_, T> {
    pub fn get(&self) -> &T {
        self.value.as_ref().expect("lease already finished")
    }
    pub fn get_mut(&mut self) -> &mut T {
        self.value.as_mut().expect("lease already finished")
    }
    pub fn finish(mut self) {
        let value = self.value.take().expect("lease already finished");
        critical_section::with(|cs| {
            let mut state = self.slot.0.borrow(cs).borrow_mut();
            if matches!(*state, State::Busy) {
                *state = State::Ready(value);
            } else {
                *state = State::Fault;
            }
        });
    }
    pub fn remove(mut self) -> T {
        let value = self.value.take().expect("lease already finished");
        critical_section::with(|cs| {
            let mut state = self.slot.0.borrow(cs).borrow_mut();
            assert!(matches!(*state, State::Busy));
            *state = State::Empty;
        });
        value
    }
}
impl<T> Drop for Lease<'_, T> {
    fn drop(&mut self) {
        if self.value.is_some() {
            critical_section::with(|cs| *self.slot.0.borrow(cs).borrow_mut() = State::Fault);
        }
    }
}
