
use crate::{
    radio_pause::{Control, Error, Pause},
    storage_epoch::Gate,
};
use core::{
    cell::{Cell, RefCell},
    ffi::c_void,
};

pub type Operation = unsafe extern "C" fn(*mut c_void) -> u32;
pub type Callback = unsafe extern "C" fn(*mut c_void, Operation, *mut c_void) -> u32;
const INVALID_STATE: u32 = 2;

pub struct Executor<'a, C: Control, T, F> {
    gate: &'a Gate<T>,
    pause: RefCell<&'a mut Pause<C>>,
    completion: RefCell<F>,
    budget: u32,
    active: Cell<bool>,
    error: Cell<Option<Error>>,
}








































































































struct Active<'a>(&'a Cell<bool>);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
impl<'a, C: Control, T: Fn() -> u32, F: FnMut() -> bool> Executor<'a, C, T, F> {





    pub unsafe fn new(
        gate: &'a Gate<T>,
        pause: &'a mut Pause<C>,
        budget: u32,
        completion: F,
    ) -> Self {
        Self {
            gate,
            pause: RefCell::new(pause),
            completion: RefCell::new(completion),
            budget,
            active: Cell::new(false),
            error: Cell::new(None),
        }
    }
    pub fn error(&self) -> Option<Error> {
        self.error.get()
    }







    pub unsafe fn with_callback<R>(&self, call: impl FnOnce(Callback, *mut c_void) -> R) -> R {
        call(Self::callback, core::ptr::from_ref(self).cast_mut().cast())
    }






    pub unsafe fn run<R>(&self, operation: impl FnOnce() -> R) -> Result<R, Error> {
        if let Some(error) = self.error.get() {
            return Err(error);
        }
        if self.active.replace(true) {
            self.error.set(Some(Error::State));
            return Err(Error::State);
        }
        let _active = Active(&self.active);
        let mut pause = self.pause.borrow_mut();
        let mut completion = self.completion.borrow_mut();
        let result = unsafe {
            self.gate
                .run(&mut pause, self.budget, operation, &mut *completion)
        };
        match result {
            Ok(value) if self.error.get().is_none() => Ok(value),
            Ok(value) => {
                core::mem::forget(value);
                Err(self.error.get().unwrap())
            }
            Err(error) => {
                self.error.set(Some(error));
                Err(error)
            }
        }
    }
    unsafe extern "C" fn callback(
        context: *mut c_void,
        operation: Operation,
        argument: *mut c_void,
    ) -> u32 {
        if context.is_null() {
            return INVALID_STATE;
        }


        let owner = unsafe { &*context.cast::<Self>() };
        let result = unsafe { owner.run(|| operation(argument)) };
        match result {
            Ok(status) => {
                if status != 0 {
                    owner.error.set(Some(Error::Stack(status)));
                }
                status
            }
            Err(_) => INVALID_STATE,
        }
    }
}
