// Modified by ManeKey for product packaging. See the port NOTICE.
use core::cell::RefCell;
use core::mem;
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use embassy_sync::blocking_mutex::raw::{CriticalSectionRawMutex, ThreadModeRawMutex};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::signal::Signal;

use crate::util::OnDrop;


pub struct Portal<T> {



    state: Mutex<ThreadModeRawMutex, RefCell<State<T>>>,
}

struct State<T>(Option<NonNull<dyn FnMut(T, &mut State<T>)>>);

unsafe impl<T> Send for Portal<T> {}

unsafe impl<T> Sync for Portal<T> {}

impl<T> Portal<T> {
    const INIT: Self = Portal {
        state: Mutex::new(RefCell::new(State(None))),
    };
    pub const fn new() -> Self {
        Self::INIT
    }









    pub fn call(&self, val: T) -> bool {
        self.state.lock(|state| {
            let mut state = state.borrow_mut();
            if let Some(ptr) = state.0 {

                unsafe { (*ptr.as_ptr())(val, &mut *state) };
                true
            } else {
                false
            }
        })
    }



















    pub async fn wait_once<'a, R, F>(&'a self, mut func: F) -> R
    where
        F: FnMut(T) -> R + 'a,
    {
        let signal = Signal::<CriticalSectionRawMutex, _>::new();
        let mut result: MaybeUninit<R> = MaybeUninit::uninit();

        let mut call_func = |val: T, state: &mut State<T>| unsafe {
            result.as_mut_ptr().write(func(val));

            signal.signal(());

            *state = State(None)

        };



        let _bomb = OnDrop::new(|| {
            self.state.lock(|state| *(state.borrow_mut()) = State(None));
        });

        self.set_function_pointer(&mut call_func);

        signal.wait().await;

        unsafe { result.assume_init() }
    }





















    #[allow(unused)]
    pub async fn wait_many<'a, R, F>(&'a self, mut func: F) -> R
    where
        F: FnMut(T) -> Option<R> + 'a,
    {
        let signal = Signal::<CriticalSectionRawMutex, _>::new();
        let mut result: MaybeUninit<R> = MaybeUninit::uninit();
        let mut call_func = |val: T, state: &mut State<T>| {
            let func_ptr = match *state {
                State(Some((p))) => p,
                _ => unreachable!(),
            };

            if let Some(res) = func(val) {
                unsafe {
                    result.as_mut_ptr().write(res);
                }
                signal.signal(());
                *state = State(None)
            }

        };



        let _bomb = OnDrop::new(|| {
            self.state.lock(|mut state| *(state.borrow_mut()) = State(None));
        });

        self.set_function_pointer(&mut call_func);

        signal.wait().await;

        unsafe { result.assume_init() }
    }







    fn set_function_pointer(&self, func_ptr: *mut (dyn FnMut(T, &mut State<T>) + '_)) {

        let func_ptr: *mut dyn FnMut(T, &mut State<T>) = unsafe { mem::transmute(func_ptr) };

        self.state.lock(|state| {
            let mut state = state.borrow_mut();
            match *state {
                State(None) => {}
                _ => panic!("Multiple tasks waiting on same portal"),
            }
            *state = State(NonNull::new(func_ptr));
        });
    }
}
