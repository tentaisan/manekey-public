
extern crate alloc;

use alloc::boxed::Box;
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PumpError {
    NotRegistered,
    Reentrant,
    Completed,
}

pub struct BleEventPump {
    future: RefCell<Pin<Box<dyn Future<Output = ()> + 'static>>>,
    waker: RefCell<Option<Waker>>,
    finished: Cell<bool>,
}

impl BleEventPump {
    pub fn new(future: Pin<Box<dyn Future<Output = ()> + 'static>>) -> Self {
        Self {
            future: RefCell::new(future),
            waker: RefCell::new(None),
            finished: Cell::new(false),
        }
    }

    pub fn poll_outer(&self, cx: &mut Context<'_>) -> Result<(), PumpError> {
        if self.finished.get() {
            return Err(PumpError::Completed);
        }
        let mut future = self
            .future
            .try_borrow_mut()
            .map_err(|_| PumpError::Reentrant)?;
        *self
            .waker
            .try_borrow_mut()
            .map_err(|_| PumpError::Reentrant)? = Some(cx.waker().clone());
        self.poll_future(&mut future, cx)
    }



    pub fn prime_before_executor(&self) -> Result<(), PumpError> {
        self.poll_outer(&mut Context::from_waker(Waker::noop()))
    }

    pub fn poll_inline(&self) -> Result<(), PumpError> {
        if self.finished.get() {
            return Err(PumpError::Completed);
        }
        let waker = self
            .waker
            .try_borrow()
            .map_err(|_| PumpError::Reentrant)?
            .clone()
            .ok_or(PumpError::NotRegistered)?;
        self.poll_with(&mut Context::from_waker(&waker))
    }

    fn poll_with(&self, cx: &mut Context<'_>) -> Result<(), PumpError> {
        let mut future = self
            .future
            .try_borrow_mut()
            .map_err(|_| PumpError::Reentrant)?;
        self.poll_future(&mut future, cx)
    }

    fn poll_future(
        &self,
        future: &mut Pin<Box<dyn Future<Output = ()> + 'static>>,
        cx: &mut Context<'_>,
    ) -> Result<(), PumpError> {
        match future.as_mut().poll(cx) {
            Poll::Pending => Ok(()),
            Poll::Ready(()) => {
                self.finished.set(true);
                Err(PumpError::Completed)
            }
        }
    }
}
