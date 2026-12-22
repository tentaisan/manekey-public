
use alloc::boxed::Box;
use manekey::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};

pub struct BoxedHandler<A>(pub A);

impl<A: ApduHandler<P>, P> ApduHandler<Box<P>> for BoxedHandler<A> {
    fn handle_apdu<'a>(&'a mut self, backend: &mut Box<P>, command: &[u8]) -> ApduOutcome<'a> {
        self.0.handle_apdu(backend.as_mut(), command)
    }
    fn poll_deferred<'a>(&'a mut self, backend: &mut Box<P>) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(backend.as_mut())
    }
    fn response_consumed(&mut self, backend: &mut Box<P>) {
        self.0.response_consumed(backend.as_mut());
    }
    fn poll_cancel(&mut self, backend: &mut Box<P>) {
        self.0.poll_cancel(backend.as_mut());
    }
    fn owns_pending(&self, backend: &Box<P>) -> bool {
        self.0.owns_pending(backend.as_ref())
    }
    fn disconnect(&mut self, backend: &mut Box<P>) {
        self.0.disconnect(backend.as_mut());
    }
    fn cancel_exchange(&mut self, backend: &mut Box<P>) {
        self.0.cancel_exchange(backend.as_mut());
    }
}
