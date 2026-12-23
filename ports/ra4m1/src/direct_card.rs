
use core::cell::RefCell;
use manekey::frontend::apdu::{ExternalApduBackend, ExternalOutcome, ExternalReply};

pub struct Frontend<T: 'static>(pub &'static RefCell<T>);

impl<T: ExternalApduBackend + 'static> ExternalApduBackend for Frontend<T> {
    fn handle_into(&mut self, command: &[u8], out: &mut [u8]) -> ExternalOutcome {
        self.0.borrow_mut().handle_into(command, out)
    }

    fn poll_into(&mut self, out: &mut [u8]) -> Option<ExternalReply> {
        self.0.borrow_mut().poll_into(out)
    }

    fn poll_cancel_into(&mut self, out: &mut [u8]) {
        self.0.borrow_mut().poll_cancel_into(out);
    }

    fn owns_pending_external(&self) -> bool {
        self.0.borrow().owns_pending_external()
    }

    fn disconnect_external(&mut self) {
        self.0.borrow_mut().disconnect_external();
    }

    fn cancel_external(&mut self) {
        self.0.borrow_mut().cancel_external();
    }
}
