
use super::*;
use core::sync::atomic::AtomicPtr;
use manekey::{
    boundary::direct_apdu::DirectApdu,
    ctaphid::trusted::{TrustedBackend, TrustedResult},
    frontend::apdu::{ApduHandler, ApduOutcome, ApduReply},
};
use zeroize::{Zeroize, Zeroizing};

type State = DirectApdu<composite::Router, Applications>;
static FIDO: AtomicPtr<RefCell<Box<Fido>>> = AtomicPtr::new(core::ptr::null_mut());
static APPS: AtomicPtr<RefCell<State>> = AtomicPtr::new(core::ptr::null_mut());

fn fido() -> &'static RefCell<Box<Fido>> {
    // Published before the one-time handoff to core0's HID IRQ executor. The
    // thread owns APs, never this FIDO RefCell; AP/native admission uses FIDO_BUSY.
    unsafe {
        FIDO.load(Ordering::Acquire)
            .as_ref()
            .expect("Direct FIDO not initialized")
    }
}
fn apps() -> &'static RefCell<State> {
    unsafe {
        APPS.load(Ordering::Acquire)
            .as_ref()
            .expect("Direct APs not initialized")
    }
}
pub fn initialize(fido: Box<Fido>, apps: Box<Applications>) {
    static F: StaticCell<RefCell<Box<Fido>>> = StaticCell::new();
    static A: StaticCell<RefCell<State>> = StaticCell::new();
    FIDO.store(F.init(RefCell::new(fido)), Ordering::Release);
    let state = State::new(composite::router(), *apps)
        .with_commit_guard(super::usb::direct_io::begin_commit);
    APPS.store(A.init(RefCell::new(state)), Ordering::Release);
}

pub struct Backend {
    response: Zeroizing<[u8; TRUSTED_RESPONSE_MAX]>,
}
fn copied<'a>(result: TrustedResult<'_>, output: &'a mut [u8]) -> TrustedResult<'a> {
    match result {
        TrustedResult::Response(bytes) if bytes.len() <= output.len() => {
            output[..bytes.len()].copy_from_slice(bytes);
            TrustedResult::Response(&output[..bytes.len()])
        }
        TrustedResult::Response(_) | TrustedResult::InvalidRequest => TrustedResult::InvalidRequest,
        TrustedResult::Busy => TrustedResult::Busy,
        TrustedResult::UserPresencePending => TrustedResult::UserPresencePending,
    }
}
impl TrustedBackend for Backend {
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        copied(
            fido().borrow_mut().submit_cbor(request),
            &mut self.response[..],
        )
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        copied(
            fido().borrow_mut().submit_u2f(request),
            &mut self.response[..],
        )
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        fido()
            .borrow_mut()
            .poll()
            .map(|reply| copied(reply, &mut self.response[..]))
    }
    fn cancel(&mut self) -> bool {
        self.response.zeroize();
        fido().borrow_mut().cancel()
    }
    fn is_busy(&self) -> bool {
        fido().borrow().is_busy()
    }
}
pub fn backend() -> Backend {
    Backend {
        response: Zeroizing::new([0; TRUSTED_RESPONSE_MAX]),
    }
}

pub struct Apdu {
    response: Zeroizing<[u8; composite::RESPONSE]>,
}
impl ApduHandler<()> for Apdu {
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        let mut state = apps().borrow_mut();
        let reply = state.poll_deferred(&mut ())?;
        self.response.zeroize();
        if reply.data.len() > self.response.len() {
            return Some(ApduReply {
                data: &[],
                status_word: 0x6581,
            });
        }
        let length = reply.data.len();
        self.response[..length].copy_from_slice(reply.data);
        Some(ApduReply {
            data: &self.response[..length],
            status_word: reply.status_word,
        })
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        apps().borrow_mut().poll_cancel(&mut ());
    }
    fn owns_pending(&self, _: &()) -> bool {
        apps().borrow().owns_pending(&())
    }
    fn handle_apdu<'a>(&'a mut self, _: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        self.response.zeroize();
        let mut state = apps().borrow_mut();
        match state.handle_apdu(&mut (), command) {
            ApduOutcome::Reply(reply) if reply.data.len() <= self.response.len() => {
                let length = reply.data.len();
                self.response[..length].copy_from_slice(reply.data);
                ApduOutcome::Reply(ApduReply {
                    data: &self.response[..length],
                    status_word: reply.status_word,
                })
            }
            ApduOutcome::Reply(_) => ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6581,
            }),
            ApduOutcome::Deferred => ApduOutcome::Deferred,
            ApduOutcome::Ignored => ApduOutcome::Ignored,
        }
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.response.zeroize();
        apps().borrow_mut().disconnect(&mut ());
    }
    fn cancel_exchange(&mut self, context: &mut ()) {
        self.response.zeroize();
        apps().borrow_mut().cancel_exchange(context);
    }
    fn response_consumed(&mut self, _: &mut ()) {
        self.response.zeroize();
        apps().borrow_mut().response_consumed(&mut ());
    }
}
pub fn apdu() -> Apdu {
    Apdu {
        response: Zeroizing::new([0; composite::RESPONSE]),
    }
}
pub fn with_idle_apps(
    run: impl FnOnce(&mut Applications) -> Result<(), ObjectError>,
) -> Result<(), ObjectError> {
    let mut state = apps().try_borrow_mut().map_err(|_| ObjectError::Denied)?;
    state.with_idle_context(run).ok_or(ObjectError::Denied)?
}
