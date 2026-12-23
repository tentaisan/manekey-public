
use core::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

use super::IngressArbiter;
use crate::{
    ctaphid::trusted::{TrustedBackend, TrustedResult},
    frontend::apdu::{
        ApduHandler, ApduOutcome, ApduReply, ExternalApduBackend, ExternalOutcome, ExternalReply,
    },
};

impl<H: ApduHandler<()>> ExternalApduBackend for H {
    fn handle_into(&mut self, command: &[u8], out: &mut [u8]) -> ExternalOutcome {
        let result = match self.handle_apdu(&mut (), command) {
            ApduOutcome::Reply(reply) if reply.data.len() <= out.len() => {
                out[..reply.data.len()].copy_from_slice(reply.data);
                ExternalOutcome::Reply(ExternalReply {
                    length: reply.data.len(),
                    status_word: reply.status_word,
                })
            }
            ApduOutcome::Reply(_) => ExternalOutcome::Overflow,
            ApduOutcome::Deferred => ExternalOutcome::Deferred,
            ApduOutcome::Ignored => ExternalOutcome::Ignored,
        };
        if matches!(
            result,
            ExternalOutcome::Reply(_) | ExternalOutcome::Overflow
        ) {
            self.response_consumed(&mut ());
        }
        result
    }
    fn poll_into(&mut self, out: &mut [u8]) -> Option<ExternalReply> {
        let result = self.poll_deferred(&mut ()).map(|reply| {
            if reply.data.len() <= out.len() {
                out[..reply.data.len()].copy_from_slice(reply.data);
                ExternalReply {
                    length: reply.data.len(),
                    status_word: reply.status_word,
                }
            } else {
                ExternalReply {
                    length: usize::MAX,
                    status_word: 0x6581,
                }
            }
        });
        if result.is_some() {
            self.response_consumed(&mut ());
        }
        result
    }
    fn poll_cancel_into(&mut self, _: &mut [u8]) {
        self.poll_cancel(&mut ());
    }
    fn owns_pending_external(&self) -> bool {
        self.owns_pending(&())
    }
    fn disconnect_external(&mut self) {
        self.disconnect(&mut ());
    }
    fn cancel_external(&mut self) {
        self.cancel_exchange(&mut ());
    }
}



pub fn ccid_three_app_router<H, const N: usize>(
    external: H,
) -> crate::frontend::apdu_router::ApduRouter<
    crate::frontend::fido_apdu::FidoApduFrontend,
    ExternalApdu<H, N>,
> {
    ccid_three_app_router_with_external(ExternalApdu::new(external))
}



pub fn ccid_three_app_router_in_place<'d, H, const N: usize>(
    destination: &'d mut core::mem::MaybeUninit<crate::frontend::apdu_router::ApduRouter<crate::frontend::fido_apdu::FidoApduFrontend, ExternalApdu<H, N>>>,
    external: H,
) -> &'d mut crate::frontend::apdu_router::ApduRouter<crate::frontend::fido_apdu::FidoApduFrontend, ExternalApdu<H, N>> {
    const PIV: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];
    const PIV_VERSIONLESS: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0];
    let router = crate::frontend::apdu_router::ApduRouter::init_in_place(
        destination, &[0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1], &[0xd2, 0x76, 0, 1, 0x24, 1],
        |slot| crate::frontend::fido_apdu::FidoApduFrontend::init_ccid_in_place(slot, 0),
        |slot| slot.write(ExternalApdu::new(external)),
    ).expect("fixed CCID application AIDs");
    assert!(router.set_second_aliases(&[PIV, PIV_VERSIONLESS]));
    assert!(router.set_second_aid_prefix());
    router.set_clean_initial_session();
    router
}



pub fn ccid_three_app_router_with_external<H>(
    external: H,
) -> crate::frontend::apdu_router::ApduRouter<crate::frontend::fido_apdu::FidoApduFrontend, H> {
    ccid_fido_card_router(external, ExternalCardApps::PivAndOpenPgp)
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalCardApps {
    Piv,
    OpenPgp,
    PivAndOpenPgp,
}



pub fn ccid_fido_card_router<H>(
    external: H,
    apps: ExternalCardApps,
) -> crate::frontend::apdu_router::ApduRouter<crate::frontend::fido_apdu::FidoApduFrontend, H> {
    const PIV: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];
    const PIV_VERSIONLESS: &[u8] = &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0];
    const OPENPGP: &[u8] = &[0xd2, 0x76, 0, 1, 0x24, 1];
    let second_aid = match apps {
        ExternalCardApps::Piv => PIV,
        ExternalCardApps::OpenPgp | ExternalCardApps::PivAndOpenPgp => OPENPGP,
    };
    let mut router = crate::frontend::apdu_router::ApduRouter::new(
        crate::frontend::fido_apdu::FidoApduFrontend::new_ccid(0),
        &[0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1],
        external,
        second_aid,
    )
    .expect("fixed CCID application AIDs");
    match apps {
        ExternalCardApps::Piv => assert!(router.set_second_aliases(&[PIV_VERSIONLESS])),
        ExternalCardApps::OpenPgp => assert!(router.set_second_aid_prefix()),
        ExternalCardApps::PivAndOpenPgp => {
            assert!(router.set_second_aliases(&[PIV, PIV_VERSIONLESS]));
            assert!(router.set_second_aid_prefix());
        }
    }
    router.with_clean_initial_session()
}


pub struct FidoGate<'a, T> {
    inner: T,
    reserved: &'a AtomicBool,
    fault: Option<&'a AtomicBool>,
}
impl<'a, T> FidoGate<'a, T> {
    pub const fn new(inner: T, reserved: &'a AtomicBool) -> Self {
        Self {
            inner,
            reserved,
            fault: None,
        }
    }

    pub fn init_in_place<'b>(
        destination: &'b mut core::mem::MaybeUninit<Self>,
        reserved: &'a AtomicBool,
        initialize: impl for<'s> FnOnce(&'s mut core::mem::MaybeUninit<T>) -> &'s mut T,
    ) -> &'b mut Self {
        let pointer = destination.as_mut_ptr();
        let inner = unsafe {
            &mut *core::ptr::addr_of_mut!((*pointer).inner).cast::<core::mem::MaybeUninit<T>>()
        };
        let expected = inner.as_mut_ptr();
        assert!(core::ptr::eq(initialize(inner), expected));
        unsafe {
            core::ptr::addr_of_mut!((*pointer).reserved).write(reserved);
            core::ptr::addr_of_mut!((*pointer).fault).write(None);
            destination.assume_init_mut()
        }
    }
    pub const fn with_fault(inner: T, reserved: &'a AtomicBool, fault: &'a AtomicBool) -> Self {
        Self {
            inner,
            reserved,
            fault: Some(fault),
        }
    }
    fn faulted(&self) -> bool {
        self.fault
            .is_some_and(|fault| fault.load(Ordering::Acquire))
    }
}
impl<T: TrustedBackend> TrustedBackend for FidoGate<'_, T> {
    fn submit_is_processing(&self) -> bool {
        self.inner.submit_is_processing()
    }
    fn is_processing(&self) -> bool {
        self.inner.is_processing()
    }
    fn begin_transaction(&mut self) {
        self.inner.begin_transaction();
    }
    fn finish_transaction(&mut self, commit: bool) -> bool {
        self.inner.finish_transaction(commit)
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if self.faulted() || self.reserved.load(Ordering::Acquire) {
            TrustedResult::Busy
        } else {
            self.inner.submit_cbor(request)
        }
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if self.faulted() || self.reserved.load(Ordering::Acquire) {
            TrustedResult::Busy
        } else {
            self.inner.submit_u2f(request)
        }
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        self.inner.poll()
    }
    fn cancel(&mut self) -> bool {
        self.inner.cancel()
    }
    fn is_busy(&self) -> bool {
        self.faulted() || self.inner.is_busy()
    }
}



pub struct ExternalApdu<H, const N: usize> {
    inner: H,
    bound: Option<usize>,
    owns: bool,
    response: [u8; N],
    poisoned: bool,
    deferred_control: Option<Control>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Control {
    Cancel,
    Disconnect,
}
impl<H, const N: usize> ExternalApdu<H, N> {
    pub const fn new(inner: H) -> Self {
        Self {
            inner,
            bound: None,
            owns: false,
            response: [0; N],
            poisoned: false,
            deferred_control: None,
        }
    }
    fn bind(&mut self, reserved: &AtomicBool) -> bool {
        let address = core::ptr::from_ref(reserved) as usize;
        if self.bound.is_some_and(|bound| bound != address) {
            self.poisoned = true;
            self.response.zeroize();
            reserved.store(true, Ordering::Release);
            return false;
        }
        self.bound = Some(address);
        true
    }
    fn update(&mut self, reserved: &AtomicBool)
    where
        H: ExternalApduBackend,
    {
        if self.owns
            && !self.poisoned
            && self.deferred_control.is_none()
            && !self.inner.owns_pending_external()
        {
            reserved.store(false, Ordering::Release);
            self.owns = false;
        }
    }
    fn reserve_control<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<FidoGate<'_, T>>,
        reserved: &AtomicBool,
    ) -> bool {
        if self.poisoned {
            return false;
        }
        if self.owns {
            return true;
        }
        if !arbiter.reserve_external(reserved, false) {
            return false;
        }
        self.owns = true;
        true
    }
    fn control<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<FidoGate<'_, T>>,
        reserved: &AtomicBool,
        control: Control,
    ) where
        H: ExternalApduBackend,
    {
        if self.poisoned {
            return;
        }
        if self.owns && self.deferred_control.is_none() {
            match control {
                Control::Cancel => self.inner.cancel_external(),
                Control::Disconnect => self.inner.disconnect_external(),
            }
            self.update(reserved);
            return;
        }
        self.deferred_control = Some(if self.deferred_control == Some(Control::Disconnect) {
            Control::Disconnect
        } else {
            control
        });
        // Claim an unowned reservation even while FIDO is completing, so a
        // new FIDO request cannot overtake the deferred session reset.
        if !self.owns && !reserved.load(Ordering::Acquire) {
            reserved.store(true, Ordering::Release);
            self.owns = true;
        }
        self.drain_control(arbiter, reserved);
    }
    fn drain_control<T: TrustedBackend>(
        &mut self,
        arbiter: &IngressArbiter<FidoGate<'_, T>>,
        reserved: &AtomicBool,
    ) where
        H: ExternalApduBackend,
    {
        if self.deferred_control.is_none() || self.poisoned || arbiter.is_busy() {
            return;
        }
        if !self.reserve_control(arbiter, reserved) {
            return;
        }
        match self.deferred_control.take().unwrap() {
            Control::Cancel => self.inner.cancel_external(),
            Control::Disconnect => self.inner.disconnect_external(),
        }
        self.update(reserved);
    }
}
impl<T: TrustedBackend, H: ExternalApduBackend, const N: usize>
    ApduHandler<IngressArbiter<FidoGate<'_, T>>> for ExternalApdu<H, N>
{
    fn handle_apdu<'a>(
        &'a mut self,
        arbiter: &mut IngressArbiter<FidoGate<'_, T>>,
        command: &[u8],
    ) -> ApduOutcome<'a> {
        self.response.zeroize();
        let reserved = arbiter.trusted.reserved;
        if !self.bind(reserved)
            || self.poisoned
            || self.deferred_control.is_some()
            || !arbiter.reserve_external(reserved, false)
        {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: if self.poisoned { 0x6581 } else { 0x6985 },
            });
        }
        self.owns = true;
        let (kind, length, status) = match self.inner.handle_into(command, &mut self.response) {
            ExternalOutcome::Reply(reply) if reply.length <= N => {
                (0, reply.length, reply.status_word)
            }
            ExternalOutcome::Reply(_) | ExternalOutcome::Overflow => {
                self.poisoned = true;
                (0, 0, 0x6581)
            }
            ExternalOutcome::Deferred => (1, 0, 0),
            ExternalOutcome::Ignored => (2, 0, 0),
        };
        if kind == 1 && !self.inner.owns_pending_external() {
            self.poisoned = true;
            self.update(reserved);
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6581,
            });
        }
        self.update(reserved);
        match kind {
            1 => ApduOutcome::Deferred,
            2 => ApduOutcome::Ignored,
            _ => ApduOutcome::Reply(ApduReply {
                data: &self.response[..length],
                status_word: status,
            }),
        }
    }
    fn poll_deferred<'a>(
        &'a mut self,
        arbiter: &mut IngressArbiter<FidoGate<'_, T>>,
    ) -> Option<ApduReply<'a>> {
        let reserved = arbiter.trusted.reserved;
        if !self.bind(reserved) {
            return Some(ApduReply {
                data: &[],
                status_word: 0x6581,
            });
        }
        if !self.owns || self.poisoned || self.deferred_control.is_some() {
            return None;
        }
        self.response.zeroize();
        let (length, status) = match self.inner.poll_into(&mut self.response) {
            None => {
                self.update(reserved);
                return None;
            }
            Some(reply) if reply.length <= N => (reply.length, reply.status_word),
            Some(_) => {
                self.poisoned = true;
                (0, 0x6581)
            }
        };
        self.update(reserved);
        Some(ApduReply {
            data: &self.response[..length],
            status_word: status,
        })
    }
    fn poll_cancel(&mut self, arbiter: &mut IngressArbiter<FidoGate<'_, T>>) {
        let reserved = arbiter.trusted.reserved;
        if !self.bind(reserved) {
            return;
        }
        self.drain_control(arbiter, reserved);
        if !self.owns || self.poisoned || self.deferred_control.is_some() {
            return;
        }
        self.inner.poll_cancel_into(&mut self.response);
        self.update(reserved);
    }
    fn response_consumed(&mut self, _: &mut IngressArbiter<FidoGate<'_, T>>) {
        self.response.zeroize();
    }
    fn owns_pending(&self, arbiter: &IngressArbiter<FidoGate<'_, T>>) -> bool {
        let address = core::ptr::from_ref(arbiter.trusted.reserved) as usize;
        self.poisoned
            || self.deferred_control.is_some()
            || self.bound.is_some_and(|bound| bound != address)
            || self.inner.owns_pending_external()
    }
    fn disconnect(&mut self, arbiter: &mut IngressArbiter<FidoGate<'_, T>>) {
        let reserved = arbiter.trusted.reserved;
        if !self.bind(reserved) {
            return;
        }
        self.response.zeroize();
        self.control(arbiter, reserved, Control::Disconnect);
    }
    fn cancel_exchange(&mut self, arbiter: &mut IngressArbiter<FidoGate<'_, T>>) {
        let reserved = arbiter.trusted.reserved;
        if !self.bind(reserved) {
            return;
        }
        self.response.zeroize();
        self.control(arbiter, reserved, Control::Cancel);
    }
}
impl<H, const N: usize> Drop for ExternalApdu<H, N> {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}
