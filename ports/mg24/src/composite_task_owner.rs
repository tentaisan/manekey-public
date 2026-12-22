




use core::sync::atomic::{AtomicBool, Ordering};
use manekey::{
    boundary::{
        apdu_mailbox::{self, ApduContext, FrontendInto, Shared, Worker},
        copied_mailbox::CopiedBackendWorker,
        mailbox::{LocalMailboxTransport, MailboxEndpoint, MailboxError, WorkerMailbox},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedBackend},
    frontend::apdu::ApduHandler,
};

type FidoEndpoint = MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>;
pub type FidoFrontend = MailboxTrustedBackend<
    LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
>;



pub struct Channels<
    const R: usize = { crate::composite_uart::BOUNDARY_APDU_REQUEST_BYTES },
    const S: usize = { crate::composite_uart::BOUNDARY_APDU_RESPONSE_BYTES },
> {
    claimed: AtomicBool,
    reservation: AtomicBool,
    fault: AtomicBool,
    cancellation: AtomicBool,
    fido: FidoEndpoint,
    apdu: Shared<R, S>,
}

pub struct Split<B: TrustedBackend, A, C, const R: usize, const S: usize> {
    pub fido: FidoFrontend,
    pub apdu: FrontendInto<'static, R, S>,
    pub reservation: &'static AtomicBool,
    pub owner: Owner<'static, B, A, C, FidoEndpoint, R, S>,
}

impl<const R: usize, const S: usize> Channels<R, S> {
    pub const fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
            reservation: AtomicBool::new(false),
            fault: AtomicBool::new(false),
            cancellation: AtomicBool::new(false),
            fido: FidoEndpoint::new(),
            apdu: Shared::new(),
        }
    }



    pub fn split<B, A, C>(
        &'static self,
        fido: B,
        apdu: Worker<A, C, R, S>,
        clock: fn() -> u32,
        timeout: u32,
    ) -> Result<Split<B, A, C, R, S>, MailboxError>
    where
        B: TrustedBackend,
        A: ApduHandler<C>,
        C: ApduContext,
    {
        let frontend = FrontendInto::new(&self.apdu, clock, timeout)?;
        self.claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| MailboxError::InvalidState)?;
        let fido_client = MailboxTrustedBackend::new(LocalMailboxTransport::new(&self.fido))
            .with_cancellation_signal(&self.cancellation);
        let fido_owner =
            CopiedBackendWorker::new(fido).with_cancellation_signal(&self.cancellation);
        Ok(Split {
            fido: fido_client,
            apdu: frontend,
            reservation: &self.reservation,
            owner: Owner::new(
                fido_owner,
                &self.fido,
                apdu,
                &self.apdu,
                &self.reservation,
                &self.fault,
                clock,
            ),
        })
    }
}

impl<const R: usize, const S: usize> Default for Channels<R, S> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Owner<'a, B: TrustedBackend, A, C, W: WorkerMailbox, const R: usize, const S: usize> {
    fido: CopiedBackendWorker<B>,
    endpoint: &'a W,
    apdu: Worker<A, C, R, S>,
    shared: &'a Shared<R, S>,
    reservation: &'a AtomicBool,
    fault: &'a AtomicBool,
    clock: fn() -> u32,
}

















































































































































impl<'a, B, A, C, W, const R: usize, const S: usize> Owner<'a, B, A, C, W, R, S>
where
    B: TrustedBackend,
    A: ApduHandler<C>,
    C: ApduContext,
    W: WorkerMailbox,
{




    pub unsafe fn callback_parts(&mut self) -> (unsafe extern "C" fn(*mut core::ffi::c_void) -> u32, *mut core::ffi::c_void) {
        (Self::turn_callback, core::ptr::from_mut(self).cast())
    }

    pub fn new(
        fido: CopiedBackendWorker<B>,
        endpoint: &'a W,
        apdu: Worker<A, C, R, S>,
        shared: &'a Shared<R, S>,
        reservation: &'a AtomicBool,
        fault: &'a AtomicBool,
        clock: fn() -> u32,
    ) -> Self {
        Self {
            fido,
            endpoint,
            apdu,
            shared,
            reservation,
            fault,
            clock,
        }
    }



    pub fn turn(&mut self) -> Result<bool, MailboxError> {
        if self.fault.load(Ordering::Acquire) {
            self.reservation.store(true, Ordering::Release);
            return Err(MailboxError::InvalidState);
        }
        let result = self.turn_inner();
        if result.is_err() {
            self.reservation.store(true, Ordering::Release);
            self.fault.store(true, Ordering::Release);
        }
        result
    }








    pub unsafe extern "C" fn turn_callback(context: *mut core::ffi::c_void) -> u32 {
        if context.is_null() {
            return 1;
        }
        let owner = unsafe { &mut *context.cast::<Self>() };
        u32::from(owner.turn().is_err())
    }

    fn turn_inner(&mut self) -> Result<bool, MailboxError> {
        let fido = self.fido.pump_once(self.endpoint)?;
        if !self.reservation.load(Ordering::Acquire) {
            return Ok(fido);
        }
        self.endpoint.state()?;
        let idle = self.fido.idle_for_external(self.endpoint);
        let apdu = apdu_mailbox::pump_mailbox_when_fido_idle(
            !idle,
            &mut self.apdu,
            self.shared,
            self.clock,
            self.fault,
        )?;
        Ok(fido || apdu)
    }
}
