

use manekey::{
    boundary::host_apdu_worker::HostApduWorker,
    ctaphid::trusted::{TRUSTED_RESPONSE_MAX, TrustedBackend},
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply, parse_apdu},
        apdu_router::ApduRouter,
        fido_apdu::FidoApduFrontend,
        ingress::IngressArbiter,
    },
    piv::{Interface, PivApplication},
};
use std::time::Duration;

pub const FIDO_AID: &[u8] = &[0xa0, 0, 0, 6, 0x47, 0x2f, 0, 1];
pub const COMPOSITE_CAPACITY: usize = 16 * 1024 + 32;


pub struct CompositeContext<T: TrustedBackend, const R: usize, const S: usize> {
    fido: IngressArbiter<T>,
    piv: HostApduWorker<R, S>,
}

impl<T: TrustedBackend, const R: usize, const S: usize> CompositeContext<T, R, S> {
    pub fn new(fido: T, piv: HostApduWorker<R, S>) -> Self {
        Self {
            fido: IngressArbiter::new(fido),
            piv,
        }
    }
    pub fn fido(&self) -> &IngressArbiter<T> {
        &self.fido
    }
    pub fn piv(&self) -> &HostApduWorker<R, S> {
        &self.piv
    }
}

struct Fido {
    frontend: FidoApduFrontend,
    bytes: [u8; TRUSTED_RESPONSE_MAX],
    finishing: Option<(usize, u16)>,
    discard: bool,
}

impl<T: TrustedBackend, const R: usize, const S: usize> ApduHandler<CompositeContext<T, R, S>>
    for Fido
{
    fn handle_apdu<'a>(
        &'a mut self,
        c: &mut CompositeContext<T, R, S>,
        bytes: &[u8],
    ) -> ApduOutcome<'a> {
        if self.finishing.is_some() {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        match ApduHandler::handle_apdu(&mut self.frontend, &mut c.fido, bytes) {
            ApduOutcome::Reply(reply) => {
                zeroize::Zeroize::zeroize(&mut self.bytes);
                let length = reply.data.len();
                let status_word = reply.status_word;
                self.bytes[..length].copy_from_slice(reply.data);
                // HostWorker acknowledges before its transaction finishes. Hold the
                // final reply and frontend ownership until that worker is quiescent.
                if status_word != 0x9100 && !self.frontend.owns_pending(&c.fido) && c.fido.is_busy()
                {
                    self.finishing = Some((length, status_word));
                    self.discard = false;
                    ApduOutcome::Deferred
                } else {
                    ApduOutcome::Reply(ApduReply {
                        data: &self.bytes[..length],
                        status_word,
                    })
                }
            }
            ApduOutcome::Deferred => ApduOutcome::Deferred,
            ApduOutcome::Ignored => ApduOutcome::Ignored,
        }
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut CompositeContext<T, R, S>) -> Option<ApduReply<'a>> {
        if let Some((length, status_word)) = self.finishing {
            if c.fido.is_busy() {
                return None;
            }
            self.finishing = None;
            return (!self.discard).then_some(ApduReply {
                data: &self.bytes[..length],
                status_word,
            });
        }
        let reply = ApduHandler::poll_deferred(&mut self.frontend, &mut c.fido)?;
        zeroize::Zeroize::zeroize(&mut self.bytes);
        let length = reply.data.len();
        let status_word = reply.status_word;
        self.bytes[..length].copy_from_slice(reply.data);
        if c.fido.is_busy() {
            self.finishing = Some((length, status_word));
            self.discard = false;
            None
        } else {
            Some(ApduReply {
                data: &self.bytes[..length],
                status_word,
            })
        }
    }
    fn poll_cancel(&mut self, c: &mut CompositeContext<T, R, S>) {
        ApduHandler::poll_cancel(&mut self.frontend, &mut c.fido);
        if self.discard && !c.fido.is_busy() {
            self.finishing = None;
        }
    }
    fn owns_pending(&self, c: &CompositeContext<T, R, S>) -> bool {
        self.finishing.is_some() || self.frontend.owns_pending(&c.fido)
    }
    fn disconnect(&mut self, c: &mut CompositeContext<T, R, S>) {
        self.discard = true;
        zeroize::Zeroize::zeroize(&mut self.bytes);
        self.frontend.disconnect(&mut c.fido);
    }
    fn cancel_exchange(&mut self, c: &mut CompositeContext<T, R, S>) {
        self.discard = true;
        zeroize::Zeroize::zeroize(&mut self.bytes);
        ApduHandler::cancel_exchange(&mut self.frontend, &mut c.fido);
    }
}
impl Drop for Fido {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

// PIV replies borrow its worker, while the handler contract borrows the router.
// Copy only the delivered reply into a bounded session-owned buffer.
struct PivReply<const S: usize> {
    bytes: [u8; S],
}
impl<T: TrustedBackend, const R: usize, const S: usize> ApduHandler<CompositeContext<T, R, S>>
    for PivReply<S>
{
    fn handle_apdu<'a>(
        &'a mut self,
        c: &mut CompositeContext<T, R, S>,
        bytes: &[u8],
    ) -> ApduOutcome<'a> {
        zeroize::Zeroize::zeroize(&mut self.bytes);
        match c.piv.handle_apdu(&mut (), bytes) {
            ApduOutcome::Reply(reply) => {
                self.bytes[..reply.data.len()].copy_from_slice(reply.data);
                ApduOutcome::Reply(ApduReply {
                    data: &self.bytes[..reply.data.len()],
                    status_word: reply.status_word,
                })
            }
            ApduOutcome::Deferred => ApduOutcome::Deferred,
            ApduOutcome::Ignored => ApduOutcome::Ignored,
        }
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut CompositeContext<T, R, S>) -> Option<ApduReply<'a>> {
        let reply = c.piv.poll_deferred(&mut ())?;
        zeroize::Zeroize::zeroize(&mut self.bytes);
        self.bytes[..reply.data.len()].copy_from_slice(reply.data);
        Some(ApduReply {
            data: &self.bytes[..reply.data.len()],
            status_word: reply.status_word,
        })
    }
    fn poll_cancel(&mut self, c: &mut CompositeContext<T, R, S>) {
        c.piv.poll_cancel(&mut ());
    }
    fn owns_pending(&self, c: &CompositeContext<T, R, S>) -> bool {
        c.piv.owns_pending(&())
    }
    fn disconnect(&mut self, c: &mut CompositeContext<T, R, S>) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
        c.piv.disconnect(&mut ());
    }
    fn cancel_exchange(&mut self, c: &mut CompositeContext<T, R, S>) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
        c.piv.cancel_exchange(&mut ());
    }
}
impl<const S: usize> Drop for PivReply<S> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}


pub struct CompositeApdu<
    T: TrustedBackend,
    const R: usize = COMPOSITE_CAPACITY,
    const S: usize = COMPOSITE_CAPACITY,
> {
    router: ApduRouter<Fido, PivReply<S>>,
    context: CompositeContext<T, R, S>,
}
impl<T: TrustedBackend, const R: usize, const S: usize> CompositeApdu<T, R, S> {
    pub fn new(fido: T, piv: HostApduWorker<R, S>) -> Self {
        Self::with_frontend(
            FidoApduFrontend::new_ccid(0),
            CompositeContext::new(fido, piv),
        )
    }

    pub fn with_frontend(frontend: FidoApduFrontend, context: CompositeContext<T, R, S>) -> Self {
        Self::with_frontend_and_aliases(frontend, context, &[manekey::piv::VERSIONLESS_AID])
            .expect("distinct fixed application AIDs")
    }

    pub fn with_frontend_and_aliases(
        frontend: FidoApduFrontend,
        context: CompositeContext<T, R, S>,
        aliases: &'static [&'static [u8]],
    ) -> Option<Self> {
        Some(Self {
            router: ApduRouter::new(
                Fido {
                    frontend,
                    bytes: [0; TRUSTED_RESPONSE_MAX],
                    finishing: None,
                    discard: false,
                },
                FIDO_AID,
                PivReply { bytes: [0; S] },
                manekey::piv::AID,
            )
            .and_then(|router| router.with_second_aliases(aliases))?,
            context,
        })
    }
    pub fn context(&self) -> &CompositeContext<T, R, S> {
        &self.context
    }
}
impl<T: TrustedBackend, const R: usize, const S: usize> ApduHandler<()> for CompositeApdu<T, R, S> {
    fn handle_apdu<'a>(&'a mut self, _: &mut (), bytes: &[u8]) -> ApduOutcome<'a> {
        let command = match parse_apdu(bytes) {
            Ok(command) => command,
            Err(status_word) => {
                return ApduOutcome::Reply(ApduReply {
                    data: &[],
                    status_word,
                });
            }
        };
        let fido_poll = command.cla == 0x80 && matches!(command.ins, 0x11 | 0x12);
        if self.context.piv.owns_pending(&())
            || (self.router.owns_pending(&self.context) && !fido_poll)
        {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        self.router.handle_apdu(&mut self.context, bytes)
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        self.router.poll_deferred(&mut self.context)
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        self.router.poll_cancel(&mut self.context);
    }
    fn owns_pending(&self, _: &()) -> bool {
        self.router.owns_pending(&self.context)
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.router.disconnect(&mut self.context);
    }
    fn cancel_exchange(&mut self, _: &mut ()) {
        self.router.cancel_exchange(&mut self.context);
    }
}



pub fn spawn_composite<T: TrustedBackend>(
    fido: T,
    piv: crate::HostPivBackend,
    timeout: Duration,
) -> std::io::Result<CompositeApdu<T>> {
    let worker = HostApduWorker::spawn(
        piv,
        PivApplication::<COMPOSITE_CAPACITY>::new(Interface::Contact)
            .with_chaining::<COMPOSITE_CAPACITY>(),
        timeout,
    )?;
    Ok(CompositeApdu::new(fido, worker))
}


pub fn spawn_composite_openpgp<T: TrustedBackend>(
    fido: T,
    piv: crate::HostPivBackend,
    openpgp: crate::HostOpenPgpBackend,
    timeout: Duration,
) -> std::io::Result<
    ApduRouter<CompositeApdu<T>, HostApduWorker<COMPOSITE_CAPACITY, COMPOSITE_CAPACITY>>,
> {
    let existing = spawn_composite(fido, piv, timeout)?;
    let openpgp = HostApduWorker::spawn(
        openpgp,
        manekey::openpgp::OpenPgpApplication::<COMPOSITE_CAPACITY>::new()
            .with_chaining::<COMPOSITE_CAPACITY>(),
        timeout,
    )?;
    Ok(
        ApduRouter::new(existing, FIDO_AID, openpgp, &manekey::openpgp::RID)
            .and_then(|router| {
                router.with_first_aliases(&[manekey::piv::AID, manekey::piv::VERSIONLESS_AID])
            })
            .expect("fixed nonoverlapping application group"),
    )
}
