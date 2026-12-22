
use crate::{
    boundary::apdu_mailbox::Frontend,
    frontend::{
        apdu::ApduHandler,
        ccid::{CcidFrontend, CcidIoReplies},
    },
    security::trusted_status,
    transport::{
        boundary_link::CopyPacket,
        usb::ccid_bulk::{CcidBulkAssembler, CcidBulkResponseCursor},
    },
};
use core::marker::PhantomData;
use zeroize::Zeroize;

struct SecretPacket(CopyPacket<64>);
impl Drop for SecretPacket {
    fn drop(&mut self) {
        self.0.data.zeroize();
        self.0.len.zeroize();


    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]

pub struct Exchange {
    pub generation: u32,
    pub slot: u8,
    pub sequence: u8,
    pub incarnation: u32,
}

pub trait Pump {
    fn generation(&self) -> u32;
    fn abort(&mut self) -> Option<(u8, u8)>;
    fn receive(&mut self) -> Option<CopyPacket<64>>;
    fn send(&mut self, packet: CopyPacket<64>) -> u32;
}

pub struct Owner<
    'a,
    const N: usize,
    const R: usize,
    const S: usize,
    H: ApduHandler<C> = Frontend<'a, R, S>,
    C = (),
> {
    ccid: CcidFrontend<H>,
    context: C,
    _lifetime: PhantomData<&'a ()>,
    request: CcidBulkAssembler<N>,
    response: [u8; N],
    cursor: CcidBulkResponseCursor<64>,
    generation: u32,
    next: u32,
    exchange: Option<Exchange>,
    partial_since: Option<u32>,
    reject_busy: bool,
    optional_zlp: bool,
    last_poll: u32,
    faulted: bool,
}
impl<'a, const N: usize, const R: usize, const S: usize> Owner<'a, N, R, S> {
    pub fn new(frontend: Frontend<'a, R, S>, generation: u32, now: u32) -> Self {
        Self::with_handler(frontend, (), generation, now)
    }
}
impl<'a, const N: usize, const R: usize, const S: usize, H: ApduHandler<C>, C>
    Owner<'a, N, R, S, H, C>
{

    pub fn with_handler(handler: H, context: C, generation: u32, now: u32) -> Self {
        assert!(
            N >= 64
                && R.checked_add(10).is_some_and(|n| n <= N)
                && S.checked_add(10).is_some_and(|n| n <= N)
        );
        Self {
            ccid: CcidFrontend::with_apdu(handler),
            context,
            _lifetime: PhantomData,
            request: CcidBulkAssembler::new(),
            response: [0; N],
            cursor: CcidBulkResponseCursor::new(),
            generation,
            next: 0,
            exchange: None,
            partial_since: None,
            reject_busy: false,
            optional_zlp: false,
            last_poll: now,
            faulted: false,
        }
    }
    pub fn with_extension_multiplier(mut self, multiplier: core::num::NonZeroU8) -> Self {
        self.ccid.set_extension_multiplier(multiplier);
        self
    }
    pub fn exchange(&self) -> Option<Exchange> {
        self.exchange
    }
    pub fn faulted(&self) -> bool {
        self.faulted
    }
    pub fn pending(&self) -> bool {
        self.ccid.owns_pending(&self.context) || self.faulted
    }


    pub fn context_mut(&mut self) -> &mut C {
        &mut self.context
    }







    fn clear(&mut self) {
        self.ccid.disconnect(&mut self.context);
        self.request.reset();
        self.cursor.reset_and_clear(&mut self.response);
        self.exchange = None;
        self.partial_since = None;
        self.reject_busy = false;
        self.optional_zlp = false;
    }
    fn fail(&mut self) {
        self.clear();
        self.faulted = true;
    }

    pub fn step(&mut self, pump: &mut impl Pump, now: u32, admit: bool) {
        let generation = pump.generation();
        if generation != self.generation {
            self.clear();
            self.generation = generation;
            self.last_poll = now;
        }
        if self.faulted {
            return;
        }
        self.ccid.poll_cancel(&mut self.context);
        if let Some((slot, sequence)) = pump.abort() {
            self.request.reset();
            self.partial_since = None;
            self.reject_busy = false;
            self.optional_zlp = false;
            self.exchange = None;
            self.cursor.reset_and_clear(&mut self.response);
            if !self.ccid.begin_abort(&mut self.context, slot, sequence) {
                self.fail();
                return;
            }
        }
        if self
            .partial_since
            .is_some_and(|start| now.wrapping_sub(start) >= 5_000)
        {
            self.fail();
            return;
        }
        if !self.cursor.is_pending() {
            if let Some(packet) = pump.receive() {
                let packet = SecretPacket(packet);
                let len = packet.0.len as usize;
                if len == 0 && self.optional_zlp {
                    self.optional_zlp = false;
                    return;
                }
                self.optional_zlp = false;
                if self.partial_since.is_none() {
                    self.reject_busy = !admit;
                } else {
                    self.reject_busy |= !admit;
                }
                if len == 0 || len > 64 {
                    self.fail();
                    return;
                }
                let mut accepted = None;
                match self.request.push(&packet.0.data[..len]) {
                    Ok(Some(message)) => {
                        self.optional_zlp = len == 64;
                        self.exchange = None;
                        let is_transfer =
                            message.len() >= 10 && message[0] == 0x6f && message[5] == 0;
                        let identity = (message[5], message[6]);
                        let result = if self.reject_busy {
                            CcidIoReplies::busy(message, self.ccid.is_active(), &mut self.response)
                                .map(Some)
                        } else {
                            self.ccid.handle_message_or_defer(
                                &mut self.context,
                                message,
                                &mut self.response,
                            )
                        };
                        match result {
                            Ok(length) => {
                                if is_transfer
                                    && self.response.get(7).is_some_and(|s| s & 0xc0 == 0x80)
                                    && self.ccid.owns_pending(&self.context)
                                {
                                    let Some(next) = self.next.checked_add(1) else {
                                        self.fail();
                                        return;
                                    };
                                    self.next = next;
                                    accepted = Some(Exchange {
                                        generation,
                                        slot: identity.0,
                                        sequence: identity.1,
                                        incarnation: next,
                                    });
                                }
                                if let Some(length) = length {
                                    if self.cursor.start(length, N).is_err() {
                                        self.fail();
                                        return;
                                    }
                                }
                            }
                            Err(_) => {
                                self.fail();
                                return;
                            }
                        }
                        self.request.reset();
                        self.partial_since = None;
                        self.reject_busy = false;
                    }
                    Ok(None) => {
                        if self.partial_since.is_none() {
                            self.exchange = None;
                            self.partial_since = Some(now);
                        }
                    }
                    Err(_) => {
                        self.fail();
                        return;
                    }
                }
                if accepted.is_some() {
                    self.exchange = accepted;
                }
            } else if now.wrapping_sub(self.last_poll) >= 100 {
                match self.ccid.poll(&mut self.context, &mut self.response) {
                    Ok(Some(length)) => {
                        if self.response.get(7).is_none_or(|s| s & 0xc0 != 0x80) {
                            self.exchange = None;
                        }
                        if self.cursor.start(length, N).is_err() {
                            self.fail();
                            return;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.fail();
                        return;
                    }
                }
                self.last_poll = now;
            }
        }
        if let Some(range) = self.cursor.next() {
            let mut packet = SecretPacket(CopyPacket {
                len: range.len() as u32,
                data: [0; 64],
            });
            packet.0.data[..range.len()].copy_from_slice(&self.response[range]);
            match pump.send(packet.0) {
                trusted_status::OK => self.cursor.accepted_and_clear(&mut self.response),
                trusted_status::BUSY => {}
                _ => self.fail(),
            }
        }
    }
}
impl<const N: usize, const R: usize, const S: usize, H: ApduHandler<C>, C> Drop
    for Owner<'_, N, R, S, H, C>
{
    fn drop(&mut self) {
        self.clear();


    }
}
