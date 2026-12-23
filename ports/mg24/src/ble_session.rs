
use crate::{
    ble_event::NormalizedEvent,
    ble_gatt::Handles,
    ble_link::{Delivery, Link},
};
use manekey::{
    ctaphid::trusted::TrustedBackend,
    transport::ble::{BleFidoError, BleFidoFragmentSink, BleFidoProtocol, BlePackedNotificationEgress,
                     command, error_code},
};



const NOTIFICATION_BUFFER: usize = if cfg!(any(
    feature = "composite-mldsa-core",
    feature = "composite-tz-ns-local-ble-offline"
)) {
    64
} else {
    20
};

pub const COMPOSITE_FRAGMENTS: usize =
    1 + manekey::ctaphid::channel::MAX_MESSAGE_SIZE.saturating_sub(17).div_ceil(19);
const NOTIFICATION_BYTES: usize = manekey::ctaphid::channel::MAX_MESSAGE_SIZE + COMPOSITE_FRAGMENTS + 2;

#[derive(Debug)]
pub enum PumpError<E> {
    Protocol(BleFidoError),
    Transmit(E),
}

impl PumpError<u32> {

    pub fn public_code(&self) -> u32 {
        match self {
            Self::Protocol(error) => {
                0x10000
                    | match error {
                        BleFidoError::InvalidMaxFragmentLen => 1,
                        BleFidoError::EmptyFragment => 2,
                        BleFidoError::FragmentTooLong => 3,
                        BleFidoError::InvalidInit => 4,
                        BleFidoError::InvalidCommand => 5,
                        BleFidoError::InvalidLen => 6,
                        BleFidoError::InvalidSeq => 7,
                        BleFidoError::Busy => 8,
                        BleFidoError::AdvDataTooLong => 9,
                        BleFidoError::UnsupportedOffset => 10,
                        BleFidoError::ContinuationLimitExceeded => 11,
                    }
            }
            Self::Transmit(status) if *status <= 0xffff => 0x20000 | status,
            Self::Transmit(_) => 0x30000,
        }
    }
}



pub fn notification_result(status: u32) -> Result<bool, u32> {
    match status {
        0 => Ok(true),
        0x001a => Ok(false),
        error => Err(error),
    }
}

pub struct Session<const FRAGMENTS: usize> {
    link: Link<2, 2>,
    protocol: BleFidoProtocol,
    egress: BlePackedNotificationEgress<NOTIFICATION_BYTES, FRAGMENTS, NOTIFICATION_BUFFER>,
    generation: u32,
    settling: bool,
}



pub struct BackendSession<'a, B: TrustedBackend, const FRAGMENTS: usize> {
    session: &'a mut Session<FRAGMENTS>,
    backend: &'a mut B,
}
impl<'a, B: TrustedBackend, const FRAGMENTS: usize> BackendSession<'a, B, FRAGMENTS> {
    pub fn new(session: &'a mut Session<FRAGMENTS>, backend: &'a mut B) -> Self {
        Self { session, backend }
    }
    pub fn parts(&mut self) -> (&mut Session<FRAGMENTS>, &mut B) {
        (self.session, self.backend)
    }
}



pub struct Staged<'a, const FRAGMENTS: usize> {
    session: &'a mut Session<FRAGMENTS>,
    can_flush: bool,
}
impl<const FRAGMENTS: usize> Staged<'_, FRAGMENTS> {
    pub fn flush<E>(self, transmit: impl FnMut(&[u8]) -> Result<bool, E>) -> Result<bool, E> {
        if !self.can_flush {
            return Ok(false);
        }
        self.session.egress.flush(transmit)
    }


    pub fn flush_one<E>(self, transmit: impl FnMut(&[u8]) -> Result<bool, E>) -> Result<bool, E> {
        if !self.can_flush {
            return Ok(false);
        }
        self.session.egress.flush_one(transmit)
    }
}
impl<const FRAGMENTS: usize> Session<FRAGMENTS> {
    #[cfg(feature = "composite-rtos-candidate")]
    pub fn link_generation(&self) -> u32 {
        self.link.generation()
    }

    pub const fn new() -> Self {
        Self {
            link: Link::new(),
            protocol: BleFidoProtocol::new(20),
            egress: BlePackedNotificationEgress::new(),
            generation: 1,
            settling: false,
        }
    }



    pub fn init_in_place(destination: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let pointer = destination.as_mut_ptr();


        unsafe {
            core::ptr::addr_of_mut!((*pointer).link).write(Link::new());
            core::ptr::addr_of_mut!((*pointer).protocol).write(BleFidoProtocol::new(20));
            let egress = &mut *core::ptr::addr_of_mut!((*pointer).egress)
                .cast::<core::mem::MaybeUninit<BlePackedNotificationEgress<NOTIFICATION_BYTES, FRAGMENTS, NOTIFICATION_BUFFER>>>();
            BlePackedNotificationEgress::init_in_place(egress);
            core::ptr::addr_of_mut!((*pointer).generation).write(1);
            core::ptr::addr_of_mut!((*pointer).settling).write(false);
            destination.assume_init_mut()
        }
    }

    pub fn event(&mut self, event: NormalizedEvent, payload: &[u8], handles: Handles) -> Delivery {
        if event.id == crate::ble_link::WRITE && payload.len() > 20 {
            return Delivery::Rejected;
        }
        self.link.event(event, payload, handles)
    }



    pub fn needs_stage(&self) -> bool {
        self.generation != self.link.generation()
            || self.settling
            || self.protocol.has_pending_transaction()
            || !self.egress.is_empty()
            || self.link.peek_received(self.generation).is_some()
    }



    pub fn flush_one_if_idle<E>(&mut self, transmit: impl FnMut(&[u8]) -> Result<bool, E>) -> Option<Result<bool, E>> {
        if self.egress.is_empty() || self.generation != self.link.generation()
            || self.settling || self.protocol.has_pending_transaction()
            || self.link.peek_received(self.generation).is_some() {
            return None;
        }
        Some(self.egress.flush_one(transmit))
    }



    pub fn can_settle_idle_generation(&self) -> bool {
        !self.settling && self.generation != self.link.generation()
            && !self.protocol.has_pending_transaction()
    }
    pub fn settle_idle_generation(&mut self, shared_idle: bool) -> bool {
        if !shared_idle || !self.can_settle_idle_generation()
            || !self.protocol.disconnect_local_if_idle() { return false; }
        self.generation = self.link.generation();
        self.egress.clear();
        true
    }



    pub fn pump<E>(
        &mut self,
        backend: &mut impl TrustedBackend,
        mut transmit: impl FnMut(&[u8]) -> Result<bool, E>,
    ) -> Result<bool, PumpError<E>> {
        if let Some(done) = self.prepare(backend) {
            return Ok(done);
        }
        if !self
            .egress
            .flush(&mut transmit)
            .map_err(PumpError::Transmit)?
        {
            return Ok(false);
        }
        self.dispatch(backend).map_err(PumpError::Protocol)?;
        self.egress.flush(transmit).map_err(PumpError::Transmit)
    }






    pub fn stage(
        &mut self,
        backend: &mut impl TrustedBackend,
    ) -> Result<Staged<'_, FRAGMENTS>, BleFidoError> {
        let can_flush = if let Some(done) = self.prepare(backend) {
            done
        } else {
            if self.egress.sink().is_some() {
                self.dispatch(backend)?;
            }
            true
        };
        Ok(Staged {
            session: self,
            can_flush,
        })
    }

    fn prepare(&mut self, backend: &mut impl TrustedBackend) -> Option<bool> {
        if self.generation != self.link.generation() {
            self.generation = self.link.generation();
            self.egress.clear();
            self.protocol.disconnect_with_backend(backend);
            self.settling = true;
        }
        if self.settling {
            if !self.protocol.settle_disconnected_backend(backend) {
                return Some(false);
            }
            self.settling = false;
        }
        if let Some(packet) = self.link.peek_received(self.generation) {
            if self
                .protocol
                .handle_complete_cancel(packet.bytes().expect("validated packet"), backend)
            {
                let _ = self.link.receive(self.generation);
                self.egress.clear();
                return Some(true);
            }
        }
        None
    }

    fn dispatch(&mut self, backend: &mut impl TrustedBackend) -> Result<(), BleFidoError> {
        let sink = self.egress.sink().expect("empty after successful flush");
        let notification_len = self.link.notification_len().min(NOTIFICATION_BUFFER);
        let result = if let Some(packet) = self.link.receive(self.generation) {
            self.protocol.handle_write_with_backend_limit::<NOTIFICATION_BUFFER>(
                packet.bytes().expect("validated packet"),
                sink,
                backend,
                notification_len,
            )
        } else {
            self.protocol.poll_with_backend_limit::<NOTIFICATION_BUFFER>(sink, backend, notification_len)
        };
        if let Err(error) = result {
            self.egress.clear();
            self.protocol.disconnect_with_backend(backend);
            self.settling = true;
            if matches!(error, BleFidoError::ContinuationLimitExceeded | BleFidoError::FragmentTooLong | BleFidoError::InvalidLen) {
                let sink = self.egress.sink().expect("cleared egress");
                sink.push_fragment(&[command::ERROR, 0, 1, error_code::OTHER])?;
                return Ok(());
            }
            return Err(error);
        }
        Ok(())
    }
}
