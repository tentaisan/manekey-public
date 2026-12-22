


















use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};

mod profile;
pub use profile::*;

mod bond;
pub use bond::*;

mod framing;
pub use framing::*;

mod adapter;
pub use adapter::*;
mod keepalive_rate;
pub use keepalive_rate::BleKeepaliveRate;
mod arbitrated;
pub use arbitrated::ArbitratedBle;
pub mod bootstrap_gate;
pub mod boundary_slots;





/// Connection-local BLE framing and backend dispatch.
pub struct BleFidoProtocol {
    assembler: BleFidoAssembler,
    pending: bool,
    discard_continuations: bool,
}


pub struct BleFidoFrontend<T: TrustedBackend> {
    protocol: BleFidoProtocol,
    trusted: T,
}

impl BleFidoProtocol {


    pub fn has_pending_transaction(&self) -> bool {
        self.pending
    }


    pub fn handle_complete_cancel(
        &mut self,
        fragment: &[u8],
        trusted: &mut impl TrustedBackend,
    ) -> bool {
        if fragment != [command::CANCEL, 0, 0] {
            return false;
        }
        self.assembler.reset();
        self.discard_continuations = false;
        self.cancel_pending(trusted);
        true
    }

    fn cancel_pending(&mut self, trusted: &mut impl TrustedBackend) {
        if self.pending {
            let _ = trusted.cancel();
            self.pending = trusted.is_busy();
        }
    }

    pub const fn new(max_fragment_len: usize) -> Self {
        Self {
            assembler: BleFidoAssembler::new(max_fragment_len),
            pending: false,
            discard_continuations: false,
        }
    }


    pub fn handle_write_with_backend<const MAX_FRAGMENT: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
        trusted: &mut impl TrustedBackend,
    ) -> Result<usize, BleFidoError> {
        self.handle_write_with_backend_limit::<MAX_FRAGMENT>(fragment, sink, trusted, MAX_FRAGMENT)
    }


    pub fn handle_write_with_backend_limit<const MAX_FRAGMENT: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
        trusted: &mut impl TrustedBackend,
        notification_len: usize,
    ) -> Result<usize, BleFidoError> {
        if !(CONTROL_POINT_LENGTH_MIN..=CONTROL_POINT_LENGTH_MAX).contains(&notification_len)
            || notification_len > MAX_FRAGMENT
        {
            return Err(BleFidoError::InvalidMaxFragmentLen);
        }
        if self.discard_continuations && !fragment.is_empty() && fragment[0] & 0x80 == 0 {
            return Ok(0);
        }
        self.discard_continuations = false;
        let assembled = self.assembler.push(fragment);
        let Some(msg) = (match assembled {
            Err(BleFidoError::InvalidLen) => {
                self.discard_continuations = true;
                return encode_error::<MAX_FRAGMENT>(error_code::INVALID_LEN, sink);
            }
            other => other?,
        }) else {
            return Ok(0);
        };
        Self::handle_message::<MAX_FRAGMENT>(
            &mut self.pending,
            msg.cmd,
            msg.data,
            sink,
            trusted,
            notification_len,
        )
    }


    pub fn poll_with_backend<const MAX_FRAGMENT: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
        trusted: &mut impl TrustedBackend,
    ) -> Result<usize, BleFidoError> {
        self.poll_with_backend_limit::<MAX_FRAGMENT>(sink, trusted, MAX_FRAGMENT)
    }


    pub fn poll_with_backend_limit<const MAX_FRAGMENT: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
        trusted: &mut impl TrustedBackend,
        notification_len: usize,
    ) -> Result<usize, BleFidoError> {
        if !(CONTROL_POINT_LENGTH_MIN..=CONTROL_POINT_LENGTH_MAX).contains(&notification_len)
            || notification_len > MAX_FRAGMENT
        {
            return Err(BleFidoError::InvalidMaxFragmentLen);
        }
        if !self.pending {
            return Ok(0);
        }

        match trusted.poll() {
            Some(TrustedResult::Response(data)) => {
                self.pending = false;
                encode_fragments::<MAX_FRAGMENT>(command::MSG, data, notification_len, sink)
            }
            Some(TrustedResult::UserPresencePending) => {
                encode_keepalive::<MAX_FRAGMENT>(notification_len, sink)
            }
            Some(TrustedResult::Busy) => encode_error::<MAX_FRAGMENT>(error_code::BUSY, sink),
            Some(TrustedResult::InvalidRequest) => {
                self.pending = false;
                encode_error::<MAX_FRAGMENT>(error_code::INVALID_LEN, sink)
            }
            None => {



                if !trusted.is_busy() {
                    self.pending = false;
                }
                Ok(0)
            }
        }
    }


    /// Clears connection state and requests cancellation; deferred completion requires polling.
    pub fn disconnect_with_backend(&mut self, trusted: &mut impl TrustedBackend) {
        self.assembler.reset();
        self.discard_continuations = false;
        if self.pending {
            let _ = trusted.cancel();
            self.pending = false;
        }
    }



    pub fn disconnect_local_if_idle(&mut self) -> bool {
        if self.pending { return false; }
        self.assembler.reset();
        self.discard_continuations = false;
        true
    }


    pub fn settle_disconnected_backend(&mut self, trusted: &mut impl TrustedBackend) -> bool {
        if trusted.is_busy() {
            let _ = trusted.poll();
        }
        !trusted.is_busy()
    }

    fn handle_message<const MAX_FRAGMENT: usize>(
        pending: &mut bool,
        cmd: u8,
        request: &[u8],
        sink: &mut impl BleFidoFragmentSink,
        trusted: &mut impl TrustedBackend,
        notification_len: usize,
    ) -> Result<usize, BleFidoError> {
        match cmd {
            command::PING => {
                encode_fragments::<MAX_FRAGMENT>(command::PING, request, notification_len, sink)
            }
            command::MSG => {
                if trusted.is_busy() || *pending {
                    return encode_error::<MAX_FRAGMENT>(error_code::BUSY, sink);
                }
                match trusted.submit_cbor(request) {
                    TrustedResult::Response(data) => {
                        encode_fragments::<MAX_FRAGMENT>(command::MSG, data, notification_len, sink)
                    }
                    TrustedResult::UserPresencePending => {
                        *pending = true;
                        encode_keepalive::<MAX_FRAGMENT>(notification_len, sink)
                    }
                    TrustedResult::Busy => encode_error::<MAX_FRAGMENT>(error_code::BUSY, sink),
                    TrustedResult::InvalidRequest => {
                        encode_error::<MAX_FRAGMENT>(error_code::INVALID_LEN, sink)
                    }
                }
            }
            command::CANCEL => {
                if !request.is_empty() {
                    return encode_error::<MAX_FRAGMENT>(error_code::INVALID_LEN, sink);
                }
                if *pending {
                    let _ = trusted.cancel();
                    *pending = trusted.is_busy();
                }

                Ok(0)
            }
            _ => encode_error::<MAX_FRAGMENT>(error_code::INVALID_CMD, sink),
        }
    }
}

impl<T: TrustedBackend> BleFidoFrontend<T> {
    pub const fn new(max_fragment_len: usize, trusted: T) -> Self {
        Self {
            protocol: BleFidoProtocol::new(max_fragment_len),
            trusted,
        }
    }

    pub fn handle_write<const MAX_FRAGMENT: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.protocol
            .handle_write_with_backend::<MAX_FRAGMENT>(fragment, sink, &mut self.trusted)
    }

    pub fn poll<const MAX_FRAGMENT: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.protocol
            .poll_with_backend::<MAX_FRAGMENT>(sink, &mut self.trusted)
    }



    pub fn settle_disconnected_backend(&mut self) -> bool {
        self.protocol.settle_disconnected_backend(&mut self.trusted)
    }
}

impl<T: TrustedBackend> BleFidoProfileHandler for BleFidoFrontend<T> {
    fn handle_control_point_write<const MAX_FRAGMENT: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.handle_write::<MAX_FRAGMENT>(fragment, sink)
    }

    fn poll_status<const MAX_FRAGMENT: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.poll::<MAX_FRAGMENT>(sink)
    }

    fn on_disconnect(&mut self) {
        self.protocol.disconnect_with_backend(&mut self.trusted);
    }

    fn settle_disconnected_backend(&mut self) -> bool {
        BleFidoFrontend::settle_disconnected_backend(self)
    }
}
