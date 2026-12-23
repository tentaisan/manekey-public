
use super::{BleFidoError, BleFidoFragmentSink, BleFidoProtocol};
use crate::ctaphid::trusted::TrustedBackend;
use crate::frontend::ingress::{IngressArbiter, IngressId};


pub struct ArbitratedBle {
    protocol: BleFidoProtocol,
    ingress: IngressId,
}

impl ArbitratedBle {
    pub const fn new(packet_len: usize, ingress: IngressId) -> Self {
        Self {
            protocol: BleFidoProtocol::new(packet_len),
            ingress,
        }
    }

    pub fn write<const N: usize, T: TrustedBackend>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
        arbiter: &mut IngressArbiter<T>,
    ) -> Result<usize, BleFidoError> {
        self.protocol.handle_write_with_backend::<N>(
            fragment,
            sink,
            &mut arbiter.bind(self.ingress),
        )
    }

    pub fn poll<const N: usize, T: TrustedBackend>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
        arbiter: &mut IngressArbiter<T>,
    ) -> Result<usize, BleFidoError> {
        self.protocol
            .poll_with_backend::<N>(sink, &mut arbiter.bind(self.ingress))
    }

    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) {
        self.protocol
            .disconnect_with_backend(&mut arbiter.bind(self.ingress));
    }

    pub fn settle<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) -> bool {
        if !arbiter.is_owned_by(self.ingress) {
            return true;
        }
        self.protocol
            .settle_disconnected_backend(&mut arbiter.bind(self.ingress))
    }
}
