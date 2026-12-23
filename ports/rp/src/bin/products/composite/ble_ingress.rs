

#[cfg(feature = "rp-composite-direct-role")]
#[path = "ble_direct.rs"]
mod direct;
#[cfg(feature = "rp-composite-direct-role")]
pub(super) use direct::{CompositeBleIngress, direct_worker, faulted as direct_faulted};

#[cfg(not(feature = "rp-composite-direct-role"))]
use super::usb;
#[cfg(not(feature = "rp-composite-direct-role"))]
use core::sync::atomic::Ordering;
#[cfg(not(feature = "rp-composite-direct-role"))]
use manekey::frontend::ble::BleFidoIngressFrontend;
#[cfg(not(feature = "rp-composite-direct-role"))]
use manekey::frontend::ingress::{IngressId, IngressKind};
#[cfg(not(feature = "rp-composite-direct-role"))]
use manekey::transport::ble::{BleFidoError, BleFidoFragmentSink, BleFidoProfileHandler};

#[cfg(not(feature = "rp-composite-direct-role"))]
#[allow(dead_code)] // The radio task is not wired yet.
pub(super) struct CompositeBleIngress {
    arbiter: &'static usb::Arbiter,
    frontend: BleFidoIngressFrontend,
}

#[cfg(not(feature = "rp-composite-direct-role"))]
#[allow(dead_code)]
impl CompositeBleIngress {
    pub(super) fn attach(max_fragment_len: usize) -> Option<Self> {
        Some(Self {
            arbiter: usb::shared_arbiter()?,
            frontend: BleFidoIngressFrontend::new(
                max_fragment_len,
                IngressId::new(IngressKind::Ble, 0),
            ),
        })
    }
}

#[cfg(not(feature = "rp-composite-direct-role"))]
impl BleFidoProfileHandler for CompositeBleIngress {
    fn handle_control_point_write<const N: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.arbiter.lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            let result = self
                .frontend
                .bind(&mut arbiter)
                .handle_control_point_write::<N>(fragment, sink);
            super::FIDO_BUSY.store(arbiter.is_busy(), Ordering::Release);
            result
        })
    }

    fn poll_status<const N: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.arbiter.lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            let result = self.frontend.bind(&mut arbiter).poll_status::<N>(sink);
            super::FIDO_BUSY.store(arbiter.is_busy(), Ordering::Release);
            result
        })
    }

    fn on_disconnect(&mut self) {
        self.arbiter.lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            self.frontend.bind(&mut arbiter).on_disconnect();
            super::FIDO_BUSY.store(arbiter.is_busy(), Ordering::Release);
        });
    }

    fn settle_disconnected_backend(&mut self) -> bool {
        self.arbiter.lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            let settled = self
                .frontend
                .bind(&mut arbiter)
                .settle_disconnected_backend();
            super::FIDO_BUSY.store(arbiter.is_busy(), Ordering::Release);
            settled
        })
    }
}
