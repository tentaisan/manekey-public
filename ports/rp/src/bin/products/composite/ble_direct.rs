
#[cfg(not(feature = "chip-rp235xa"))]
compile_error!("Direct BLE mailbox requires the RP2350 atomic-capable runtime");

use super::super::usb;
use core::sync::atomic::{AtomicBool, Ordering};
use manekey::{
    boundary::{
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
    frontend::{
        ble::OwnedBleFidoIngress,
        ingress::{IngressId, IngressKind},
    },
    transport::ble::{BleFidoError, BleFidoFragmentSink, BleFidoProfileHandler},
};
use static_cell::StaticCell;

const STORAGE: usize = if TRUSTED_REQUEST_MAX > TRUSTED_RESPONSE_MAX {
    TRUSTED_REQUEST_MAX
} else {
    TRUSTED_RESPONSE_MAX
};
type Endpoint = CompactMailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, STORAGE>;
type Transport =
    CompactMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, STORAGE>;
type Backend = MailboxTrustedBackend<Transport>;
static ENDPOINT: Endpoint = Endpoint::new();
static CANCEL: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);
static FAULT: AtomicBool = AtomicBool::new(false);

pub(crate) fn faulted() -> bool {
    FAULT.load(Ordering::Acquire)
}

pub(crate) struct CompositeBleIngress {
    frontend: OwnedBleFidoIngress<Backend>,
}
impl CompositeBleIngress {
    pub(crate) fn attach(max_fragment_len: usize) -> Option<Self> {
        if !READY.load(Ordering::Acquire) || faulted() {
            return None;
        }
        let backend = Backend::new(Transport::new(&ENDPOINT)).with_cancellation_signal(&CANCEL);
        Some(Self {
            frontend: OwnedBleFidoIngress::new(
                backend,
                max_fragment_len,
                IngressId::new(IngressKind::Ble, 0),
            ),
        })
    }
}

impl BleFidoProfileHandler for CompositeBleIngress {
    fn handle_control_point_write<const N: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.frontend
            .handle_control_point_write::<N>(fragment, sink)
    }
    fn poll_status<const N: usize>(
        &mut self,
        sink: &mut impl BleFidoFragmentSink,
    ) -> Result<usize, BleFidoError> {
        self.frontend.poll_status::<N>(sink)
    }
    fn on_disconnect(&mut self) {
        self.frontend.on_disconnect();
    }
    fn settle_disconnected_backend(&mut self) -> bool {
        self.frontend.settle_disconnected_backend()
    }
}

#[embassy_executor::task]
pub(crate) async fn direct_worker(arbiter: &'static usb::Arbiter) -> ! {
    static REQUEST: StaticCell<[u8; TRUSTED_REQUEST_MAX]> = StaticCell::new();
    let request = REQUEST.init([0; TRUSTED_REQUEST_MAX]);
    let ingress = IngressId::new(IngressKind::Ble, 0);
    READY.store(true, Ordering::Release);
    loop {
        let result = arbiter.lock(|cell| {
            let mut owner = cell.borrow_mut();
            let result = CopiedBackendWorker::<_, 0>::pump_borrowed(
                &mut owner.bind(ingress),
                Some(&CANCEL),
                request,
                &ENDPOINT,
            );
            super::super::FIDO_BUSY.store(owner.is_busy(), Ordering::Release);
            result
        });
        if result.is_err() {
            FAULT.store(true, Ordering::Release);
            READY.store(false, Ordering::Release);
            break;
        }
        super::super::usb_delay(1).await;
    }
    loop {
        super::super::usb_delay(100).await;
    }
}
