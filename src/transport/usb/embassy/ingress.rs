

use super::ccid::CcidReadState;
use super::{CcidUsbClass, CcidUsbError};
use crate::{
    ctaphid::{descriptor::REPORT_SIZE, trusted::TrustedBackend},
    frontend::{
        ccid::{CCID_RESPONSE_MAX, CcidApduHandler, CcidFrontend, CcidIoReplies},
        ctaphid::CtaphidReportFrontend,
        fido_apdu::FidoApduFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
};
use core::cell::RefCell;
use core::future::Future;
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::{
    Mutex,
    raw::{NoopRawMutex, RawMutex},
};
use embassy_time::{Duration, Instant, Ticker, Timer};
use embassy_usb::{
    class::hid::{HidReaderWriter, ReadError},
    driver::Driver,
};
use zeroize::Zeroize;

const USB_INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);
const POLL_INTERVAL_MS: u64 = 100;
const WRITE_STALL_MS: u64 = 1_000;
const YIELD_PROGRESS_BURST: u8 = 8;

fn extension_due(now: Instant, next: &mut Instant, period: Duration) -> bool {
    if now < *next {
        false
    } else {
        *next = now.saturating_add(period);
        true
    }
}



async fn wait_ccid_write<W, D, F, R>(write: W, mut delay: D, mut recover: R) -> W::Output
where
    W: Future,
    D: FnMut() -> F,
    F: Future<Output = ()>,
    R: FnMut(),
{
    let mut write = core::pin::pin!(write);
    loop {
        match select(write.as_mut(), delay()).await {
            Either::First(result) => return result,
            Either::Second(()) => recover(),
        }
    }
}



/// Single-context arbiter; NoopRawMutex does not synchronize threads or cores.
pub type SharedUsbArbiter<T, M = NoopRawMutex> = Mutex<M, RefCell<IngressArbiter<T>>>;

pub trait UsbIngressAccess<T: TrustedBackend> {
    fn with_arbiter<R>(&self, f: impl FnOnce(&mut IngressArbiter<T>) -> R) -> R;
}
impl<T: TrustedBackend, M: RawMutex> UsbIngressAccess<T> for &SharedUsbArbiter<T, M> {
    fn with_arbiter<R>(&self, f: impl FnOnce(&mut IngressArbiter<T>) -> R) -> R {
        self.lock(|cell| f(&mut cell.borrow_mut()))
    }
}


pub trait UsbIngressReportApp {
    fn handle_report(&mut self, report: [u8; REPORT_SIZE]);
    fn poll(&mut self);
    fn current_report(&self) -> Option<&[u8; REPORT_SIZE]>;
    fn advance_report(&mut self);
    fn on_disconnect(&mut self);
}

pub struct UsbIngressFrontend<T: TrustedBackend + 'static, M: RawMutex + 'static = NoopRawMutex> {
    reports: CtaphidReportFrontend,
    arbiter: &'static SharedUsbArbiter<T, M>,
}

impl<T: TrustedBackend + 'static, M: RawMutex + 'static> UsbIngressFrontend<T, M> {
    pub fn new(arbiter: &'static SharedUsbArbiter<T, M>) -> Self {
        Self {
            reports: CtaphidReportFrontend::new(),
            arbiter,
        }
    }
    pub fn arbiter(&self) -> &'static SharedUsbArbiter<T, M> {
        self.arbiter
    }
    pub fn handle_report(&mut self, report: [u8; REPORT_SIZE]) {
        self.arbiter.lock(|cell| {
            self.reports
                .handle_report(&mut cell.borrow_mut(), USB_INGRESS, report)
        });
    }
    pub fn poll(&mut self) {
        self.arbiter
            .lock(|cell| self.reports.poll(&mut cell.borrow_mut(), USB_INGRESS));
    }
    pub fn current_report(&self) -> Option<&[u8; REPORT_SIZE]> {
        self.reports.current_report()
    }
    pub fn advance_report(&mut self) {
        self.reports.advance_report();
    }
    pub fn on_disconnect(&mut self) {
        self.arbiter.lock(|cell| {
            self.reports
                .on_link_lost(&mut cell.borrow_mut(), USB_INGRESS)
        });
    }
}

impl<T: TrustedBackend + 'static, M: RawMutex + 'static> UsbIngressReportApp
    for UsbIngressFrontend<T, M>
{
    fn handle_report(&mut self, report: [u8; REPORT_SIZE]) {
        Self::handle_report(self, report);
    }
    fn poll(&mut self) {
        Self::poll(self);
    }
    fn current_report(&self) -> Option<&[u8; REPORT_SIZE]> {
        Self::current_report(self)
    }
    fn advance_report(&mut self) {
        Self::advance_report(self);
    }
    fn on_disconnect(&mut self) {
        Self::on_disconnect(self);
    }
}

pub struct CcidIoBuffers<
    H = FidoApduFrontend,
    const REQUEST: usize = CCID_RESPONSE_MAX,
    const RESPONSE: usize = CCID_RESPONSE_MAX,
> {
    request: [u8; REQUEST],
    response: [u8; RESPONSE],
    frontend: CcidFrontend<H>,
}
impl CcidIoBuffers<FidoApduFrontend> {
    pub const fn new() -> Self {
        Self {
            request: [0; CCID_RESPONSE_MAX],
            response: [0; CCID_RESPONSE_MAX],
            frontend: CcidFrontend::new(0),
        }
    }
}
impl<H> CcidIoBuffers<H> {
    pub const fn with_apdu(handler: H) -> Self {
        Self {
            request: [0; CCID_RESPONSE_MAX],
            response: [0; CCID_RESPONSE_MAX],
            frontend: CcidFrontend::with_apdu(handler),
        }
    }
}
impl<H, const REQUEST: usize, const RESPONSE: usize> CcidIoBuffers<H, REQUEST, RESPONSE> {

    pub const fn with_apdu_sizes(handler: H) -> Self {
        Self {
            request: [0; REQUEST],
            response: [0; RESPONSE],
            frontend: CcidFrontend::with_apdu(handler),
        }
    }


    #[cfg(feature = "direct-ccid-wire")]
    pub fn direct_parts(
        &mut self,
    ) -> (
        &mut CcidFrontend<H>,
        &mut [u8; REQUEST],
        &mut [u8; RESPONSE],
    ) {
        (&mut self.frontend, &mut self.request, &mut self.response)
    }
}
impl Default for CcidIoBuffers<FidoApduFrontend> {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn run_ccid_ingress_loop<
    'd,
    D: Driver<'d>,
    T: TrustedBackend + 'static,
    A: UsbIngressAccess<T>,
    H: CcidApduHandler<IngressArbiter<T>>,
    const REQUEST: usize,
    const RESPONSE: usize,
>(
    transport: CcidUsbClass<'d, D>,
    arbiter: A,
    buffers: &mut CcidIoBuffers<H, REQUEST, RESPONSE>,
) -> ! {
    run_ccid_ingress_loop_inner(transport, arbiter, buffers, None, false).await
}




pub async fn run_ccid_ingress_loop_split_cadence_experimental<
    'd,
    D: Driver<'d>,
    T: TrustedBackend + 'static,
    A: UsbIngressAccess<T>,
    H: CcidApduHandler<IngressArbiter<T>>,
    const REQUEST: usize,
    const RESPONSE: usize,
>(
    transport: CcidUsbClass<'d, D>,
    arbiter: A,
    buffers: &mut CcidIoBuffers<H, REQUEST, RESPONSE>,
    progress_ms: core::num::NonZeroU32,
    extension_ms: core::num::NonZeroU32,
) -> ! {
    run_ccid_ingress_loop_inner(
        transport,
        arbiter,
        buffers,
        Some((progress_ms, extension_ms)),
        false,
    )
    .await
}





pub async fn run_ccid_ingress_loop_yielding_experimental<
    'd,
    D: Driver<'d>,
    T: TrustedBackend + 'static,
    A: UsbIngressAccess<T>,
    H: CcidApduHandler<IngressArbiter<T>>,
    const REQUEST: usize,
    const RESPONSE: usize,
>(
    transport: CcidUsbClass<'d, D>,
    arbiter: A,
    buffers: &mut CcidIoBuffers<H, REQUEST, RESPONSE>,
    progress_ms: core::num::NonZeroU32,
    extension_ms: core::num::NonZeroU32,
) -> ! {
    run_ccid_ingress_loop_inner(
        transport,
        arbiter,
        buffers,
        Some((progress_ms, extension_ms)),
        true,
    )
    .await
}

async fn run_ccid_ingress_loop_inner<
    'd,
    D: Driver<'d>,
    T: TrustedBackend + 'static,
    A: UsbIngressAccess<T>,
    H: CcidApduHandler<IngressArbiter<T>>,
    const REQUEST: usize,
    const RESPONSE: usize,
>(
    mut transport: CcidUsbClass<'d, D>,
    arbiter: A,
    buffers: &mut CcidIoBuffers<H, REQUEST, RESPONSE>,
    cadence: Option<(core::num::NonZeroU32, core::num::NonZeroU32)>,
    yield_when_deferred: bool,
) -> ! {
    assert!(transport.ingress_capacities_fit(REQUEST, RESPONSE));
    let frontend = &mut buffers.frontend;
    let progress_ms = cadence.map_or(POLL_INTERVAL_MS, |(progress, _)| u64::from(progress.get()));
    let mut ticker = Ticker::every(Duration::from_millis(progress_ms));
    let mut next_extension = Instant::now();
    let mut read_state = CcidReadState::default();
    let mut pending_partial_abort = None;
    let mut consecutive_yields = 0;
    loop {
        if transport.take_bus_reset() {
            read_state.clear();
            pending_partial_abort = None;
            buffers.request.zeroize();
            arbiter.with_arbiter(|arbiter| frontend.disconnect(arbiter));
        }
        if let Some((slot, sequence)) = transport.take_control_abort() {
            pending_partial_abort = Some((slot, sequence));
            arbiter.with_arbiter(|arbiter| frontend.begin_abort(arbiter, slot, sequence));
        }
        let mut recovered_abort = false;
        if let Some((slot, sequence)) = pending_partial_abort {
            if read_state.recover_abort_frame(&mut buffers.request, slot, sequence) {
                recovered_abort = true;
                pending_partial_abort = None;
            } else if read_state.discard_aborted(&buffers.request, slot, sequence) {
                buffers.request.zeroize();
                pending_partial_abort = None;
            }
        }
        if !frontend.has_deferred_response() {
            consecutive_yields = 0;
        }
        let yielding = yield_when_deferred
            && frontend.has_deferred_response()
            && consecutive_yields < YIELD_PROGRESS_BURST;
        let mut event = if recovered_abort {
            Either::First(Ok(Some(10)))
        } else if yielding {
            select(
                transport.read_progress(&mut buffers.request, &mut read_state),
                embassy_futures::yield_now(),
            )
            .await
        } else {
            select(
                transport.read_progress(&mut buffers.request, &mut read_state),
                ticker.next(),
            )
            .await
        };
        if transport.take_bus_reset() {
            read_state.clear();
            pending_partial_abort = None;
            buffers.request.zeroize();
            arbiter.with_arbiter(|arbiter| frontend.disconnect(arbiter));
            continue;
        }
        if let Some((slot, sequence)) = transport.take_control_abort() {
            pending_partial_abort = Some((slot, sequence));
            arbiter.with_arbiter(|arbiter| frontend.begin_abort(arbiter, slot, sequence));
        }
        if let Some((slot, sequence)) = pending_partial_abort {
            if read_state.recover_abort_frame(&mut buffers.request, slot, sequence) {
                event = Either::First(Ok(Some(10)));
                pending_partial_abort = None;
            } else if read_state.discard_aborted(&buffers.request, slot, sequence) {
                buffers.request.zeroize();
                pending_partial_abort = None;
            }
        }
        if matches!(event, Either::First(Ok(Some(_)))) {
            pending_partial_abort = None;
        }
        let response_len = match event {
            Either::First(Ok(Some(len))) => arbiter.with_arbiter(|arbiter| {
                frontend
                    .handle_message(arbiter, &buffers.request[..len], &mut buffers.response)
                    .ok()
            }),
            Either::First(Err(CcidUsbError::Disabled)) => {
                read_state.clear();
                pending_partial_abort = None;
                buffers.request.zeroize();
                buffers.response.zeroize();
                arbiter.with_arbiter(|arbiter| frontend.disconnect(arbiter));
                transport.wait_connection().await;
                continue;
            }
            Either::First(Err(_)) => {
                read_state.clear();
                pending_partial_abort = None;
                buffers.request.zeroize();
                buffers.response.zeroize();
                ticker.next().await;
                continue;
            }
            Either::Second(()) => {
                if yielding {
                    consecutive_yields += 1;
                } else {
                    consecutive_yields = 0;
                }
                let emit_extension = match cadence {
                    None => true,
                    Some((_, extension)) => extension_due(
                        Instant::now(),
                        &mut next_extension,
                        Duration::from_millis(u64::from(extension.get())),
                    ),
                };
                arbiter.with_arbiter(|arbiter| {
                    frontend
                        .poll_with_extension(arbiter, &mut buffers.response, emit_extension)
                        .ok()
                        .flatten()
                })
            }
            Either::First(Ok(None)) => continue,
        };
        if matches!(event, Either::First(Ok(Some(_)))) {
            buffers.request.zeroize();
        }
        if let Some(len) = response_len {
            let mut disconnected = false;
            let result = wait_ccid_write(
                transport.write_message(&buffers.response[..len]),
                || Timer::after_millis(WRITE_STALL_MS),
                || {
                    arbiter.with_arbiter(|arbiter| {
                        if !disconnected {
                            frontend.disconnect(arbiter);
                            disconnected = true;
                        }
                        frontend.poll_cancel(arbiter);
                    });
                },
            )
            .await;
            if result.is_err() && !disconnected {
                arbiter.with_arbiter(|arbiter| frontend.disconnect(arbiter));
            }
            if result.is_ok()
                && disconnected
                && !transport.take_bus_reset()
                && CcidIoReplies::cancelled_extension(&mut buffers.response[..len])
            {
                let _ = wait_ccid_write(
                    transport.write_message(&buffers.response[..len]),
                    || Timer::after_millis(WRITE_STALL_MS),
                    || arbiter.with_arbiter(|arbiter| frontend.poll_cancel(arbiter)),
                )
                .await;
            }
        }
        buffers.response.zeroize();
        if cadence.is_some() {
            embassy_futures::yield_now().await;
        }
    }
}

pub async fn run_hid_ingress_loop<'d, D: Driver<'d>, A: UsbIngressReportApp>(
    hid: HidReaderWriter<'d, D, REPORT_SIZE, REPORT_SIZE>,
    app: &mut A,
) -> ! {
    run_hid_ingress_loop_with_delay(hid, app, Timer::after_millis).await
}




pub struct ExclusiveUsbIngress<T: TrustedBackend> {
    protocol: crate::ctaphid::CtaphidProtocol,
    arbiter: IngressArbiter<T>,
    settling: bool,
}

impl<T: TrustedBackend> ExclusiveUsbIngress<T> {
    pub fn new(backend: T) -> Self {
        Self {
            protocol: crate::ctaphid::CtaphidProtocol::new(),
            arbiter: IngressArbiter::new(backend),
            settling: false,
        }
    }

    pub fn on_disconnect(&mut self) {
        self.protocol.reset();
        self.settling = self.arbiter.is_owned_by(USB_INGRESS);
        let _ = self.arbiter.cancel(USB_INGRESS);
    }
}


pub async fn run_exclusive_hid_ingress_loop<'d, D: Driver<'d>, T: TrustedBackend>(
    mut hid: HidReaderWriter<'d, D, REPORT_SIZE, REPORT_SIZE>,
    app: &mut ExclusiveUsbIngress<T>,
) -> ! {
    let ExclusiveUsbIngress {
        protocol,
        arbiter,
        settling,
    } = app;
    let mut report = [0; REPORT_SIZE];
    loop {
        if *settling {
            if arbiter.is_owned_by(USB_INGRESS) {
                let _ = arbiter.poll(USB_INGRESS);
            }
            *settling = arbiter.is_owned_by(USB_INGRESS) && !arbiter.finish_cancel(USB_INGRESS);
            if *settling {
                Timer::after_millis(POLL_INTERVAL_MS).await;
                continue;
            }
        }
        let failed = if let Either::Second(()) =
            select(hid.ready(), Timer::after_millis(POLL_INTERVAL_MS)).await
        {
            true
        } else {
            let event = select(hid.read(&mut report), Timer::after_millis(POLL_INTERVAL_MS)).await;
            let mut backend = arbiter.bind(USB_INGRESS);
            let response = match event {
                Either::First(Ok(REPORT_SIZE)) => {
                    protocol.handle_report_with_backend(&report, &mut backend)
                }
                Either::Second(()) => protocol.poll_with_backend(&mut backend),
                Either::First(Err(ReadError::Disabled)) => None,
                Either::First(_) => {
                    Timer::after_millis(POLL_INTERVAL_MS).await;
                    continue;
                }
            };
            let mut failed = matches!(event, Either::First(Err(ReadError::Disabled)));
            if let Some(response) = response {
                for packet in crate::ctaphid::framing::response_reports(response) {
                    if !matches!(
                        select(hid.write(&packet), Timer::after_millis(WRITE_STALL_MS)).await,
                        Either::First(Ok(()))
                    ) {
                        failed = true;
                        break;
                    }
                }
            }
            failed
        };
        if failed {
            protocol.reset();
            *settling = arbiter.is_owned_by(USB_INGRESS);
            let _ = arbiter.cancel(USB_INGRESS);
        }
    }
}


pub async fn run_hid_ingress_loop_with_delay<'d, D, A, F, W>(
    mut hid: HidReaderWriter<'d, D, REPORT_SIZE, REPORT_SIZE>,
    app: &mut A,
    delay: F,
) -> !
where
    D: Driver<'d>,
    A: UsbIngressReportApp,
    F: Fn(u64) -> W,
    W: core::future::Future<Output = ()>,
{
    let mut report = [0u8; REPORT_SIZE];
    loop {
        if let Either::Second(()) = select(hid.ready(), delay(POLL_INTERVAL_MS)).await {
            app.on_disconnect();
            continue;
        }
        if let Some(next) = app.current_report() {
            let next = *next;
            match select(hid.write(&next), delay(WRITE_STALL_MS)).await {
                Either::First(Ok(())) => app.advance_report(),
                Either::First(Err(_)) | Either::Second(()) => app.on_disconnect(),
            }
            continue;
        }
        match select(hid.read(&mut report), delay(POLL_INTERVAL_MS)).await {
            Either::First(Ok(REPORT_SIZE)) => app.handle_report(report),
            Either::First(Err(ReadError::Disabled)) => {
                app.on_disconnect();
                delay(POLL_INTERVAL_MS).await;
            }
            Either::First(Ok(_)) | Either::First(Err(_)) => delay(POLL_INTERVAL_MS).await,
            Either::Second(()) => app.poll(),
        }
    }
}
