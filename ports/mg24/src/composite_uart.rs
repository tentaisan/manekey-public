

use crate::composite_existing::{self, Existing, RoutedApdu};
use core::sync::atomic::AtomicBool;
use manekey::{
    ctaphid::trusted::TrustedBackend,
    frontend::{
        apdu::ExternalApduBackend,
        chunk_usb_link::ChunkUsbLink,
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind, external_apdu::FidoGate},
        interconnect_mux::{FrameMux, Route},
    },
    transport::{
        interconnect::chunk::FRAME_MAX,
        samd11_bridge::{Samd11CtaphidBridge, Samd11CtaphidBridgeInput},
    },
};
use manekey_platform_support::object_media::Flash;


pub const CCID_BUFFER_BYTES: usize = 2048;

pub const BOUNDARY_APDU_REQUEST_BYTES: usize = CCID_BUFFER_BYTES;

pub const BOUNDARY_APDU_RESPONSE_BYTES: usize = 514;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Protocol,
    Stopped,
}












































































































#[derive(Clone, Copy)]
enum Flight {
    Legacy,
    Chunk,
}

#[derive(Default)]
struct ReportPollCadence {
    last_ms: Option<u64>,
    observed_ms: Option<u64>,
}
impl ReportPollCadence {
    fn due(&mut self, now: u64, output_pending: bool) -> Result<bool, Error> {
        if self.observed_ms.is_some_and(|previous| now < previous) {
            return Err(Error::Stopped);
        }
        self.observed_ms = Some(now);
        match self.last_ms {
            None => { self.last_ms = Some(now); Ok(false) }
            Some(last) if now - last >= 100 && !output_pending => {
                self.last_ms = Some(now);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}



pub struct BackendSession<'a, 'b, T: TrustedBackend, B, const N: usize = 512> {
    ble: crate::ble_session::Session<{ crate::ble_session::COMPOSITE_FRAGMENTS }>,
    arbiter: IngressArbiter<FidoGate<'a, T>>,
    link: ChunkUsbLink<'b, RoutedApdu<B, N>>,
    frames: FrameMux,
    legacy: Samd11CtaphidBridge,
    reports: CtaphidReportFrontend,
    report_clock_ms: fn() -> u64,
    report_poll_cadence: ReportPollCadence,
    flight: Option<Flight>,
    sequence: u16,
}
pub type Session<'a, 'b, F, E, C, T, R = manekey::crypto_service::rsa::NoRsa> =
    BackendSession<'a, 'b, T, Existing<F, E, C, R>>;

#[cfg(any(test, all(feature = "composite-tz-frontend-offline", target_arch = "arm")))]
fn settle_ble_generation_if_idle<T: TrustedBackend, const F: usize>(
    ble: &mut crate::ble_session::Session<F>, arbiter: &IngressArbiter<FidoGate<'_, T>>,
) -> bool {
    if !ble.can_settle_idle_generation() { return false; }
    ble.settle_idle_generation(!arbiter.is_busy())
}




#[cfg(all(feature = "composite-tz-frontend-offline", target_arch = "arm"))]
impl<B: ExternalApduBackend, const N: usize> BackendSession<'_, '_, manekey::boundary::arm_gateway::ArmSharedGatewayBackend<'_>, B, N> {
    pub(crate) fn settle_ble_generation_if_shared_idle(&mut self) -> bool {
        settle_ble_generation_if_idle(&mut self.ble, &self.arbiter)
    }
}

impl<'a, 'b, F, E, C, T, R> Session<'a, 'b, F, E, C, T, R>
where
    F: Flash + Clone,
    E: manekey::crypto_service::entropy::EntropySource,
    C: manekey::authorization::AuthorizationClock,
    T: TrustedBackend,
    R: manekey::crypto_service::rsa::RsaPrivateOperations,
{


    pub fn new(
        fido: T,
        reservation: &'a AtomicBool,
        apps: Existing<F, E, C, R>,
        hid_request: &'b mut [u8],
        hid_response: &'b mut [u8],
        ccid_request: &'b mut [u8],
        ccid_response: &'b mut [u8],
        report_clock_ms: fn() -> u64,
    ) -> Self {
        Self::with_backend(fido, reservation, apps, hid_request, hid_response,
            ccid_request, ccid_response, report_clock_ms)
    }
}

impl<'a, 'b, T: TrustedBackend, B: ExternalApduBackend, const N: usize> BackendSession<'a, 'b, T, B, N> {


    #[allow(clippy::too_many_arguments)]
    pub fn init_in_place<'d>(
        destination: &'d mut core::mem::MaybeUninit<Self>,
        fido: T,
        reservation: &'a AtomicBool,
        apps: B,
        hid_request: &'b mut [u8],
        hid_response: &'b mut [u8],
        ccid_request: &'b mut [u8],
        ccid_response: &'b mut [u8],
        report_clock_ms: fn() -> u64,
    ) -> &'d mut Self {
        let pointer = destination.as_mut_ptr();


        unsafe {
            let ble = &mut *core::ptr::addr_of_mut!((*pointer).ble)
                .cast::<core::mem::MaybeUninit<crate::ble_session::Session<{ crate::ble_session::COMPOSITE_FRAGMENTS }>>>();
            crate::ble_session::Session::init_in_place(ble);
            core::ptr::addr_of_mut!((*pointer).arbiter).write(IngressArbiter::new(FidoGate::new(fido, reservation)));
            let link = &mut *core::ptr::addr_of_mut!((*pointer).link)
                .cast::<core::mem::MaybeUninit<ChunkUsbLink<'b, RoutedApdu<B, N>>>>();
            ChunkUsbLink::init_with(link, hid_request, hid_response, 0,
                ccid_request, ccid_response, |slot| {
                    manekey::frontend::ingress::external_apdu::ccid_three_app_router_in_place(slot, apps)
                });
            let frames = &mut *core::ptr::addr_of_mut!((*pointer).frames)
                .cast::<core::mem::MaybeUninit<FrameMux>>();
            FrameMux::init_in_place(frames);
            core::ptr::addr_of_mut!((*pointer).legacy).write(Samd11CtaphidBridge::new());
            core::ptr::addr_of_mut!((*pointer).reports).write(CtaphidReportFrontend::new());
            core::ptr::addr_of_mut!((*pointer).report_clock_ms).write(report_clock_ms);
            core::ptr::addr_of_mut!((*pointer).report_poll_cadence).write(ReportPollCadence::default());
            core::ptr::addr_of_mut!((*pointer).flight).write(None);
            core::ptr::addr_of_mut!((*pointer).sequence).write(0);
            destination.assume_init_mut()
        }
    }

    pub fn with_backend(
        fido: T,
        reservation: &'a AtomicBool,
        apps: B,
        hid_request: &'b mut [u8],
        hid_response: &'b mut [u8],
        ccid_request: &'b mut [u8],
        ccid_response: &'b mut [u8],
        report_clock_ms: fn() -> u64,
    ) -> Self {
        let (arbiter, apdu) = composite_existing::bind_backend_with_capacity(fido, reservation, apps);
        Self {
            ble: crate::ble_session::Session::new(),
            arbiter,
            link: ChunkUsbLink::new(
                hid_request,
                hid_response,
                0,
                ccid_request,
                ccid_response,
                apdu,
            ),
            frames: FrameMux::new(),
            legacy: Samd11CtaphidBridge::new(),
            reports: CtaphidReportFrontend::new(),
            report_clock_ms,
            report_poll_cadence: ReportPollCadence::default(),
            flight: None,
            sequence: 0,
        }
    }
    fn ingress() -> IngressId {
        IngressId::new(IngressKind::UsbHid, 0)
    }
    fn poll_reports_if_due(&mut self) -> Result<(), Error> {
        let now = (self.report_clock_ms)();
        match self.report_poll_cadence.due(now, self.reports.current_report().is_some()) {
            Err(error) => {
                self.fault();
                return Err(error);
            }
            Ok(true) => {
                self.reports.poll(&mut self.arbiter, Self::ingress());
            }
            Ok(false) => {}
        }
        Ok(())
    }
    pub fn ble_event(
        &mut self,
        event: crate::ble_event::NormalizedEvent,
        payload: &[u8],
        handles: crate::ble_gatt::Handles,
    ) -> crate::ble_link::Delivery {
        self.ble.event(event, payload, handles)
    }
    pub fn ble_needs_stage(&self) -> bool {
        self.ble.needs_stage()
    }
    pub fn ble_flush_one_if_idle<X>(&mut self, transmit: impl FnMut(&[u8]) -> Result<bool, X>) -> Option<Result<bool, X>> {
        self.ble.flush_one_if_idle(transmit)
    }
    #[cfg(feature = "composite-rtos-candidate")]
    pub fn ble_generation(&self) -> u32 {
        self.ble.link_generation()
    }
    pub fn ble_pump<X>(
        &mut self,
        transmit: impl FnMut(&[u8]) -> Result<bool, X>,
    ) -> Result<bool, crate::ble_session::PumpError<X>> {
        let ingress = IngressId::new(IngressKind::Ble, 0);
        self.ble.pump(&mut self.arbiter.bind(ingress), transmit)
    }




    pub fn ble_stage(
        &mut self,
    ) -> Result<crate::ble_session::Staged<'_, { crate::ble_session::COMPOSITE_FRAGMENTS }>, manekey::transport::ble::BleFidoError> {
        let ingress = IngressId::new(IngressKind::Ble, 0);
        self.ble.stage(&mut self.arbiter.bind(ingress))
    }
    fn fault(&mut self) {
        self.reports
            .on_link_lost(&mut self.arbiter, Self::ingress());
        self.link.disconnect(&mut self.arbiter);
        self.frames.quarantine();
        self.flight = None;
    }


    pub fn link_fault(&mut self) {
        self.fault();
    }
    pub fn needs_queue_drain(&self) -> bool {
        self.link.needs_queue_drain()
    }

    pub fn uart_needs_poll(&self) -> bool {
        self.frames.is_quarantined() || self.flight.is_some()
            || self.reports.needs_poll() || self.arbiter.is_owned_by(Self::ingress())
            || self.link.needs_poll()
    }


    pub fn receive(&mut self, byte: u8, scratch: &mut [u8; FRAME_MAX]) -> Result<(), Error> {
        if self.frames.is_quarantined() {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if self.link.needs_queue_drain() {
            return Ok(());
        }
        let frame = match self.frames.push(byte, scratch) {
            Ok(value) => value,
            Err(_) => {
                self.fault();
                return Err(Error::Protocol);
            }
        };
        let Some((route, len)) = frame else {
            return Ok(());
        };
        for &item in &scratch[..len] {
            if route == Route::LegacyCtaphid {
                match self.legacy.push_link_byte(item) {
                    Ok(Some(Samd11CtaphidBridgeInput::Report(report))) => self
                        .reports
                        .handle_report(&mut self.arbiter, Self::ingress(), *report),
                    Ok(Some(Samd11CtaphidBridgeInput::LinkReset)) => self
                        .reports
                        .on_link_lost(&mut self.arbiter, Self::ingress()),
                    Ok(Some(Samd11CtaphidBridgeInput::Poll)) => {
                        self.poll_reports_if_due()?
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.fault();
                        return Err(Error::Protocol);
                    }
                }
            } else if self.link.receive_byte(&mut self.arbiter, item).is_err() {
                self.fault();
                return Err(Error::Protocol);
            }
        }
        Ok(())
    }

    pub fn poll_output(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if self.frames.is_quarantined() {
            return Err(Error::Stopped);
        }
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        self.poll_reports_if_due()?;
        if let Some(report) = self.reports.current_report() {
            let len = self
                .legacy
                .encode_report(self.sequence, report, output)
                .map_err(|_| Error::Protocol)?;
            self.flight = Some(Flight::Legacy);
            return Ok(len);
        }
        let len = match self.link.poll(&mut self.arbiter, output) {
            Ok(len) => len,
            Err(_) => {
                self.fault();
                return Err(Error::Protocol);
            }
        };
        if len != 0 {
            self.flight = Some(Flight::Chunk);
        }
        Ok(len)
    }

    pub fn sent(&mut self) -> Result<(), Error> {
        match self.flight.take().ok_or(Error::Protocol)? {
            Flight::Legacy => {
                self.reports.advance_report();
                self.sequence = self.sequence.wrapping_add(1);
                Ok(())
            }
            Flight::Chunk => match self.link.sent() {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.fault();
                    Err(Error::Protocol)
                }
            },
        }
    }


    pub fn drained_after_idle(&mut self) -> Result<(), Error> {
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if self.link.needs_queue_drain() {
            self.frames.wipe();
            self.link.queues_drained();
        }
        if self.frames.is_quarantined() {
            self.reports.poll(&mut self.arbiter, Self::ingress());
            if self.arbiter.is_owned_by(Self::ingress()) {
                return Err(Error::Busy);
            }
            self.link
                .restart_after_cleanup(&mut self.arbiter)
                .map_err(|_| Error::Busy)?;
            self.legacy = Samd11CtaphidBridge::new();
            self.frames.resume_after_idle();
        } else if self.frames.is_receiving() {
            self.frames.wipe();
        }
        Ok(())
    }
}
