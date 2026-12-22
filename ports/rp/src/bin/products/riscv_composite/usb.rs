
use super::*;
use core::cell::RefCell;
use critical_section::Mutex;
use manekey::{
    boundary::{mailbox::LocalMailboxTransport, mailbox_backend::MailboxTrustedBackend},
    ctaphid::trusted::{TrustedBackend, TrustedResult},
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply},
        ccid::CcidFrontend,
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    transport::usb::{ccid_bulk::CcidBulkAssembler, polling_ccid::PollingCcid},
};
#[cfg(feature = "riscv-composite-cyw43-experimental")]
use manekey_platform_support::composite_maintenance::ManagementFrontend;
use manekey_platform_support::maintenance_polling_usb::UsbHandler;
use usb_device::{
    bus::UsbBusAllocator,
    class_prelude::UsbClass,
    device::{StringDescriptors, UsbDevice, UsbDeviceBuilder, UsbDeviceState, UsbVidPid},
};
use usbd_hid::hid_class::HIDClass;
use zeroize::Zeroize;

const MESSAGE: usize = REQUEST + 12;
const HID: IngressId = IngressId::new(IngressKind::UsbHid, 0);
#[cfg(not(feature = "riscv-composite-usb-alarm1"))]
const USB_ALARM_BIT: u32 = 1;
#[cfg(feature = "riscv-composite-usb-alarm1")]
const USB_ALARM_BIT: u32 = 2;
type Backend = MailboxTrustedBackend<
    LocalMailboxTransport<'static, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
>;
static AP_PENDING: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "riscv-composite-cyw43-experimental")]
struct ReadyManagement;
#[cfg(feature = "riscv-composite-cyw43-experimental")]
impl ManagementFrontend for ReadyManagement {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        super::SERVICE_READY.load(Ordering::Acquire) && (&NATIVE).enqueue(operation, data)
    }
    fn cancel(&self) {
        (&NATIVE).cancel();
    }
    fn status(&self, owner: u16) -> Option<manekey::authorization::request_queue::Status> {
        (&NATIVE).status(owner)
    }
}
#[cfg(feature = "riscv-composite-cyw43-experimental")]
type Management = ReadyManagement;
#[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
type Management = &'static composite_maintenance::Shared;

fn management_busy() -> bool {
    #[cfg(feature = "riscv-composite-cyw43-experimental")]
    if !super::SERVICE_READY.load(Ordering::Acquire) {
        return true;
    }
    NATIVE_ACTIVE.load(Ordering::Acquire) || NATIVE.is_busy()
}
struct Gate(Backend);
impl TrustedBackend for Gate {
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if AP_BUSY.load(Ordering::Acquire) || management_busy() {
            TrustedResult::Busy
        } else {
            self.0.submit_cbor(request)
        }
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if AP_BUSY.load(Ordering::Acquire) || management_busy() {
            TrustedResult::Busy
        } else {
            self.0.submit_u2f(request)
        }
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        self.0.poll()
    }
    fn cancel(&mut self) -> bool {
        self.0.cancel()
    }
    fn is_busy(&self) -> bool {
        self.0.is_busy()
    }
}

struct Ap(apdu_mailbox::Frontend<'static, REQUEST, RESPONSE>);
impl Ap {
    fn observe(&self) {
        AP_PENDING.store(self.0.owns_pending(&()), Ordering::Release);
    }
}
impl ApduHandler<()> for Ap {
    fn handle_apdu<'a>(&'a mut self, context: &mut (), request: &[u8]) -> ApduOutcome<'a> {
        if FIDO_BUSY.load(Ordering::Acquire) || management_busy() {
            return ApduOutcome::Reply(ApduReply {
                status_word: 0x6985,
                data: &[],
            });
        }
        let result = self.0.handle_apdu(context, request);
        AP_PENDING.store(matches!(result, ApduOutcome::Deferred), Ordering::Release);
        result
    }
    fn poll_deferred<'a>(&'a mut self, context: &mut ()) -> Option<ApduReply<'a>> {
        let result = self.0.poll_deferred(context);
        if result.is_some() {
            AP_PENDING.store(false, Ordering::Release);
        }
        result
    }
    fn poll_cancel(&mut self, context: &mut ()) {
        self.0.poll_cancel(context);
        self.observe();
    }
    fn owns_pending(&self, context: &()) -> bool {
        self.0.owns_pending(context)
    }
    fn disconnect(&mut self, context: &mut ()) {
        self.0.disconnect(context);
        self.observe();
    }
    fn cancel_exchange(&mut self, context: &mut ()) {
        self.0.cancel_exchange(context);
        self.observe();
    }
}

struct State {
    device: UsbDevice<'static, hal::usb::UsbBus>,
    hid: HIDClass<'static, hal::usb::UsbBus>,
    ccid: PollingCcid<'static, hal::usb::UsbBus>,
    management: UsbHandler<Management>,
    arbiter: IngressArbiter<Gate>,
    reports: CtaphidReportFrontend,
    contact: CcidFrontend<Ap>,
    assembly: CcidBulkAssembler<MESSAGE>,
    output: [u8; MESSAGE],
    length: usize,
    sent: usize,
    zlp: bool,
    configured: bool,
    next_poll: u32,
    assembling_since: Option<u32>,
}
impl State {
    fn revoke(&mut self) {
        self.reports.on_link_lost(&mut self.arbiter, HID);
        self.contact.disconnect(&mut ());
        self.management.disconnect();
        self.clear_contact_output();
    }
    fn clear_contact_output(&mut self) {
        self.assembly.reset();
        self.assembling_since = None;
        self.output.zeroize();
        self.length = 0;
        self.sent = 0;
        self.zlp = false;
    }
    fn poll(&mut self) {
        self.device.poll(&mut [
            &mut self.hid as &mut dyn UsbClass<_>,
            &mut self.ccid,
            &mut self.management,
        ]);
        let configured = self.device.state() == UsbDeviceState::Configured;
        if self.configured && !configured {
            self.revoke();
        }
        self.configured = configured;
        if self.ccid.take_reset() {
            self.revoke();
        }
        if let Some((slot, sequence)) = self.ccid.take_abort() {
            self.contact.begin_abort(&mut (), slot, sequence);
            self.clear_contact_output();
        }
        if !configured {
            // A suspended USB link must still release its APDU reservation once
            // the worker acknowledges the disconnect and drains cancellation.
            self.contact.poll_cancel(&mut ());
            self.reports.poll(&mut self.arbiter, HID);
            FIDO_BUSY.store(self.arbiter.is_busy(), Ordering::Release);
            AP_BUSY.store(AP_PENDING.load(Ordering::Acquire), Ordering::Release);
            return;
        }
        if self.reports.current_report().is_none() {
            let mut report = [0; 64];
            if let Ok(64) = self.hid.pull_raw_output(&mut report) {
                self.reports.handle_report(&mut self.arbiter, HID, report);
            }
            report.zeroize();
        }
        FIDO_BUSY.store(self.arbiter.is_busy(), Ordering::Release);
        let time = now();
        if self.length == 0 && !self.zlp {
            let mut packet = [0; 64];
            if let Ok(length) = self.ccid.read(&mut packet) {
                match self.assembly.push(&packet[..length]) {
                    Ok(Some(message)) => {
                        self.length = self
                            .contact
                            .handle_message_or_defer(&mut (), message, &mut self.output)
                            .ok()
                            .flatten()
                            .unwrap_or(0);
                        self.sent = 0;
                        self.assembly.reset();
                        self.assembling_since = None;
                    }
                    Ok(None) => {
                        self.assembling_since.get_or_insert(time);
                    }
                    Err(_) => {
                        self.contact.disconnect(&mut ());
                        self.clear_contact_output();
                    }
                }
            }
            packet.zeroize();
        }
        if self
            .assembling_since
            .is_some_and(|start| time.wrapping_sub(start) >= 5000)
        {
            self.contact.disconnect(&mut ());
            self.clear_contact_output();
        }
        if time.wrapping_sub(self.next_poll) >= 20 {
            self.next_poll = time;
            self.reports.poll(&mut self.arbiter, HID);
            if self.length == 0 && !self.zlp {
                self.length = self
                    .contact
                    .poll(&mut (), &mut self.output)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                self.sent = 0;
            }
        }
        if let Some(report) = self.reports.current_report() {
            if self.hid.push_raw_input(report).is_ok() {
                self.reports.advance_report();
            }
        }
        if self.length > 0 {
            let end = (self.sent + 64).min(self.length);
            if let Ok(written) = self.ccid.write(&self.output[self.sent..end]) {
                self.sent += written;
                if self.sent == self.length {
                    self.zlp = self.length % 64 == 0;
                    self.length = 0;
                    self.output.zeroize();
                }
            }
        } else if self.zlp && self.ccid.write(&[]).is_ok() {
            self.zlp = false;
        }
        AP_BUSY.store(
            AP_PENDING.load(Ordering::Acquire)
                || self.length != 0
                || self.zlp
                || self.assembling_since.is_some(),
            Ordering::Release,
        );
        FIDO_BUSY.store(self.arbiter.is_busy(), Ordering::Release);
    }
}
static STATE: Mutex<RefCell<Option<State>>> = Mutex::new(RefCell::new(None));

#[cfg(feature = "riscv-composite-ble-ingress")]
pub(super) struct BleIngress {
    frontend: manekey::frontend::ble::BleFidoIngressFrontend,
}

#[cfg(feature = "riscv-composite-ble-ingress")]
#[allow(dead_code)]
impl BleIngress {
    pub(super) const fn new(max_fragment_len: usize) -> Self {
        Self {
            frontend: manekey::frontend::ble::BleFidoIngressFrontend::new(
                max_fragment_len,
                IngressId::new(IngressKind::Ble, 0),
            ),
        }
    }

    fn with_arbiter<R>(
        &mut self,
        run: impl FnOnce(
            &mut manekey::frontend::ble::BleFidoIngressFrontend,
            &mut IngressArbiter<Gate>,
        ) -> R,
    ) -> Option<R> {
        critical_section::with(|cs| {
            let mut state = STATE.borrow(cs).borrow_mut();
            let state = state.as_mut()?;
            let result = run(&mut self.frontend, &mut state.arbiter);
            FIDO_BUSY.store(state.arbiter.is_busy(), Ordering::Release);
            Some(result)
        })
    }
}

#[cfg(feature = "riscv-composite-ble-ingress")]
impl manekey::transport::ble::BleFidoProfileHandler for BleIngress {
    fn handle_control_point_write<const N: usize>(
        &mut self,
        fragment: &[u8],
        sink: &mut impl manekey::transport::ble::BleFidoFragmentSink,
    ) -> Result<usize, manekey::transport::ble::BleFidoError> {
        use manekey::transport::ble::BleFidoError;
        self.with_arbiter(|frontend, arbiter| {
            frontend
                .bind(arbiter)
                .handle_control_point_write::<N>(fragment, sink)
        })
        .unwrap_or(Err(BleFidoError::Busy))
    }

    fn poll_status<const N: usize>(
        &mut self,
        sink: &mut impl manekey::transport::ble::BleFidoFragmentSink,
    ) -> Result<usize, manekey::transport::ble::BleFidoError> {
        use manekey::transport::ble::BleFidoError;
        self.with_arbiter(|frontend, arbiter| frontend.bind(arbiter).poll_status::<N>(sink))
            .unwrap_or(Err(BleFidoError::Busy))
    }

    fn on_disconnect(&mut self) {
        self.with_arbiter(|frontend, arbiter| frontend.bind(arbiter).on_disconnect());
    }

    fn settle_disconnected_backend(&mut self) -> bool {
        self.with_arbiter(|frontend, arbiter| frontend.bind(arbiter).settle_disconnected_backend())
            .unwrap_or(false)
    }
}

pub(super) fn start(
    usb: hal::pac::USB,
    dpram: hal::pac::USB_DPRAM,
    clock: hal::clocks::UsbClock,
    resets: &mut hal::pac::RESETS,
) {
    static BUS: StaticCell<UsbBusAllocator<hal::usb::UsbBus>> = StaticCell::new();
    let bus = BUS.init(UsbBusAllocator::new(hal::usb::UsbBus::new(
        usb, dpram, clock, true, resets,
    )));
    let hid = HIDClass::new(
        bus,
        manekey_rp::platform::rp2350::riscv_usb::CTAPHID_REPORT_DESCRIPTOR,
        5,
    );
    let ccid = PollingCcid::new(bus, MESSAGE as u32);
    let device = UsbDeviceBuilder::new(bus, UsbVidPid(0xcafe, 0x4014))
        .strings(&[StringDescriptors::default()
            .manufacturer("ManeKey")
            .product("ManeKey Pico 2 RISC-V Composite")])
        .unwrap()
        .max_packet_size_0(64)
        .unwrap()
        .build();
    critical_section::with(|cs| {
        *STATE.borrow(cs).borrow_mut() = Some(State {
            device,
            hid,
            ccid,
            #[cfg(not(feature = "riscv-composite-cyw43-experimental"))]
            management: UsbHandler::new(&NATIVE),
            #[cfg(feature = "riscv-composite-cyw43-experimental")]
            management: UsbHandler::new(ReadyManagement),
            arbiter: IngressArbiter::new(Gate(Backend::new(LocalMailboxTransport::new(
                &FIDO_ENDPOINT,
            )))),
            reports: CtaphidReportFrontend::new(),
            contact: CcidFrontend::with_apdu(Ap(apdu_mailbox::Frontend::new(
                &AP_ENDPOINT,
                now,
                300_000,
            )
            .unwrap())),
            assembly: CcidBulkAssembler::new(),
            output: [0; MESSAGE],
            length: 0,
            sent: 0,
            zlp: false,
            configured: false,
            next_poll: now(),
            assembling_since: None,
        });
    });
    // Alarm 1 leaves alarm 0 available for the optional Embassy time driver.
    let timer = unsafe { &*hal::pac::TIMER0::ptr() };
    timer.intr().write(|w| unsafe { w.bits(USB_ALARM_BIT) });
    #[cfg(not(feature = "riscv-composite-usb-alarm1"))]
    timer
        .alarm0()
        .write(|w| unsafe { w.bits(timer.timerawl().read().bits().wrapping_add(1000)) });
    #[cfg(feature = "riscv-composite-usb-alarm1")]
    timer
        .alarm1()
        .write(|w| unsafe { w.bits(timer.timerawl().read().bits().wrapping_add(1000)) });
    timer
        .inte()
        .modify(|r, w| unsafe { w.bits(r.bits() | USB_ALARM_BIT) });
    unsafe {
        #[cfg(not(feature = "riscv-composite-usb-alarm1"))]
        hal::arch::interrupt_unmask(hal::pac::Interrupt::TIMER0_IRQ_0);
        #[cfg(feature = "riscv-composite-usb-alarm1")]
        hal::arch::interrupt_unmask(hal::pac::Interrupt::TIMER0_IRQ_1);
        hal::arch::interrupt_unmask(hal::pac::Interrupt::USBCTRL_IRQ);
        hal::arch::interrupt_enable();
    }
}
fn poll() {
    critical_section::with(|cs| {
        if let Some(state) = STATE.borrow(cs).borrow_mut().as_mut() {
            state.poll();
        }
    });
}
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
#[inline(never)]
extern "Rust" fn USBCTRL_IRQ() {
    poll();
}
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
#[inline(never)]
#[cfg(not(feature = "riscv-composite-usb-alarm1"))]
extern "Rust" fn TIMER0_IRQ_0() {
    let timer = unsafe { &*hal::pac::TIMER0::ptr() };
    timer.intr().write(|w| unsafe { w.bits(1) });
    poll();
    timer
        .alarm0()
        .write(|w| unsafe { w.bits(timer.timerawl().read().bits().wrapping_add(1000)) });
}
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
#[inline(never)]
#[cfg(feature = "riscv-composite-usb-alarm1")]
extern "Rust" fn TIMER0_IRQ_1() {
    let timer = unsafe { &*hal::pac::TIMER0::ptr() };
    timer.intr().write(|w| unsafe { w.bits(USB_ALARM_BIT) });
    poll();
    timer
        .alarm1()
        .write(|w| unsafe { w.bits(timer.timerawl().read().bits().wrapping_add(1000)) });
}
