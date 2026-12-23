

use super::{AP_BUSY, FIDO_BUSY, Irqs, now};
use core::{cell::RefCell, sync::atomic::Ordering};
use embassy_futures::select::{Either, select};
use embassy_rp::{peripherals, usb::Driver};
use embassy_usb::class::hid::{HidBootProtocol, HidReaderWriter, HidSubclass, State};
use manekey::{
    ctaphid::{
        descriptor::REPORT_DESCRIPTOR,
        trusted::{TrustedBackend, TrustedResult},
    },
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply},
        ccid::CcidFrontend,
        ingress::IngressArbiter,
    },
    transport::usb::{
        ccid_bulk::CcidBulkAssembler,
        embassy::{
            CcidUsbClass, CcidUsbState, SharedUsbArbiter, UsbIngressFrontend, UsbIngressReportApp,
            run_hid_ingress_loop_with_delay,
        },
    },
};
use manekey_platform_support::composite_maintenance;
use static_cell::StaticCell;
use zeroize::Zeroize;



#[cfg(feature = "rp-composite-direct-role")]
#[path = "direct_usb.rs"]
pub(super) mod direct_io;

type UsbDriver = Driver<'static, peripherals::USB>;
type Hid = HidReaderWriter<'static, UsbDriver, 64, 64>;
type Backend = super::UsbBackend;
#[cfg(all(
    feature = "rp-composite-shared-arbiter-role",
    not(feature = "rp-composite-direct-role")
))]
type ArbiterMutex = embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
#[cfg(any(
    not(feature = "rp-composite-shared-arbiter-role"),
    feature = "rp-composite-direct-role"
))]
type ArbiterMutex = embassy_sync::blocking_mutex::raw::NoopRawMutex;
pub(super) type Arbiter = SharedUsbArbiter<Gate<Backend>, ArbiterMutex>;
#[cfg(all(
    feature = "rp-composite-shared-arbiter-role",
    not(feature = "rp-composite-direct-role")
))]
static SHARED_ARBITER: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<Option<&'static Arbiter>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None));



#[cfg(all(
    feature = "rp-composite-shared-arbiter-role",
    not(feature = "rp-composite-direct-role")
))]
pub(super) fn shared_arbiter() -> Option<&'static Arbiter> {
    SHARED_ARBITER.lock(|slot| slot.get())
}

#[cfg(all(
    feature = "rp-composite-shared-arbiter-role",
    not(feature = "rp-composite-direct-role"),
    not(feature = "rp-composite-tz-nonsecure-ble")
))]
pub(super) fn take_native_reserved() -> Option<(super::NativeRequest, bool)> {
    shared_arbiter()?.lock(|cell| {
        let request = super::NATIVE.take_mark_active(&super::NATIVE_ACTIVE)?;
        let busy = cell.borrow().is_busy() || AP_BUSY.load(Ordering::Acquire);
        Some((request, busy))
    })
}

#[cfg(all(
    feature = "rp-composite-shared-arbiter-role",
    feature = "rp-composite-direct-role"
))]
pub(super) fn take_native_reserved() -> Option<(super::NativeRequest, bool)> {
    cortex_m::interrupt::free(|_| {
        let request = super::NATIVE.take_mark_active(&super::NATIVE_ACTIVE)?;
        let busy = FIDO_BUSY.load(Ordering::Acquire)
            || AP_BUSY.load(Ordering::Acquire)
            || super::ble_ingress::direct_faulted();
        Some((request, busy))
    })
}























































































const MESSAGE: usize = trusted_boundary::APDU_RESPONSE_MAX as usize + 14;

async fn with_timeout<T>(
    millis: u64,
    future: impl core::future::Future<Output = T>,
) -> Result<T, ()> {
    match select(future, super::usb_delay(millis)).await {
        Either::First(value) => Ok(value),
        Either::Second(()) => Err(()),
    }
}

pub(super) struct Gate<B>(B);
impl<B: TrustedBackend> TrustedBackend for Gate<B> {
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        #[cfg(all(
            feature = "rp-composite-direct-role",
            feature = "rp-composite-cyw43-role"
        ))]
        if super::ble_ingress::direct_faulted() {
            return TrustedResult::Busy;
        }
        if AP_BUSY.load(Ordering::Acquire) || super::usb_management_busy() {
            TrustedResult::Busy
        } else {
            self.0.submit_cbor(request)
        }
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        #[cfg(all(
            feature = "rp-composite-direct-role",
            feature = "rp-composite-cyw43-role"
        ))]
        if super::ble_ingress::direct_faulted() {
            return TrustedResult::Busy;
        }
        if AP_BUSY.load(Ordering::Acquire) || super::usb_management_busy() {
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
struct Reports(UsbIngressFrontend<Gate<Backend>, ArbiterMutex>);
impl Reports {
    fn update_busy(&self) {
        self.0.arbiter().lock(|cell| {
            FIDO_BUSY.store(cell.borrow().is_busy(), Ordering::Release);
        });
    }
}
impl UsbIngressReportApp for Reports {
    fn handle_report(&mut self, report: [u8; 64]) {
        self.0.handle_report(report);
        self.update_busy();
    }
    fn poll(&mut self) {
        self.0.poll();
        self.update_busy();
    }
    fn current_report(&self) -> Option<&[u8; 64]> {
        self.0.current_report()
    }
    fn advance_report(&mut self) {
        self.0.advance_report();
    }
    fn on_disconnect(&mut self) {
        self.0.on_disconnect();
        self.update_busy();
    }
}
struct Ap {

    inner: super::UsbApduBackend,


    #[cfg(not(feature = "rp-composite-direct-role"))]
    fido: &'static Arbiter,
}
impl Ap {
    #[cfg(all(
        feature = "rp-composite-shared-arbiter-role",
        not(feature = "rp-composite-direct-role")
    ))]
    fn reserve_ap(&self) -> bool {
        self.fido.lock(|fido| {
            // FIDO admission checks AP_BUSY while holding this same arbiter.
            fido.borrow()
                .reserve_external(&AP_BUSY, super::usb_management_busy())
        })
    }
    #[cfg(feature = "rp-composite-direct-role")]
    fn reserve_ap(&self) -> bool {
        // The IRQ-side exchange already reserves AP_BUSY for this request.
        // Do not try to acquire that same reservation a second time.
        cortex_m::interrupt::free(|_| {
            #[cfg(feature = "rp-composite-cyw43-role")]
            if super::ble_ingress::direct_faulted() {
                return false;
            }
            AP_BUSY.load(Ordering::Acquire)
                && !FIDO_BUSY.load(Ordering::Acquire)
                && !super::usb_management_busy()
        })
    }
    #[cfg(not(any(
        feature = "rp-composite-shared-arbiter-role",
        feature = "rp-composite-direct-role"
    )))]
    fn fido_busy(&self) -> bool {
        self.fido.lock(|fido| fido.borrow().is_busy())
    }
    fn update_busy(&self) {
        #[cfg(all(
            not(any()                                      ),
            feature = "rp-composite-direct-role"
        ))]
        direct_io::refresh_busy(self.inner.owns_pending(&()));
        #[cfg(all(
            not(any()                                      ),
            not(feature = "rp-composite-direct-role")
        ))]
        AP_BUSY.store(self.inner.owns_pending(&()), Ordering::Release);


    }
}
impl ApduHandler<()> for Ap {
    fn handle_apdu<'a>(&'a mut self, c: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        #[cfg(any(
            feature = "rp-composite-shared-arbiter-role",
            feature = "rp-composite-direct-role"
        ))]
        let denied = !self.reserve_ap();
        #[cfg(not(any(
            feature = "rp-composite-shared-arbiter-role",
            feature = "rp-composite-direct-role"
        )))]
        let denied = super::usb_management_busy() || self.fido_busy();
        if denied {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: 0x6985,
            });
        }
        let result = self.inner.handle_apdu(c, command);
        if matches!(result, ApduOutcome::Deferred) {
            AP_BUSY.store(true, Ordering::Release);
        }
        #[cfg(all(
            feature = "rp-composite-shared-arbiter-role",
            not(feature = "rp-composite-direct-role")
        ))]
        if !matches!(result, ApduOutcome::Deferred) {
            AP_BUSY.store(false, Ordering::Release);
        }
        result
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut ()) -> Option<ApduReply<'a>> {
        // Worker completion is drained before another ingress can acquire the shared crypto context.
        let result = self.inner.poll_deferred(c);
        #[cfg(all(
            not(any()                                      ),
            not(feature = "rp-composite-direct-role")
        ))]
        if result.is_some() {
            AP_BUSY.store(false, Ordering::Release);
        }
        result
    }
    fn poll_cancel(&mut self, c: &mut ()) {
        self.inner.poll_cancel(c);
        self.update_busy();
    }
    fn owns_pending(&self, c: &()) -> bool {
        self.inner.owns_pending(c)
    }
    fn disconnect(&mut self, c: &mut ()) {
        self.inner.disconnect(c);
        self.update_busy();
    }
    fn cancel_exchange(&mut self, c: &mut ()) {
        self.inner.cancel_exchange(c);
        self.update_busy();
    }
}
struct Contact {
    frontend: CcidFrontend<Ap>,
    #[cfg(not(feature = "rp-composite-direct-role"))]
    assembly: CcidBulkAssembler<MESSAGE>,
    response: [u8; MESSAGE],
}

#[embassy_executor::task]
async fn usb_task(mut device: embassy_usb::UsbDevice<'static, UsbDriver>) {
    device.run().await
}
#[cfg(feature = "rp-composite-direct-role")]
struct IrqDevice(embassy_usb::UsbDevice<'static, UsbDriver>);
// This private constructor site registers only HID with no RequestHandler,
// atomic HID offsets, CS-locked CCID control, and CS-locked native management.
// Ownership moves once to core0's IRQ executor; the thread never polls the device.
#[cfg(feature = "rp-composite-direct-role")]
unsafe impl Send for IrqDevice {}
#[cfg(feature = "rp-composite-direct-role")]
#[embassy_executor::task]
async fn irq_usb_bootstrap(device: IrqDevice, hid: Hid) {
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    spawner.spawn(usb_task(device.0).unwrap());
    spawner.spawn(direct_hid_task(hid).unwrap());
}
#[cfg(feature = "rp-composite-direct-role")]
#[embassy_executor::task]
async fn direct_hid_task(hid: Hid) {
    // This arbiter and its RefCell belong only to this IRQ executor. The thread
    // checks FIDO_BUSY instead of borrowing them across execution contexts.
    static ARBITER: StaticCell<Arbiter> = StaticCell::new();
    let arbiter = ARBITER.init(SharedUsbArbiter::new(RefCell::new(IngressArbiter::new(
        Gate(super::usb_backend()),
    ))));
    #[cfg(feature = "rp-composite-cyw43-role")]
    {
        let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
        spawner.spawn(super::ble_ingress::direct_worker(arbiter).unwrap());
    }
    let mut reports = Reports(UsbIngressFrontend::new(arbiter));
    run_hid_ingress_loop_with_delay(hid, &mut reports, super::usb_delay).await
}
#[cfg(not(feature = "rp-composite-direct-role"))]
#[embassy_executor::task]
async fn hid_task(hid: Hid, arbiter: &'static Arbiter) {
    let mut reports = Reports(UsbIngressFrontend::new(arbiter));
    run_hid_ingress_loop_with_delay(hid, &mut reports, super::usb_delay).await
}
#[embassy_executor::task]
#[cfg(not(feature = "rp-composite-direct-role"))]
async fn ccid_task(mut class: CcidUsbClass<'static, UsbDriver>, contact: &'static mut Contact) {
    class.wait_connection().await;
    let (mut reader, mut writer, control) = class.split();
    let mut generation = control.reset_generation();
    let mut packet = [0; 64];
    let mut next_poll = now();
    loop {
        if generation != control.reset_generation() {
            contact.frontend.disconnect(&mut ());
            contact.assembly.reset();
            contact.response.zeroize();
            generation = control.reset_generation();
        }
        if let Some((slot, sequence)) = control.take_abort() {
            contact.frontend.begin_abort(&mut (), slot, sequence);
            contact.assembly.reset();
        }
        let mut response = None;
        match with_timeout(5, reader.read_packet(&mut packet)).await {
            Ok(Ok(n)) if generation == control.reset_generation() => {
                if let Some((slot, sequence)) = control.take_abort() {
                    contact.frontend.begin_abort(&mut (), slot, sequence);
                    contact.assembly.reset();
                }
                match contact.assembly.push(&packet[..n]) {
                    Ok(Some(message)) => {
                        response = contact
                            .frontend
                            .handle_message_or_defer(&mut (), message, &mut contact.response)
                            .ok()
                            .flatten();
                        contact.assembly.reset();
                    }
                    Err(_) => {
                        contact.frontend.disconnect(&mut ());
                        contact.assembly.reset();
                    }
                    Ok(None) => {}
                }
            }
            Ok(_) => {
                contact.frontend.disconnect(&mut ());
                contact.assembly.reset();
                super::usb_delay(10).await;
            }
            Err(_) => {}
        }
        packet.zeroize();
        if response.is_none() && (now().wrapping_sub(next_poll) as i32) >= 0 {
            response = contact
                .frontend
                .poll(&mut (), &mut contact.response)
                .ok()
                .flatten();
            next_poll = now().wrapping_add(100);
        }
        if let Some(n) = response {
            if generation != control.reset_generation()
                || !matches!(
                    with_timeout(3000, writer.write_message(&contact.response[..n])).await,
                    Ok(Ok(()))
                )
            {
                contact.frontend.disconnect(&mut ());
                contact.assembly.reset();
            }
        }
        contact.response.zeroize();
    }
}

#[embassy_executor::task]
pub async fn start(
    usb: embassy_rp::Peri<'static, peripherals::USB>,

) {
    // This task was spawned on USB_EXECUTOR and uses the spawner only on that executor.
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    static CONFIG: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL: StaticCell<[u8; 512]> = StaticCell::new();
    static HID_STATE: StaticCell<State> = StaticCell::new();
    static CCID_STATE: StaticCell<CcidUsbState<'static>> = StaticCell::new();
    static MAINTENANCE: StaticCell<composite_maintenance::UsbHandler<super::UsbManagement>> =
        StaticCell::new();
    let mut config = embassy_usb::Config::new(0xcafe, 0x4014);
    config.manufacturer = Some("ManeKey");
    config.product = Some(super::USB_PRODUCT);
    config.serial_number = Some("pico2-composite");
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    let mut builder = embassy_usb::Builder::new(
        Driver::new(usb, Irqs),
        config,
        CONFIG.init([0; 256]),
        BOS.init([0; 256]),
        MSOS.init([0; 256]),
        CONTROL.init([0; 512]),
    );
    let hid = HidReaderWriter::new(
        &mut builder,
        HID_STATE.init(State::new()),
        embassy_usb::class::hid::Config {
            hid_subclass: HidSubclass::No,
            hid_boot_protocol: HidBootProtocol::None,
            poll_ms: 5,
            max_packet_size: 64,
            request_handler: None,
            report_descriptor: REPORT_DESCRIPTOR,
        },
    );
    let ccid = CcidUsbClass::new(
        &mut builder,
        CCID_STATE.init(CcidUsbState::new()),
        64,
        MESSAGE as u32,
    );
    builder.handler(MAINTENANCE.init(composite_maintenance::UsbHandler(super::usb_management())));
    let device = builder.build();
    #[cfg(not(feature = "rp-composite-direct-role"))]
    static ARBITER: StaticCell<Arbiter> = StaticCell::new();
    #[cfg(not(feature = "rp-composite-direct-role"))]
    let arbiter = ARBITER.init(SharedUsbArbiter::new(RefCell::new(IngressArbiter::new(
        Gate(super::usb_backend()),
    ))));
    #[cfg(all(
        feature = "rp-composite-shared-arbiter-role",
        not(feature = "rp-composite-direct-role")
    ))]
    SHARED_ARBITER.lock(|slot| {
        assert!(slot.get().is_none());
        slot.set(Some(arbiter));
    });




    // Each ingress owns its reply storage. Keep large buffers out of moved
    // task arguments: embassy's task construction otherwise duplicates them on
    // the USB executor's bounded core1 stack.

























    static CONTACT: StaticCell<Contact> = StaticCell::new();
    let contact = CONTACT.init(Contact {
        frontend: CcidFrontend::with_apdu(Ap {

            inner: super::usb_apdu_backend(),






            #[cfg(not(feature = "rp-composite-direct-role"))]
            fido: arbiter,
        }),
        #[cfg(not(feature = "rp-composite-direct-role"))]
        assembly: CcidBulkAssembler::new(),
        response: [0; MESSAGE],
    });
    #[cfg(not(feature = "rp-composite-direct-role"))]
    {
        spawner.spawn(hid_task(hid, arbiter).unwrap());
        spawner.spawn(usb_task(device).unwrap());
        spawner.spawn(ccid_task(ccid, contact).unwrap());
    }
    #[cfg(feature = "rp-composite-direct-role")]
    {
        use embassy_rp::interrupt::{InterruptExt, Priority};
        embassy_rp::interrupt::SWI_IRQ_0.set_priority(Priority::P2);
        let io = super::USB_EXECUTOR.start(rp_pac::Interrupt::SWI_IRQ_0);
        io.spawn(irq_usb_bootstrap(IrqDevice(device), hid).unwrap());
        io.spawn(direct_io::io_task(ccid).unwrap());
        spawner.spawn(direct_io::service_task(contact).unwrap());
    }
}
