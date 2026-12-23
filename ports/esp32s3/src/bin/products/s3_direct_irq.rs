




use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

use embassy_executor::SendSpawner;
use embassy_futures::join::join;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::Timer;
use embassy_usb::{
    Builder,
    class::hid::{Config as HidConfig, HidReaderWriter, State as HidState},
};
use esp_hal::usb::otg::embassy_usb_device::Driver;
use esp32s3::multi_transport::{MultiUsbFrontend, SelectedBackend};
use manekey::{
    ctaphid::descriptor::{CtaphidUsbDeviceInfo, POLL_MS, REPORT_DESCRIPTOR, REPORT_SIZE},
    frontend::{
        ccid::{CCID_RESPONSE_MAX, CcidApduHandler, CcidTransferWait},
        ingress::IngressArbiter,
    },
    transport::usb::{
        direct_ccid::DirectCcidLink,
        embassy::direct_ccid_wire::{self, DirectCcidAccess},
        embassy::{
            CcidIoBuffers, CcidUsbClass, CcidUsbControlHandle, CcidUsbState, run_hid_ingress_loop,
        },
    },
};
use static_cell::StaticCell;
use zeroize::Zeroize;

const MESSAGE: usize = CCID_RESPONSE_MAX;
static LINK: Mutex<CriticalSectionRawMutex, RefCell<DirectCcidLink<MESSAGE>>> =
    Mutex::new(RefCell::new(DirectCcidLink::new()));
static CONTROL: AtomicPtr<CcidUsbControlHandle<'static>> = AtomicPtr::new(core::ptr::null_mut());
static WIRE_BUSY: AtomicBool = AtomicBool::new(false);

struct Access;
impl DirectCcidAccess<MESSAGE> for Access {
    fn with_link<R>(f: impl FnOnce(&mut DirectCcidLink<MESSAGE>) -> R) -> R {
        LINK.lock(|cell| f(&mut cell.borrow_mut()))
    }
    fn publish_busy(busy: bool) {
        WIRE_BUSY.store(busy, Ordering::Release);
    }
    fn control_slot() -> &'static AtomicPtr<CcidUsbControlHandle<'static>> {
        &CONTROL
    }
}

pub(super) fn begin_commit() -> bool {
    direct_ccid_wire::begin_commit::<Access, MESSAGE>()
}
pub(super) fn request_live() -> bool {
    Access::with_link(|link| {
        link.running
            .is_some_and(|ticket| link.exchange.is_live(ticket))
    })
}

// The private builder below registers only a HID interface without a request
// handler and the critical-section protected CCID control state. Device and
// class move once to an IRQ on the same CPU and are never polled elsewhere.
struct IrqDevice(embassy_usb::UsbDevice<'static, Driver<'static>>);
unsafe impl Send for IrqDevice {}
struct IrqCcid(CcidUsbClass<'static, Driver<'static>>);
unsafe impl Send for IrqCcid {}

#[embassy_executor::task]
async fn usb_task(mut device: IrqDevice) {
    device.0.run().await
}
#[embassy_executor::task]
async fn wire_task(class: IrqCcid) {
    static HANDLE: StaticCell<Option<CcidUsbControlHandle<'static>>> = StaticCell::new();
    direct_ccid_wire::run::<_, Access, MESSAGE>(class.0, HANDLE.init(None)).await;
}

async fn service<H: CcidApduHandler<IngressArbiter<SelectedBackend>>>(
    app: &MultiUsbFrontend,
    buffers: &mut CcidIoBuffers<H>,
) -> ! {
    let (frontend, request, response) = buffers.direct_parts();
    loop {
        let events = Access::with_link(|link| {
            (
                core::mem::take(&mut link.reset),
                link.control_event.take(),
                link.bulk_event.take(),
            )
        });
        app.arbiter().lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            if events.0 {
                frontend.disconnect(&mut *arbiter);
            } else {
                if let Some((slot, sequence)) = events.1 {
                    frontend.begin_abort(&mut *arbiter, slot, sequence);
                }
                if let Some((slot, sequence)) = events.2 {
                    let frame = [0x72, 0, 0, 0, 0, slot, sequence, 0, 0, 0];
                    let _ = frontend.handle_message_or_defer(&mut *arbiter, &frame, response);
                    response.zeroize();
                }
            }
        });
        let pending = Access::with_link(|link| {
            let result = link
                .exchange
                .take_request(request)
                .expect("CCID request copy");
            if let Some((ticket, length)) = result {
                link.running = Some(ticket);
                link.wait = if frontend.is_active() {
                    CcidTransferWait::from_message(&request[..length])
                        .ok()
                        .flatten()
                } else {
                    None
                };
            }
            result
        });
        let (ticket, result) = if let Some((ticket, length)) = pending {
            let result = app.arbiter().lock(|cell| {
                frontend.handle_message_or_defer(
                    &mut *cell.borrow_mut(),
                    &request[..length],
                    response,
                )
            });
            request.zeroize();
            (
                Some(ticket),
                if frontend.has_deferred_response() {
                    result.map(|_| None)
                } else {
                    result
                },
            )
        } else if let Some(ticket) = Access::with_link(|link| link.running) {
            (
                Some(ticket),
                app.arbiter().lock(|cell| {
                    frontend.poll_with_extension(&mut *cell.borrow_mut(), response, false)
                }),
            )
        } else {
            app.arbiter()
                .lock(|cell| frontend.poll_cancel(&mut *cell.borrow_mut()));
            (None, Ok(None))
        };
        if let Some(ticket) = ticket {
            let owns = app
                .arbiter()
                .lock(|cell| frontend.owns_pending(&*cell.borrow()));
            let length = match result {
                Ok(Some(length)) => Some(length),
                Ok(None) if owns => None,
                Ok(None) if !Access::with_link(|link| link.exchange.is_live(ticket)) => Some(0),
                Ok(None) | Err(_) => {
                    app.arbiter()
                        .lock(|cell| frontend.disconnect(&mut *cell.borrow_mut()));
                    if app
                        .arbiter()
                        .lock(|cell| frontend.owns_pending(&*cell.borrow()))
                    {
                        None
                    } else {
                        Some(0)
                    }
                }
            };
            if let Some(length) = length {
                Access::with_link(|link| {
                    let _ = link.exchange.complete(ticket, &response[..length]);
                    link.running = None;
                    link.wait = None;
                    if !link.reset {
                        link.active = frontend.is_active();
                    }
                });
                response.zeroize();
            }
        }
        let pending = app
            .arbiter()
            .lock(|cell| frontend.owns_pending(&*cell.borrow()));
        Access::with_link(|link| {
            link.ap_pending = pending;
            Access::publish_busy(link.busy());
        });
        Timer::after_millis(1).await;
    }
}

pub(super) async fn run<H: CcidApduHandler<IngressArbiter<SelectedBackend>> + 'static>(
    driver: Driver<'static>,
    app: &mut MultiUsbFrontend,
    identity: &'static CtaphidUsbDeviceInfo,
    buffers: &'static mut CcidIoBuffers<H>,
    irq: SendSpawner,
) -> ! {
    static CONFIG: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 128]> = StaticCell::new();
    static HID_STATE: StaticCell<HidState> = StaticCell::new();
    static CCID_STATE: StaticCell<CcidUsbState<'static>> = StaticCell::new();
    let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
    config.manufacturer = Some(identity.manufacturer);
    config.product = Some(identity.product);
    config.serial_number = identity.serial_number;
    let mut builder = Builder::new(
        driver,
        config,
        CONFIG.init([0; 256]),
        BOS.init([0; 256]),
        &mut [],
        CONTROL_BUF.init([0; 128]),
    );
    let hid = HidReaderWriter::<_, REPORT_SIZE, REPORT_SIZE>::new(
        &mut builder,
        HID_STATE.init(HidState::new()),
        HidConfig {
            report_descriptor: REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: POLL_MS,
            max_packet_size: REPORT_SIZE as u16,
            hid_subclass: embassy_usb::class::hid::HidSubclass::No,
            hid_boot_protocol: embassy_usb::class::hid::HidBootProtocol::None,
        },
    );
    let ccid = CcidUsbClass::new(
        &mut builder,
        CCID_STATE.init(CcidUsbState::new()),
        REPORT_SIZE as u16,
        MESSAGE as u32,
    );
    let usb = builder.build();
    irq.spawn(usb_task(IrqDevice(usb)).unwrap());
    irq.spawn(wire_task(IrqCcid(ccid)).unwrap());
    // The HID frontend and arbiter are only accessed on this executor.
    let arbiter = app.arbiter();
    let service_app = MultiUsbFrontend::new(arbiter);
    join(
        run_hid_ingress_loop(hid, app),
        service(&service_app, buffers),
    )
    .await;
    unreachable!()
}
