use super::{Bus, Dispatcher, stopped};
use core::sync::atomic::AtomicBool;
use embassy_futures::yield_now;
use manekey::{
    boundary::{
        copied_mailbox::CopiedBackendWorker,
        mailbox::{CompactMailboxEndpoint, CompactMailboxTransport},
        mailbox_backend::MailboxTrustedBackend,
    },
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX},
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
    },
    transport::usb::polling_hid::PollingHid,
};
use manekey_ch32x035::clock;
use static_cell::StaticCell;
use usb_device::{bus::UsbBusAllocator, prelude::*};

const REQUEST: usize = TRUSTED_REQUEST_MAX;
const RESPONSE: usize = TRUSTED_RESPONSE_MAX;
const STORAGE: usize = if REQUEST > RESPONSE {
    REQUEST
} else {
    RESPONSE
};
static MAILBOX: CompactMailboxEndpoint<REQUEST, RESPONSE, STORAGE> = CompactMailboxEndpoint::new();
static CANCEL: AtomicBool = AtomicBool::new(false);

pub(super) fn run(bus: Bus, dispatcher: &'static mut Dispatcher) -> ! {
    static EXECUTOR: StaticCell<embassy_executor::Executor> = StaticCell::new();
    EXECUTOR
        .init_with(embassy_executor::Executor::new)
        .run(|spawner| {
            spawner.spawn(worker(dispatcher).unwrap());
            spawner.spawn(usb(bus).unwrap());
        })
}

#[embassy_executor::task]
async fn worker(dispatcher: &'static mut Dispatcher) -> ! {
    let mut worker = CopiedBackendWorker::new(dispatcher).with_cancellation_signal(&CANCEL);
    loop {
        if worker.pump_once(&MAILBOX).is_err() {
            stopped();
        }
        yield_now().await;
    }
}

#[embassy_executor::task]
async fn usb(bus: Bus) -> ! {
    let allocator = UsbBusAllocator::new(bus);
    let mut hid = PollingHid::new(&allocator);
    let mut device = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, 0x4014))
        .usb_rev(usb_device::device::UsbRev::Usb200)
        .self_powered(true)
        .max_packet_size_0(64)
        .unwrap_or_else(|_| stopped())
        .build();
    device.set_self_powered(true);
    let backend = MailboxTrustedBackend::new(CompactMailboxTransport::new(&MAILBOX))
        .with_cancellation_signal(&CANCEL);
    let mut arbiter = IngressArbiter::new(backend);
    let mut frontend = CtaphidReportFrontend::new();
    const INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);
    let mut configured = false;
    let mut poll_ms = clock::milliseconds() as u32;
    let mut report = [0; 64];
    loop {
        device.poll(&mut [&mut hid]);
        let current = device.state() == UsbDeviceState::Configured;
        if hid.take_reset() || (configured && !current) {
            frontend.on_link_lost(&mut arbiter, INGRESS);
        }
        configured = current;
        if configured {
            frontend.service_turn(
                &mut arbiter,
                INGRESS,
                &mut report,
                &mut poll_ms,
                |report| hid.read(report) == Ok(64),
                || clock::milliseconds() as u32,
                |report| hid.write(report) == Ok(64),
            );
        } else {
            frontend.poll(&mut arbiter, INGRESS);
        }
        yield_now().await;
    }
}
