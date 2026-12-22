use super::*;
use alloc::boxed::Box;
use embassy_futures::yield_now;
use manekey::boundary::{
    apdu_mailbox::{ApduEndpoint, Frontend, Shared, Worker},
    mailbox::CompactMailboxEndpoint,
};
use static_cell::StaticCell;

#[cfg(feature = "card-piv")]
type Handler = composition::BoxedPivHandler<APDU, APDU>;
#[cfg(feature = "card-piv")]
type Owner = manekey_platform_support::piv_only::PivOnly<
    Box<
        applications::Piv<
            MediaFlash,
            compact_entropy::SharedEntropy,
            Clock,
            manekey::crypto_service::rsa::NoRsa,
            BANK,
            OBJECTS,
        >,
    >,
>;
#[cfg(feature = "card-openpgp")]
type Handler = composition::BoxedOpenPgpHandler<APDU, APDU>;
#[cfg(feature = "card-openpgp")]
type Owner = manekey_platform_support::openpgp_only::OpenPgpOnly<
    Box<applications::OpenPgpEcc<MediaFlash, compact_entropy::SharedEntropy, BANK, OBJECTS>>,
>;

const WIRE: usize = APDU + 2;
type Endpoint = CompactMailboxEndpoint<WIRE, WIRE, WIRE>;
static MAILBOX: Shared<WIRE, WIRE, Endpoint> = Shared::with_endpoint(Endpoint::new());

fn clock_ms() -> u32 {
    clock::milliseconds() as u32
}

pub(super) fn run(bus: Bus, parts: composition::CardParts<Handler, Owner>) -> ! {
    static EXECUTOR: StaticCell<embassy_executor::Executor> = StaticCell::new();
    EXECUTOR
        .init_with(embassy_executor::Executor::new)
        .run(|spawner| {
            spawner.spawn(worker(parts).unwrap());
            spawner.spawn(usb(bus).unwrap());
        })
}

#[embassy_executor::task]
async fn worker(parts: composition::CardParts<Handler, Owner>) -> ! {
    let mut worker =
        Worker::<_, _, WIRE, WIRE, <Endpoint as ApduEndpoint>::Session<'static>, 0>::with_response_storage(
            parts.handler, parts.context,
        );
    loop {
        let _ = worker.pump(&MAILBOX, clock_ms);
        yield_now().await;
    }
}

#[embassy_executor::task]
async fn usb(bus: Bus) -> ! {
    let allocator = UsbBusAllocator::new(bus);
    let mut ccid = PollingCcid::new(&allocator, MESSAGE as u32);
    let mut device = UsbDeviceBuilder::new(&allocator, UsbVidPid(0xcafe, USB_PID))
        .usb_rev(usb_device::device::UsbRev::Usb200)
        .self_powered(true)
        .max_packet_size_0(64)
        .unwrap()
        .build();
    device.set_self_powered(true);
    let mut session =
        Session::<_, MESSAGE>::new(Frontend::new(&MAILBOX, clock_ms, 20_000).unwrap());
    let mut last_poll = clock::ticks();
    loop {
        device.poll(&mut [&mut ccid]);
        let configured = device.state() == UsbDeviceState::Configured;
        if ccid.service(&mut session, &mut (), configured).is_err() {
            session.disconnect(&mut ());
        }
        if configured
            && session.pending_packet().is_none()
            && clock::elapsed(last_poll) >= 5 * clock::TICKS_PER_MILLISECOND
        {
            last_poll = clock::ticks();
            let _ = session.poll(&mut ());
        }
        yield_now().await;
    }
}
