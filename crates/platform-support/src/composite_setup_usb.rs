


use crate::{
    composite_maintenance::Shared,
    composite_setup_frame::{Outcome, SetupFrame},
};
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_usb::{
    Handler,
    class::hid::{HidReader, HidReaderWriter, HidWriter, ReadError},
    driver::Driver,
};
use zeroize::{Zeroize, Zeroizing};

pub const REPORT_LEN: usize = 64;


pub fn poll_bound_write<F: Future<Output = Result<(), embassy_usb::driver::EndpointError>>>(
    generation: u32,
    process: &mut impl FnMut(u32, &mut dyn FnMut()) -> bool,
    mut future: Pin<&mut F>,
    cx: &mut Context<'_>,
) -> Poll<Result<(), embassy_usb::driver::EndpointError>> {
    let mut result = None;
    if !process(generation, &mut || result = Some(future.as_mut().poll(cx))) {
        return Poll::Ready(Err(embassy_usb::driver::EndpointError::Disabled));
    }
    result.unwrap_or(Poll::Ready(Err(
        embassy_usb::driver::EndpointError::Disabled,
    )))
}
pub const REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
    0x09, 0x01, 0x81, 0x02, 0x95, 0x40, 0x09, 0x01, 0x91, 0x02, 0xc0,
];

pub struct UsbHandler<'a, M: RawMutex> {
    pub shared: &'a Shared<M>,
    pub disconnected: &'a AtomicBool,
}
impl<M: RawMutex> UsbHandler<'_, M> {
    fn disconnect(&self) {
        self.disconnected.store(true, Ordering::Release);
        self.shared.cancel();
    }
}
impl<M: RawMutex> Handler for UsbHandler<'_, M> {
    fn reset(&mut self) {
        self.disconnect();
    }
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            self.disconnect();
        }
    }
    fn configured(&mut self, configured: bool) {
        if !configured {
            self.disconnect();
        }
    }
}

fn clear_disconnect<M: RawMutex>(
    _shared: &Shared<M>,
    disconnected: &AtomicBool,
    frame: &mut SetupFrame,
    report: &mut [u8; REPORT_LEN],
    receiving: &mut bool,
) -> bool {
    if !disconnected.swap(false, Ordering::AcqRel) {
        return false;
    }
    report.zeroize();
    // The handler already revoked the old generation. Do not cancel a request
    // which may have been submitted after that event.
    frame.abandon();
    *receiving = false;
    true
}

trait ReportIo {
    async fn read(&mut self, report: &mut [u8; REPORT_LEN]) -> Result<usize, ReadError>;
    async fn write(&mut self, report: &[u8; REPORT_LEN]) -> bool;
    fn generation(&self) -> u32 {
        0
    }
    fn driver_clears_disconnect(&self) -> bool {
        false
    }
    fn discard_unread(&mut self, _: u32) {}
    fn discard_failed(&self) -> bool {
        false
    }
    fn bind_write(&mut self, _: u32) -> bool {
        true
    }
    fn finish(&mut self, _: u32, _: manekey::authorization::request_queue::Ticket) -> bool {
        false
    }
    fn process_if_current(&mut self, generation: u32, action: &mut dyn FnMut()) -> bool {
        if self.generation() != generation {
            return false;
        }
        action();
        true
    }
}

struct HidIo<'d, D: Driver<'d>, F, G, H, B, L> {
    reader: HidReader<'d, D, REPORT_LEN>,
    writer: HidWriter<'d, D, REPORT_LEN>,
    discard: F,
    generation: G,
    driver_clears_disconnect: bool,
    discard_failed: bool,
    process: H,
    bind: B,
    finish: L,
}
fn discard_is_fatal(success: bool, requested: u32, current: u32) -> bool {
    !success && requested == current
}
impl<
    'd,
    D: Driver<'d>,
    F: FnMut(u32) -> bool,
    G: Fn() -> u32,
    H: FnMut(u32, &mut dyn FnMut()) -> bool,
    B: FnMut(u32) -> bool,
    L: FnMut(u32, manekey::authorization::request_queue::Ticket) -> bool,
> ReportIo for HidIo<'d, D, F, G, H, B, L>
{
    async fn read(&mut self, report: &mut [u8; REPORT_LEN]) -> Result<usize, ReadError> {
        self.reader.read(report).await
    }
    async fn write(&mut self, report: &[u8; REPORT_LEN]) -> bool {
        self.writer.write(report).await.is_ok()
    }
    fn generation(&self) -> u32 {
        (self.generation)()
    }
    fn driver_clears_disconnect(&self) -> bool {
        self.driver_clears_disconnect
    }
    fn discard_unread(&mut self, generation: u32) {
        let success = (self.discard)(generation);
        self.discard_failed |= discard_is_fatal(success, generation, (self.generation)());
    }
    fn discard_failed(&self) -> bool {
        self.discard_failed
    }
    fn bind_write(&mut self, generation: u32) -> bool {
        (self.bind)(generation)
    }
    fn finish(
        &mut self,
        generation: u32,
        ticket: manekey::authorization::request_queue::Ticket,
    ) -> bool {
        (self.finish)(generation, ticket)
    }
    fn process_if_current(&mut self, generation: u32, action: &mut dyn FnMut()) -> bool {
        (self.process)(generation, action)
    }
}



pub async fn run<'d, D: Driver<'d>, M: RawMutex>(
    hid: HidReaderWriter<'d, D, REPORT_LEN, REPORT_LEN>,
    shared: &Shared<M>,
    disconnected: &AtomicBool,
) {
    run_with_discard(hid, shared, disconnected, || {}).await;
}




pub async fn run_with_discard<'d, D: Driver<'d>, M: RawMutex>(
    hid: HidReaderWriter<'d, D, REPORT_LEN, REPORT_LEN>,
    shared: &Shared<M>,
    disconnected: &AtomicBool,
    mut discard: impl FnMut(),
) {
    let (reader, writer) = hid.split();
    run_io(
        &mut HidIo {
            reader,
            writer,
            discard: |_| {
                discard();
                true
            },
            generation: || 0,
            driver_clears_disconnect: false,
            discard_failed: false,
            process: |_, action: &mut dyn FnMut()| {
                action();
                true
            },
            bind: |_| true,
            finish: |_, _| false,
        },
        shared,
        disconnected,
    )
    .await;
}












pub async fn run_with_generation<'d, D: Driver<'d>, M: RawMutex>(
    hid: HidReaderWriter<'d, D, REPORT_LEN, REPORT_LEN>,
    shared: &Shared<M>,
    disconnected: &AtomicBool,
    generation: impl Fn() -> u32,
    discard: impl FnMut(u32) -> bool,
    process: impl FnMut(u32, &mut dyn FnMut()) -> bool,
    bind: impl FnMut(u32) -> bool,
    finish: impl FnMut(u32, manekey::authorization::request_queue::Ticket) -> bool,
) {
    let (reader, writer) = hid.split();
    run_io(
        &mut HidIo {
            reader,
            writer,
            discard,
            generation,
            driver_clears_disconnect: true,
            discard_failed: false,
            process,
            bind,
            finish,
        },
        shared,
        disconnected,
    )
    .await;
}

async fn run_io<M: RawMutex>(
    io: &mut impl ReportIo,
    shared: &Shared<M>,
    disconnected: &AtomicBool,
) {
    let mut report = Zeroizing::new([0u8; REPORT_LEN]);
    let mut frame = SetupFrame::new();
    let mut receiving = false;
    let mut generation = io.generation();
    let mut success_reported = None;
    macro_rules! discard {
        () => {{
            io.discard_unread(generation);
            if io.discard_failed() {
                report.zeroize();
                frame.disconnect(shared);
                return;
            }
        }};
    }
    loop {
        if clear_disconnect(
            shared,
            disconnected,
            &mut frame,
            &mut report,
            &mut receiving,
        ) {
            if !io.driver_clears_disconnect() {
                discard!();
            }
            generation = io.generation();
            success_reported = None;
        }
        let event = select(io.read(&mut report), embassy_time::Timer::after_secs(30)).await;
        if clear_disconnect(
            shared,
            disconnected,
            &mut frame,
            &mut report,
            &mut receiving,
        ) {
            if !io.driver_clears_disconnect() {
                discard!();
            }
            generation = io.generation();
            success_reported = None;
            continue;
        }
        if generation != io.generation() {
            report.zeroize();
            frame.abandon();
            receiving = false;
            discard!();
            generation = io.generation();
            success_reported = None;
            continue;
        }
        match event {
            Either::Second(_) => {
                report.zeroize();
                if receiving {
                    frame.abandon();
                    receiving = false;
                    discard!();
                }
            }
            Either::First(Err(error)) => {
                report.zeroize();
                success_reported = None;
                if error == ReadError::Disabled {
                    frame.disconnect(shared);
                    if !io.driver_clears_disconnect() {
                        discard!();
                    }
                } else {
                    frame.abandon();
                    discard!();
                }
                receiving = false;
                embassy_time::Timer::after_millis(10).await;
            }
            Either::First(Ok(size)) => {
                let mut result = None;
                let current = io.process_if_current(generation, &mut || {
                    result = Some(if size == REPORT_LEN {
                        frame.push_report(shared, &mut report)
                    } else {
                        report.zeroize();
                        frame.abandon();
                        Outcome::Rejected
                    });
                });
                if !current {
                    report.zeroize();
                    frame.abandon();
                    receiving = false;
                    generation = io.generation();
                    success_reported = None;
                    continue;
                }
                let Some(mut result) = result else {
                    report.zeroize();
                    if generation == io.generation() {
                        frame.disconnect(shared);
                    } else {
                        frame.abandon();
                    }
                    discard!();
                    return;
                };
                if result == Outcome::Finish {
                    let (_, _, current_ticket) = shared.composite_setup_observation();
                    if let Some((reported_generation, ticket)) = success_reported {
                        if reported_generation == generation
                            && current_ticket == Some(ticket)
                            && io.finish(generation, ticket)
                        {
                            return;
                        }
                    }
                    result = Outcome::Rejected;
                }
                receiving = result == Outcome::Pending;
                if !matches!(result, Outcome::Status { .. }) {
                    success_reported = None;
                }
                if matches!(result, Outcome::Cancelled | Outcome::Rejected) {
                    discard!();
                }
                if generation != io.generation() {
                    frame.abandon();
                    receiving = false;
                    generation = io.generation();
                    success_reported = None;
                    continue;
                }
                if !io.bind_write(generation) {
                    if generation == io.generation() {
                        frame.disconnect(shared);
                    } else {
                        frame.abandon();
                    }
                    receiving = false;
                    generation = io.generation();
                    success_reported = None;
                    continue;
                }
                let mut response = [0u8; REPORT_LEN];
                response[0] = match result {
                    Outcome::Pending => 1,
                    Outcome::Accepted => 2,
                    Outcome::Rejected => 3,
                    Outcome::Cancelled => 4,
                    Outcome::Finish => unreachable!(),
                    Outcome::Status { status, busy, .. } => {
                        response[1] = status;
                        response[2] = u8::from(busy);
                        5
                    }
                };
                if !io.write(&response).await {
                    if generation == io.generation() {
                        frame.disconnect(shared);
                    } else {
                        frame.abandon();
                    }
                    discard!();
                    receiving = false;
                    success_reported = None;
                } else if let Outcome::Status {
                    status,
                    busy: false,
                    ticket: Some(ticket),
                } = result
                {
                    if status == manekey::authorization::request_queue::Status::Success as u8 {
                        success_reported = Some((generation, ticket));
                    } else {
                        success_reported = None;
                    }
                } else if matches!(result, Outcome::Status { .. }) {
                    success_reported = None;
                }
            }
        }
    }
}
