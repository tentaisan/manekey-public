
use super::*;
use core::sync::atomic::AtomicPtr;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use manekey::transport::usb::embassy::CcidUsbControlHandle;
use manekey::{
    frontend::ccid::{CcidIoReplies, CcidTransferWait},
    transport::usb::exchange::{Ticket, UsbExchange},
};
use zeroize::Zeroizing;

static CONTROL: AtomicPtr<CcidUsbControlHandle<'static>> = AtomicPtr::new(core::ptr::null_mut());
fn control() -> &'static CcidUsbControlHandle<'static> {
    // Published once before any raw request is admitted; the class state is static and CS-locked.
    unsafe {
        CONTROL
            .load(Ordering::Acquire)
            .as_ref()
            .expect("Direct USB control not initialized")
    }
}

struct Link {
    exchange: UsbExchange<MESSAGE>,
    running: Option<Ticket>,
    wait: Option<CcidTransferWait>,
    active: bool,
    reset: bool,
    control: Option<(u8, u8)>,
    control_event: Option<(u8, u8)>,
    bulk_event: Option<(u8, u8)>,
    generation: u32,
    clear_assembly: bool,
    ap_pending: bool,
}
static LINK: Mutex<CriticalSectionRawMutex, RefCell<Link>> = Mutex::new(RefCell::new(Link {
    exchange: UsbExchange::new(),
    running: None,
    wait: None,
    active: false,
    reset: false,
    control: None,
    control_event: None,
    bulk_event: None,
    generation: 0,
    clear_assembly: false,
    ap_pending: false,
}));
fn with_link<R>(run: impl FnOnce(&mut Link) -> R) -> R {
    LINK.lock(|cell| run(&mut cell.borrow_mut()))
}
pub(super) fn refresh_busy(pending: bool) {
    with_link(|link| {
        link.ap_pending = pending;
        publish_busy(link);
    });
}
fn publish_busy(link: &Link) {
    AP_BUSY.store(
        link.ap_pending
            || link.exchange.is_busy()
            || link.reset
            || link.control_event.is_some()
            || link.bulk_event.is_some(),
        Ordering::Release,
    );
}
fn reset() {
    with_link(|link| reset_locked(link));
}
fn reset_locked(link: &mut Link) {
    link.clear_assembly = true;
    link.exchange.invalidate();
    link.wait = None;
    link.active = false;
    link.reset = true;
    link.control = None;
    link.control_event = None;
    link.bulk_event = None;
    link.generation = control().reset_generation();
}
fn abort(pair: (u8, u8)) {
    with_link(|link| abort_locked(link, pair));
}
fn abort_locked(link: &mut Link, pair: (u8, u8)) {
    link.clear_assembly = true;
    link.exchange.invalidate();
    link.wait = None;
    // Conflicting events cannot silently replace an unprocessed lifecycle event.
    if link.control_event.is_some() || link.bulk_event.is_some() {
        link.reset = true;
        link.active = false;
        link.control = None;
        link.control_event = None;
        link.bulk_event = None;
    } else {
        link.control = Some(pair);
        link.control_event = Some(pair);
    }
}
pub fn begin_commit() -> bool {
    with_link(|link| {
        // The same CS covers class state inspection and effect admission.
        if control().reset_generation() != link.generation {
            reset_locked(link);
            return false;
        }
        if let Some(pair) = control().take_abort() {
            abort_locked(link, pair);
            return false;
        }
        link.running
            .is_some_and(|ticket| link.exchange.begin_commit(ticket))
    })
}

#[embassy_executor::task]
pub(super) async fn service_task(contact: &'static mut Contact) {
    let mut request = Zeroizing::new([0; MESSAGE]);
    loop {
        let events = with_link(|link| {
            (
                core::mem::take(&mut link.reset),
                link.control_event.take(),
                link.bulk_event.take(),
            )
        });
        if events.0 {
            contact.frontend.disconnect(&mut ());
        } else {
            if let Some((slot, sequence)) = events.1 {
                contact.frontend.begin_abort(&mut (), slot, sequence);
            }
            if let Some((slot, sequence)) = events.2 {
                let frame = [0x72, 0, 0, 0, 0, slot, sequence, 0, 0, 0];
                let _ = contact.frontend.handle_message_or_defer(
                    &mut (),
                    &frame,
                    &mut contact.response,
                );
                contact.response.zeroize();
            }
        }
        let pending = with_link(|link| {
            let result = link
                .exchange
                .take_request(&mut request[..])
                .expect("USB request copy failed");
            if let Some((ticket, length)) = result {
                link.running = Some(ticket);
                link.wait = if contact.frontend.is_active() {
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
            let result = contact.frontend.handle_message_or_defer(
                &mut (),
                &request[..length],
                &mut contact.response,
            );
            request.zeroize();
            // A deferred transfer initially returns a CCID time-extension frame.
            // The IRQ owner emits extensions while this ticket stays live.
            let result = if contact.frontend.has_deferred_response() {
                result.map(|_| None)
            } else {
                result
            };
            (Some(ticket), result)
        } else if let Some(ticket) = with_link(|link| link.running) {
            (
                Some(ticket),
                contact
                    .frontend
                    .poll_with_extension(&mut (), &mut contact.response, false),
            )
        } else {
            // Cancellation may require additional cleanup even after the wire request ends.
            contact.frontend.poll_cancel(&mut ());
            (None, Ok(None))
        };
        if let Some(ticket) = ticket {
            let length = match result {
                Ok(Some(length)) => Some(length),
                Ok(None) if contact.frontend.owns_pending(&()) => None,
                Ok(None) if !with_link(|link| link.exchange.is_live(ticket)) => Some(0),
                Ok(None) | Err(_) => {
                    contact.frontend.disconnect(&mut ());
                    if contact.frontend.owns_pending(&()) {
                        None
                    } else {
                        Some(0)
                    }
                }
            };
            if let Some(length) = length {
                with_link(|link| {
                    let _ = link.exchange.complete(ticket, &contact.response[..length]);
                    link.running = None;
                    link.wait = None;
                    if !link.reset {
                        link.active = contact.frontend.is_active();
                    }
                });
                contact.response.zeroize();
            }
        }
        refresh_busy(contact.frontend.owns_pending(&()));
        super::super::usb_delay(1).await;
    }
}

#[embassy_executor::task]
pub(super) async fn io_task(mut class: CcidUsbClass<'static, UsbDriver>) {
    class.wait_connection().await;
    let (mut reader, mut writer, control) = class.split();
    static HANDLE: StaticCell<CcidUsbControlHandle<'static>> = StaticCell::new();
    CONTROL.store(HANDLE.init(control), Ordering::Release);
    let mut generation = control.reset_generation();
    with_link(|link| link.generation = generation);
    let mut assembly = CcidBulkAssembler::<MESSAGE>::new();
    let mut packet = [0; 64];
    let mut output = Zeroizing::new([0; MESSAGE]);
    let mut next_extension = now();
    loop {
        if with_link(|link| core::mem::take(&mut link.clear_assembly)) {
            assembly.reset();
        }
        if generation != control.reset_generation() {
            generation = control.reset_generation();
            reset();
            assembly.reset();
        }
        if let Some(pair) = control.take_abort() {
            abort(pair);
            assembly.reset();
        }
        let received = with_timeout(1, reader.read_packet(&mut packet)).await;
        if generation != control.reset_generation() {
            generation = control.reset_generation();
            reset();
            assembly.reset();
            packet.zeroize();
            continue;
        }
        if let Some(pair) = control.take_abort() {
            abort(pair);
            assembly.reset();
        }
        if with_link(|link| core::mem::take(&mut link.clear_assembly)) {
            assembly.reset();
        }
        let mut send = None;
        match received {
            Ok(Ok(length)) => match assembly.push(&packet[..length]) {
                Ok(Some(message)) => {
                    send = with_link(|link| {
                        if let Some(pair) = link.control {
                            if let Ok(Some(length)) =
                                CcidIoReplies::abort(pair, message, link.active, &mut output[..])
                            {
                                link.control = None;
                                link.bulk_event = Some(pair);
                                return Some(length);
                            }
                        }
                        if link.exchange.is_busy()
                            || link.reset
                            || link.control.is_some()
                            || link.control_event.is_some()
                            || link.bulk_event.is_some()
                        {
                            return CcidIoReplies::busy(message, link.active, &mut output[..]).ok();
                        }
                        if link.exchange.enqueue(message).is_err() {
                            return CcidIoReplies::busy(message, link.active, &mut output[..]).ok();
                        }
                        AP_BUSY.store(true, Ordering::Release);
                        None
                    });
                    assembly.reset();
                }
                Ok(None) => {}
                Err(_) => {
                    reset();
                    assembly.reset();
                }
            },
            Ok(Err(_)) => {
                reset();
                assembly.reset();
                super::super::usb_delay(10).await;
            }
            Err(()) => {}
        }
        packet.zeroize();
        if send.is_none() {
            send = with_link(|link| {
                link.exchange
                    .take_response(&mut output[..])
                    .expect("USB response copy failed")
                    .map(|(_, length)| length)
            });
        }
        if send.is_none() && (now().wrapping_sub(next_extension) as i32) >= 0 {
            send = with_link(|link| {
                if !link.reset
                    && link
                        .running
                        .is_some_and(|ticket| link.exchange.is_live(ticket))
                {
                    link.wait
                        .and_then(|wait| wait.write_extension(&mut output[..]).ok())
                } else {
                    None
                }
            });
            next_extension = now().wrapping_add(100);
        }
        if let Some(length) = send {
            if generation != control.reset_generation()
                || !matches!(
                    with_timeout(3000, writer.write_message(&output[..length])).await,
                    Ok(Ok(()))
                )
            {
                reset();
                assembly.reset();
            }
        }
        output.zeroize();
        with_link(|link| publish_busy(link));
    }
}
