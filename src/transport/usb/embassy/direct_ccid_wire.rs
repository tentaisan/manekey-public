

use core::sync::atomic::{AtomicPtr, Ordering};

use embassy_time::{Duration, Instant, Timer, with_timeout};
use embassy_usb::driver::Driver;
use zeroize::{Zeroize, Zeroizing};

use super::{CcidUsbClass, CcidUsbControlHandle};
use crate::{
    frontend::ccid::CcidIoReplies,
    transport::usb::{ccid_bulk::CcidBulkAssembler, direct_ccid::DirectCcidLink},
};


pub trait DirectCcidAccess<const N: usize> {
    fn with_link<R>(f: impl FnOnce(&mut DirectCcidLink<N>) -> R) -> R;
    fn publish_busy(busy: bool);
    fn control_slot() -> &'static AtomicPtr<CcidUsbControlHandle<'static>>;
}

fn control<A: DirectCcidAccess<N>, const N: usize>() -> &'static CcidUsbControlHandle<'static> {
    // The wire owner publishes a static handle before accepting any request.
    unsafe {
        A::control_slot()
            .load(Ordering::Acquire)
            .as_ref()
            .expect("Direct CCID control not initialized")
    }
}


pub fn begin_commit<A: DirectCcidAccess<N>, const N: usize>() -> bool {
    A::with_link(|link| {
        let control = control::<A, N>();
        if control.reset_generation() != link.generation {
            link.reset(control.reset_generation());
            return false;
        }
        if let Some(pair) = control.take_abort() {
            link.abort(pair);
            return false;
        }
        link.begin_commit()
    })
}

pub async fn run<D: Driver<'static>, A: DirectCcidAccess<N>, const N: usize>(
    mut class: CcidUsbClass<'static, D>,
    handle: &'static mut Option<CcidUsbControlHandle<'static>>,
) -> ! {
    class.wait_connection().await;
    let (mut reader, mut writer, control) = class.split();
    let control: &'static CcidUsbControlHandle<'static> = handle.insert(control);
    A::control_slot().store(
        (control as *const CcidUsbControlHandle<'static>).cast_mut(),
        Ordering::Release,
    );
    let mut generation = control.reset_generation();
    A::with_link(|link| link.generation = generation);
    let mut assembly = CcidBulkAssembler::<N>::new();
    let mut packet = [0; 64];
    let mut output = Zeroizing::new([0; N]);
    let mut next_extension = Instant::now().as_millis() as u32;
    loop {
        if A::with_link(|link| core::mem::take(&mut link.clear_assembly)) {
            assembly.reset();
        }
        if generation != control.reset_generation() {
            generation = control.reset_generation();
            A::with_link(|link| link.reset(generation));
            assembly.reset();
        }
        if let Some(pair) = control.take_abort() {
            A::with_link(|link| link.abort(pair));
            assembly.reset();
        }
        let received =
            with_timeout(Duration::from_millis(1), reader.read_packet(&mut packet)).await;
        if generation != control.reset_generation() {
            generation = control.reset_generation();
            A::with_link(|link| link.reset(generation));
            assembly.reset();
            packet.zeroize();
            continue;
        }
        if let Some(pair) = control.take_abort() {
            A::with_link(|link| link.abort(pair));
            assembly.reset();
        }
        if A::with_link(|link| core::mem::take(&mut link.clear_assembly)) {
            assembly.reset();
        }
        let mut send = None;
        match received {
            Ok(Ok(length)) => match assembly.push(&packet[..length]) {
                Ok(Some(message)) => {
                    send = A::with_link(|link| {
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
                            || link.exchange.enqueue(message).is_err()
                        {
                            return CcidIoReplies::busy(message, link.active, &mut output[..]).ok();
                        }
                        A::publish_busy(true);
                        None
                    });
                    assembly.reset();
                }
                Ok(None) => {}
                Err(_) => {
                    A::with_link(|link| link.reset(control.reset_generation()));
                    assembly.reset();
                }
            },
            Ok(Err(_)) => {
                A::with_link(|link| link.reset(control.reset_generation()));
                assembly.reset();
                Timer::after_millis(10).await;
            }
            Err(_) => {}
        }
        packet.zeroize();
        if send.is_none() {
            send = A::with_link(|link| {
                link.exchange
                    .take_response(&mut output[..])
                    .expect("Direct CCID response copy failed")
                    .map(|(_, length)| length)
            });
        }
        let now = Instant::now().as_millis() as u32;
        if send.is_none() && (now.wrapping_sub(next_extension) as i32) >= 0 {
            send = A::with_link(|link| {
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
            next_extension = now.wrapping_add(100);
        }
        if let Some(length) = send {
            if generation != control.reset_generation()
                || !matches!(
                    with_timeout(
                        Duration::from_secs(3),
                        writer.write_message(&output[..length])
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                A::with_link(|link| link.reset(control.reset_generation()));
                assembly.reset();
            }
        }
        output.zeroize();
        A::with_link(|link| A::publish_busy(link.busy()));
    }
}
