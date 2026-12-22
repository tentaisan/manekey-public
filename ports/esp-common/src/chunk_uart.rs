



use embassy_futures::select::{Either, select};
use embassy_time::Timer;
use esp_hal::{Async, uart::Uart};
use manekey::{
    ctaphid::trusted::TrustedBackend,
    frontend::{apdu::ApduHandler, chunk_usb_link::ChunkUsbLink, ingress::IngressArbiter},
    transport::interconnect::{InterconnectDecoder, chunk::FRAME_MAX},
};

use crate::{ingress::SharedArbiter, internal_ingress::SharedInternalIngressFrontend};

async fn write_frame(uart: &mut Uart<'static, Async>, bytes: &[u8]) -> bool {
    let mut sent = 0;
    while sent < bytes.len() {
        match uart.write_async(&bytes[sent..]).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => sent += n,
        }
    }
    uart.flush_async().await.is_ok()
}



pub async fn run<T, A>(
    mut uart: Uart<'static, Async>,
    arbiter: &'static SharedArbiter<T>,
    link: &mut ChunkUsbLink<'_, A>,
) -> !
where
    T: TrustedBackend + 'static,
    A: ApduHandler<IngressArbiter<T>>,
{
    let mut input = [0u8; 64];
    let mut output = [0u8; FRAME_MAX];
    'service: loop {
        let result = arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), &mut output));
        let len = match result {
            Ok(len) => len,
            Err(_) => {


                break;
            }
        };
        if len != 0 {
            if !write_frame(&mut uart, &output[..len]).await || link.sent().is_err() {
                break;
            }
            continue;
        }
        match select(uart.read_async(&mut input), Timer::after_millis(2)).await {
            Either::First(Ok(count)) => {
                if link.needs_queue_drain() {
                    continue;
                }
                for &byte in &input[..count] {
                    let result =
                        arbiter.lock(|cell| link.receive_byte(&mut cell.borrow_mut(), byte));
                    if result.is_err() {
                        break 'service;
                    }
                }
            }
            Either::First(Err(_)) => break,
            Either::Second(_) if link.needs_queue_drain() => link.queues_drained(),
            Either::Second(_) => {}
        }
    }
    arbiter.lock(|cell| link.disconnect(&mut cell.borrow_mut()));
    loop {
        let _ = arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), &mut output));
        Timer::after_millis(2).await;
    }
}




pub async fn run_multiplexed<T, A, const MAX_FRAME: usize>(
    mut uart: Uart<'static, Async>,
    arbiter: &'static SharedArbiter<T>,
    legacy: &mut SharedInternalIngressFrontend<T, MAX_FRAME>,
    link: &mut ChunkUsbLink<'_, A>,
    response: &mut [u8],
) -> !
where
    T: TrustedBackend + 'static,
    A: ApduHandler<IngressArbiter<T>>,
{
    use manekey::frontend::internal::InterconnectCtap2Outcome;
    let mut decoder = InterconnectDecoder::<MAX_FRAME>::new();
    let mut raw = [0u8; MAX_FRAME];
    let mut input = [0u8; 64];
    #[cfg(feature = "c3-uart-recovery")]
    let mut last_rx = embassy_time::Instant::now();
    'service: loop {
        legacy.poll_cancel();
        let result = arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), response));
        match result {
            Ok(0) => {}
            Ok(len) => {
                if !write_frame(&mut uart, &response[..len]).await || link.sent().is_err() {
                    break;
                }
                continue;
            }
            Err(_) => {


                break;
            }
        }
        match select(uart.read_async(&mut input), Timer::after_millis(2)).await {
            Either::First(Ok(count)) => {
                #[cfg(feature = "c3-uart-recovery")]
                if count != 0 {
                    last_rx = embassy_time::Instant::now();
                }


                if link.needs_queue_drain() {
                    continue;
                }
                for &byte in &input[..count] {
                    if link.needs_queue_drain() {
                        continue;
                    }
                    let frame = match decoder.push(byte) {
                        Ok(Some(frame)) => frame,
                        Ok(None) => continue,
                        Err(_) => {
                            #[cfg(feature = "c3-uart-recovery")]
                            {
                                decoder.wipe();
                                continue;
                            }
                            #[cfg(not(feature = "c3-uart-recovery"))]
                            {


                                break 'service;
                            }
                        }
                    };
                    let channel = frame.channel();


                    let len = match frame.encode_into(&mut raw) {
                        Ok(len) => len,
                        Err(_) => {


                            break 'service;
                        }
                    };
                    if channel == legacy.channel() {
                        for &encoded in &raw[..len] {
                            match legacy.push_byte(encoded, response) {
                                Ok(Some(InterconnectCtap2Outcome::Response { len })) => {


                                    if !write_frame(&mut uart, &response[..len]).await {
                                        break 'service;
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => {




                                    break 'service;
                                }
                            }
                        }
                    } else {
                        for &encoded in &raw[..len] {
                            if arbiter
                                .lock(|cell| link.receive_byte(&mut cell.borrow_mut(), encoded))
                                .is_err()
                            {


                                break 'service;
                            }
                        }
                    }
                }
            }
            Either::First(Err(_)) => {


                break;
            }
            Either::Second(_) if link.needs_queue_drain() => {
                decoder.reset();
                link.queues_drained();
            }
            #[cfg(feature = "c3-uart-recovery")]
            Either::Second(_)
                if decoder.is_receiving()
                    && last_rx.elapsed() >= embassy_time::Duration::from_millis(300) =>
            {
                decoder.wipe();
            }
            Either::Second(_) => {}
        }
    }
    legacy.disconnect();
    arbiter.lock(|cell| link.disconnect(&mut cell.borrow_mut()));
    loop {
        legacy.poll_cancel();
        let _ = arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), response));
        Timer::after_millis(2).await;
    }
}
