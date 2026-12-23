


use embassy_futures::select::{Either, select};
use embassy_nrf::buffered_uarte::BufferedUarte;
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write;
use manekey::{
    ctaphid::{descriptor::REPORT_SIZE, trusted::TrustedBackend},
    frontend::{
        apdu::{ApduHandler, ExternalApduBackend},
        chunk_usb_link::ChunkUsbLink,
        ctaphid::CtaphidReportFrontend,
        ingress::{
            IngressArbiter, IngressId, IngressKind,
            external_apdu::{FidoGate, ccid_three_app_router},
        },
        interconnect_mux::{FrameMux, Route},
    },
    transport::{
        interconnect::chunk::FRAME_MAX,
        samd11_bridge::{Samd11CtaphidBridge, Samd11CtaphidBridgeInput},
    },
};

use crate::ble_ingress::SharedIngressArbiter;














































pub async fn run_three_app<T, H>(
    uart: BufferedUarte<'static>,
    arbiter: &'static SharedIngressArbiter<FidoGate<'static, T>>,
    ap: H,
    hid_request: &mut [u8],
    hid_response: &mut [u8],
    ccid_request: &mut [u8],
    ccid_response: &mut [u8],
) -> !
where
    T: TrustedBackend + 'static,
    H: ExternalApduBackend,
{
    let router = ccid_three_app_router::<_, 1026>(ap);
    let mut link = ChunkUsbLink::new(
        hid_request,
        hid_response,
        0,
        ccid_request,
        ccid_response,
        router,
    );
    run_multiplexed(uart, arbiter, &mut link).await
}



pub async fn run_multiplexed<T, A>(
    mut uart: BufferedUarte<'static>,
    arbiter: &'static SharedIngressArbiter<T>,
    link: &mut ChunkUsbLink<'_, A>,
) -> !
where
    T: TrustedBackend + 'static,
    A: ApduHandler<IngressArbiter<T>>,
{


    let ingress = IngressId::new(IngressKind::UsbHid, 0);
    let mut reports = CtaphidReportFrontend::new();
    let mut legacy = Samd11CtaphidBridge::new();
    let mut decoder = FrameMux::new();
    let mut last_rx = Instant::now();
    let mut sequence = 0u16;
    let mut input = [0u8; REPORT_SIZE];
    let mut encoded = [0u8; FRAME_MAX];
    let mut output = [0u8; FRAME_MAX];
    'service: loop {
        if decoder.is_quarantined() {
            match select(uart.read(&mut input), Timer::after_millis(2)).await {
                Either::First(Ok(count)) => {
                    if count != 0 {
                        last_rx = Instant::now();
                    }
                }
                Either::First(Err(_)) => break,
                Either::Second(_) => {
                    let ready = arbiter.lock(|cell| {
                        let mut arbiter = cell.borrow_mut();
                        reports.poll(&mut arbiter, ingress);
                        !arbiter.is_owned_by(ingress)
                            && last_rx.elapsed() >= Duration::from_millis(300)
                            && link.restart_after_cleanup(&mut arbiter).is_ok()
                    });
                    if ready {
                        legacy = Samd11CtaphidBridge::new();
                        decoder.resume_after_idle();
                    }
                }
            }
            continue;
        }
        while let Some(report) = reports.current_report().copied() {
            let Ok(len) = legacy.encode_report(sequence, &report, &mut output) else {
                break 'service;
            };
            if uart.write_all(&output[..len]).await.is_err() || uart.flush().await.is_err() {
                break 'service;
            }
            sequence = sequence.wrapping_add(1);
            reports.advance_report();
        }
        let len = match arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), &mut output)) {
            Ok(len) => len,
            Err(_) => break,
        };
        if len != 0 {




            if uart.write_all(&output[..len]).await.is_err()
                || uart.flush().await.is_err()
                || link.sent().is_err()
            {
                break;
            }
            continue;
        }
        match select(uart.read(&mut input), Timer::after_millis(2)).await {
            Either::First(Ok(count)) => {





                if count != 0 {
                    last_rx = Instant::now();
                }
                if link.needs_queue_drain() {


                    continue;
                }
                for &byte in &input[..count] {
                    if link.needs_queue_drain() {
                        continue;
                    }
                    let (route, len) = match decoder.push(byte, &mut encoded) {
                        Ok(Some(frame)) => frame,
                        Ok(None) => continue,
                        Err(_) => {


                            arbiter.lock(|cell| {
                                let mut arbiter = cell.borrow_mut();
                                reports.on_link_lost(&mut arbiter, ingress);
                                link.disconnect(&mut arbiter);
                            });
                            decoder.quarantine();
                            continue;
                        }
                    };










                    for &byte in &encoded[..len] {
                        if route == Route::LegacyCtaphid {
                            match legacy.push_link_byte(byte) {
                                Ok(Some(Samd11CtaphidBridgeInput::Report(report))) => {
                                    arbiter.lock(|cell| {
                                        reports.handle_report(
                                            &mut cell.borrow_mut(),
                                            ingress,
                                            *report,
                                        )
                                    });
                                }
                                Ok(Some(Samd11CtaphidBridgeInput::LinkReset)) => {
                                    arbiter.lock(|cell| {
                                        reports.on_link_lost(&mut cell.borrow_mut(), ingress)
                                    });
                                }
                                Ok(Some(Samd11CtaphidBridgeInput::Poll)) => {
                                    arbiter
                                        .lock(|cell| reports.poll(&mut cell.borrow_mut(), ingress));
                                }
                                Ok(None) => {}
                                Err(_) => {


                                    arbiter.lock(|cell| {
                                        let mut arbiter = cell.borrow_mut();
                                        reports.on_link_lost(&mut arbiter, ingress);
                                        link.disconnect(&mut arbiter);
                                    });
                                    decoder.quarantine();
                                    break;
                                }
                            }
                        } else if arbiter
                            .lock(|cell| link.receive_byte(&mut cell.borrow_mut(), byte))
                            .is_err()
                        {


                            arbiter.lock(|cell| {
                                let mut arbiter = cell.borrow_mut();
                                reports.on_link_lost(&mut arbiter, ingress);
                                link.disconnect(&mut arbiter);
                            });
                            decoder.quarantine();
                            break;
                        }
                    }
                }
            }
            Either::First(Err(_)) => break,
            Either::Second(_) => {
                if link.needs_queue_drain() {
                    decoder.wipe();
                    link.queues_drained();
                } else if decoder.is_receiving() && last_rx.elapsed() >= Duration::from_millis(300)
                {
                    decoder.wipe();
                }
                arbiter.lock(|cell| reports.poll(&mut cell.borrow_mut(), ingress));
            }
        }
    }
    arbiter.lock(|cell| {
        let mut arbiter = cell.borrow_mut();
        reports.on_link_lost(&mut arbiter, ingress);
        link.disconnect(&mut arbiter);
    });
    loop {
        let _ = arbiter.lock(|cell| {
            let mut arbiter = cell.borrow_mut();
            reports.poll(&mut arbiter, ingress);
            link.poll(&mut arbiter, &mut output)
        });
        Timer::after_millis(2).await;
    }
}



pub async fn run<T, A>(
    mut uart: BufferedUarte<'static>,
    arbiter: &'static SharedIngressArbiter<T>,
    link: &mut ChunkUsbLink<'_, A>,
) -> !
where
    T: TrustedBackend + 'static,
    A: ApduHandler<IngressArbiter<T>>,
{
    let mut input = [0u8; 64];
    let mut output = [0u8; FRAME_MAX];
    'service: loop {
        let len = match arbiter.lock(|cell| link.poll(&mut cell.borrow_mut(), &mut output)) {
            Ok(len) => len,
            Err(_) => break,
        };
        if len != 0 {
            if uart.write_all(&output[..len]).await.is_err()
                || uart.flush().await.is_err()
                || link.sent().is_err()
            {
                break;
            }
            continue;
        }
        match select(uart.read(&mut input), Timer::after_millis(2)).await {
            Either::First(Ok(count)) => {
                if link.needs_queue_drain() {
                    continue;
                }
                for &byte in &input[..count] {
                    if link.needs_queue_drain() {
                        continue;
                    }
                    if arbiter
                        .lock(|cell| link.receive_byte(&mut cell.borrow_mut(), byte))
                        .is_err()
                    {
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
