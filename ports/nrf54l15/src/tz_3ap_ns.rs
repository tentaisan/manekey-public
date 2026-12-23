
use core::{future::Future, pin::pin, sync::atomic::{AtomicBool, Ordering}, task::{Context, Poll, Waker}};


use embassy_nrf::buffered_uarte::BufferedUarte;
#[path = "tz_3ap_quiet.rs"]
mod quiet;
use manekey::{
    boundary::{arm_apdu_gateway::{ArmApduGatewaySized, ArmNscApduGate}, arm_gateway::ArmSharedGatewayBackend},
    frontend::{
        chunk_usb_link::ChunkUsbLink,
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind, external_apdu::{FidoGate, ccid_three_app_router}},
        interconnect_mux::{FrameMux, Route},
    },
    transport::{interconnect::chunk::FRAME_MAX, samd11_bridge::{Samd11CtaphidBridge, Samd11CtaphidBridgeInput}},
};




















const IDLE_RECOVERY_MS: u32 = 50;

fn monotonic_ms() -> u32 {
    // The paired Secure image exports this fixed, read-only NSC veneer.
    let gateway: unsafe extern "C" fn() -> u32 =
        unsafe { core::mem::transmute((super::NSC_GATEWAY_ADDRESS + 0x40 + 1) as usize) };
    unsafe { gateway() }
}

fn send(uart: &mut BufferedUarte<'_>, bytes: &[u8]) -> Result<(), ()> {
    let mut offset = 0;
    for _ in 0..20_000_000 {
        offset += uart.try_write(&bytes[offset..]).map_err(|_| ())?;
        if offset == bytes.len() { break; }
        core::hint::spin_loop();
    }
    if offset != bytes.len() { return Err(()); }
    let mut future = pin!(uart.flush());
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..20_000_000 {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(Ok(())) => return Ok(()),
            Poll::Ready(Err(_)) => return Err(()),
            Poll::Pending => core::hint::spin_loop(),
        }
    }
    Err(())
}

fn receive(uart: &mut BufferedUarte<'_>, input: &mut [u8; 1]) -> Result<bool, ()> {
    if !uart.read_ready().map_err(|_| ())? { return Ok(false); }
    let mut future = pin!(uart.read(input));
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(Ok(1)) => Ok(true),
        Poll::Ready(Ok(_)) | Poll::Pending => Ok(false),
        Poll::Ready(Err(_)) => Err(()),
    }
}

fn drain(uart: &mut BufferedUarte<'_>) -> Result<(), ()> {
    let mut discard = [0];
    while receive(uart, &mut discard)? {}
    Ok(())
}

pub(super) fn run<O: super::LinkObserver>(mut uart: BufferedUarte<'static>) -> ! {
    let ctap_workspace = unsafe { &mut *core::ptr::addr_of_mut!(super::TZ_UART_SHARED) };
    let apdu_workspace = unsafe { &mut *core::ptr::addr_of_mut!(super::TZ_APDU_BUDGET) };
    let ctap = unsafe { ArmSharedGatewayBackend::new(super::NSC_GATEWAY_ADDRESS, ctap_workspace) };
    let apdu = unsafe {
        ArmApduGatewaySized::<ArmNscApduGate, { nrf54l15::tz_3ap_limits::REQUEST_MAX }, { nrf54l15::tz_3ap_limits::RESPONSE_MAX }>::new(
            super::NSC_GATEWAY_ADDRESS + 0x20, apdu_workspace,
        )
    };
    let reserved = AtomicBool::new(false);
    let mut arbiter = IngressArbiter::new(FidoGate::new(ctap, &reserved));
    let router = ccid_three_app_router::<_, { nrf54l15::tz_3ap_limits::RESPONSE_MAX }>(apdu);
    let mut hid_request = [0; manekey::ctaphid::trusted::TRUSTED_REQUEST_MAX];
    let mut hid_response = [0; manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX];
    let mut ccid_request = [0; 2048];
    let mut ccid_response = [0; 2048];
    let mut link = ChunkUsbLink::new(&mut hid_request, &mut hid_response, 0,
                                     &mut ccid_request, &mut ccid_response, router);
    let mut mux = FrameMux::new();
    let mut encoded = [0; FRAME_MAX];
    let mut output = [0; FRAME_MAX];
    let mut legacy = Samd11CtaphidBridge::new();
    let mut reports = CtaphidReportFrontend::new();
    let ingress = IngressId::new(IngressKind::UsbHid, 0);
    let mut sequence = 0u16;
    let mut input = [0u8; 1];
    let mut quiet = quiet::QuietPeriod::new(0);
    O::ready();
    'service: loop {
        if mux.is_quarantined() {
            match receive(&mut uart, &mut input) {
                Ok(true) => quiet.activity(monotonic_ms()),
                Ok(false) if quiet.elapsed(monotonic_ms(), IDLE_RECOVERY_MS) => {
                    reports.poll(&mut arbiter, ingress);
                    if !arbiter.is_owned_by(ingress) && link.restart_after_cleanup(&mut arbiter).is_ok() {
                        legacy = Samd11CtaphidBridge::new();
                        mux.resume_after_idle();
                    }
                }
                Ok(false) => {},
                Err(()) => {                                                                                             break; }
            }
            continue;
        }
        if link.needs_queue_drain() {
            if drain(&mut uart).is_err() {                                                                                             break; }
            mux.wipe();
            link.queues_drained();
        }
        // Trial executor polls the IRQ-backed buffers; timeout and cancellation
        // behavior still require explicit qualification.
        for _ in 0..1024 {
            while let Some(report) = reports.current_report().copied() {
                let Ok(len) = legacy.encode_report(sequence, &report, &mut output) else {                                                                                             break 'service };
                if send(&mut uart, &output[..len]).is_err() {                                                                                             break 'service; }

                reports.advance_report();
                sequence = sequence.wrapping_add(1);
                O::response_sent();


            }
            let Ok(len) = link.poll(&mut arbiter, &mut output) else {                                                                                             break 'service };
            if len != 0 {
                if send(&mut uart, &output[..len]).is_err() {                                                                                             break 'service; }
                if link.sent().is_err() {                                                                                             break 'service; }

                O::response_sent();


            }
            if uart.read_ready().unwrap_or(false) { break; }
            if len == 0 && !link.is_resetting() && !arbiter.is_busy()
                && !reserved.load(Ordering::Acquire) { break; }
        }
        if link.needs_queue_drain() {
            if drain(&mut uart).is_err() {                                                                                             break; }
            mux.wipe();
            link.queues_drained();
            continue;
        }
        match receive(&mut uart, &mut input) {
            Ok(true) => {},
            Ok(false) => continue,
            Err(()) => {                                                                                             break; }
        }

        let (route, len) = match mux.push(input[0], &mut encoded) {
            Ok(Some(frame)) => {                                                                                                   frame },
            Ok(None) => continue,
            Err(_) => {

                reports.on_link_lost(&mut arbiter, ingress);
                link.disconnect(&mut arbiter);
                mux.quarantine();
                quiet.activity(monotonic_ms());
                continue;
            }
        };
        for &byte in &encoded[..len] {
            if route == Route::LegacyCtaphid {
                match legacy.push_link_byte(byte) {
                    Ok(Some(Samd11CtaphidBridgeInput::Report(report))) => reports.handle_report(&mut arbiter, ingress, *report),
                    Ok(Some(Samd11CtaphidBridgeInput::LinkReset)) => reports.on_link_lost(&mut arbiter, ingress),
                    Ok(Some(Samd11CtaphidBridgeInput::Poll)) => reports.poll(&mut arbiter, ingress),
                    Ok(None) => {},
                    Err(_) => {

                        reports.on_link_lost(&mut arbiter, ingress);
                        link.disconnect(&mut arbiter);
                        mux.quarantine();
                        quiet.activity(monotonic_ms());
                        break;
                    },
                }
            } else if link.receive_byte(&mut arbiter, byte).is_err() {

                reports.on_link_lost(&mut arbiter, ingress);
                link.disconnect(&mut arbiter);
                mux.quarantine();
                quiet.activity(monotonic_ms());
                break;
            }
        }
    }
    reports.on_link_lost(&mut arbiter, ingress);
    link.disconnect(&mut arbiter);
    loop { cortex_m::asm::wfi(); }
}
