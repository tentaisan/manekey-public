// SPDX-License-Identifier: AGPL-3.0-only

use crate::backend::HostPresenceControl;
use manekey::ctaphid::{CtaphidFrontend, trusted::TrustedBackend};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[path = "uhid.rs"]
mod uhid;

pub fn open(path: &str) -> io::Result<File> {
    // Keep cancellation and deadlines advancing without incoming UHID events.
    let mut device = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0o4000)
        .open(path)?;
    uhid::create_device(&mut device)?;
    Ok(device)
}

pub fn serve<T: TrustedBackend>(
    mut device: File,
    backend: T,
    control: HostPresenceControl,
    stop: &AtomicBool,
    on_disconnect: impl Fn(),
) -> io::Result<()> {
    let mut authenticator = CtaphidFrontend::with_trusted_backend(backend);
    eprintln!(
        "Host-controlled authenticator; plaintext storage relies on the host OS. No hardware isolation."
    );
    let mut last_request = None;
    let mut event = [0; uhid::UHID_EVENT_SIZE];
    let mut delivery = uhid::ResponseQueue::new();
    let mut last_keepalive = Instant::now() - Duration::from_secs(1);
    while !stop.load(Ordering::Acquire) {
        match device.read(&mut event) {
            Ok(0) => return Err(io::Error::other("UHID device closed")),
            Ok(len) => {
                if len >= 4 && matches!(u32::from_ne_bytes(event[..4].try_into().unwrap()), 3 | 5) {
                    authenticator.disconnect();
                    on_disconnect();
                    delivery.clear();
                }
                if len >= 4
                    && u32::from_ne_bytes(event[..4].try_into().unwrap()) == uhid::UHID_OUTPUT
                {
                    if let Some(report) = uhid::output_report(&event[..len]) {
                        if !delivery.is_empty() && report[4] == 0x86 {
                            delivery.clear();
                            authenticator.disconnect();
                            on_disconnect();
                        }
                        if delivery.is_empty()
                            && let Some(response) = authenticator.handle_raw(report)
                        {
                            if delivery.is_empty() {
                                delivery.enqueue(response)?;
                            }
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if delivery.is_empty()
            && let Some(response) = authenticator.poll()
        {
            let keepalive = matches!(response, manekey::ctaphid::Response::Msg { cmd: 0xbb, .. });
            if !keepalive || last_keepalive.elapsed() >= Duration::from_millis(100) {
                delivery.enqueue(response)?;
                if keepalive {
                    last_keepalive = Instant::now();
                }
            }
        }
        let request = control.pending_request();
        if request != last_request {
            if let Some(request) = request {
                control.print_prompt(request);
                io::stderr().flush()?;
            }
            last_request = request;
        }
        delivery.poll(&mut device)?;
        thread::sleep(Duration::from_millis(if delivery.is_empty() {
            10
        } else {
            1
        }));
    }
    authenticator.disconnect();
    on_disconnect();
    Ok(())
}
