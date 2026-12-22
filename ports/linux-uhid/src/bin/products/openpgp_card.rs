// SPDX-License-Identifier: AGPL-3.0-only

use manekey::{boundary::host_apdu_worker::HostApduWorker, openpgp::OpenPgpApplication};
use manekey_host_runtime::{HostOpenPgpBackend, read_private_input};
use std::{io, path::Path, time::Duration};

const CAPACITY: usize = 4096;
fn error<E: std::fmt::Debug>(error: E) -> io::Error {
    io::Error::other(format!("{error:?}"))
}
#[cfg(feature = "composite")]
fn serve_group(
    piv: &Path,
    fido: &Path,
    address: &std::ffi::OsStr,
    pgp: Option<&Path>,
    uhid: Option<&std::ffi::OsStr>,
) -> io::Result<()> {
    let address = address
        .to_str()
        .ok_or_else(|| error("invalid address"))?
        .parse()
        .map_err(error)?;
    let disjoint = manekey_linux_uhid::storage_gate::check_disjoint;
    disjoint(piv, fido)?;
    if let Some(pgp) = pgp {
        disjoint(piv, pgp)?;
        disjoint(fido, pgp)?;
    }
    let piv = manekey_host_runtime::HostPivBackend::open(piv).map_err(error)?;
    let (fido, confirmation, _root) = manekey_linux_uhid::fido_runtime::open(
        fido,
        manekey::crypto_service::SignatureAlgorithm::Rs2562048,
        manekey::ctaphid::pin_uv_auth::TokenTransport::SmartCard,
    )?;
    if let Some(uhid) = uhid {
        let pgp = pgp.ok_or_else(|| error("UHID composite requires OpenPGP"))?;
        let pgp = HostOpenPgpBackend::open(pgp).map_err(error)?;
        let device = manekey_linux_uhid::uhid_product::open(
            uhid.to_str().ok_or_else(|| error("invalid UHID path"))?,
        )?;
        let (hid, card, disconnected) = manekey_linux_uhid::shared_fido::split(fido);
        let router = manekey_host_runtime::composite::spawn_composite_openpgp(
            card,
            piv,
            pgp,
            Duration::from_secs(120),
        )?;
        let stream = manekey_linux_uhid::vpcd::connect(address)?;
        let shutdown = stream.try_clone()?;
        let input = confirmation.clone();
        std::thread::spawn(move || manekey_linux_uhid::fido_runtime::read_confirmations(input));
        let stop = std::sync::atomic::AtomicBool::new(false);
        return std::thread::scope(|scope| {
            let usb = scope.spawn(|| {
                let result = manekey_linux_uhid::uhid_product::serve(
                    device,
                    hid,
                    confirmation,
                    &stop,
                    disconnected,
                );
                let _ = shutdown.shutdown(std::net::Shutdown::Both);
                result
            });
            let card_result = manekey_linux_uhid::vpcd::serve_connected(stream, router);
            stop.store(true, std::sync::atomic::Ordering::Release);
            let usb_result = usb.join().map_err(|_| error("UHID thread failed"))?;
            usb_result.and(card_result)
        });
    }
    manekey_linux_uhid::fido_runtime::with_card_confirmation(confirmation, || {
        if let Some(path) = pgp {
            let pgp = HostOpenPgpBackend::open(path).map_err(error)?;
            manekey_linux_uhid::vpcd::serve(
                address,
                manekey_host_runtime::composite::spawn_composite_openpgp(
                    fido,
                    piv,
                    pgp,
                    Duration::from_secs(120),
                )?,
            )
        } else {
            manekey_linux_uhid::vpcd::serve(
                address,
                manekey_host_runtime::composite::spawn_composite(
                    fido,
                    piv,
                    Duration::from_secs(120),
                )?,
            )
        }
    })
}
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, directory] if mode == "identity" => {
            let backend = HostOpenPgpBackend::open(Path::new(directory)).map_err(error)?;
            for byte in manekey::openpgp::Backend::aid(&backend) {
                print!("{byte:02X}");
            }
            println!();
            Ok(())
        }
        [mode] if mode == "profile" => {
            println!(
                "profile=OpenPGP-3.4.1-selected-RSA2048 app-state-host={} response-capacity={} rsa-public-template=270 signature=256",
                std::mem::size_of::<OpenPgpApplication<CAPACITY>>(),
                CAPACITY
            );
            #[cfg(feature = "composite")]
            println!(
                "composite-app-state-host={} composite-response-capacity={}",
                std::mem::size_of::<
                    OpenPgpApplication<{ manekey_host_runtime::composite::COMPOSITE_CAPACITY }>,
                >(),
                manekey_host_runtime::composite::COMPOSITE_CAPACITY
            );
            Ok(())
        }
        #[cfg(feature = "composite")]
        [mode, pgp, piv, fido, address] if mode == "serve-vpcd-composite" => serve_group(
            Path::new(piv),
            Path::new(fido),
            address,
            Some(Path::new(pgp)),
            None,
        ),
        #[cfg(feature = "composite")]
        [mode, pgp, piv, fido, address, uhid] if mode == "serve-vpcd-composite-uhid" => {
            serve_group(
                Path::new(piv),
                Path::new(fido),
                address,
                Some(Path::new(pgp)),
                Some(uhid),
            )
        }
        #[cfg(feature = "composite")]
        [mode, piv, fido, address] if mode == "serve-vpcd-pair" => {
            serve_group(Path::new(piv), Path::new(fido), address, None, None)
        }
        [mode, directory, pw1, pw3] if mode == "init" => {
            let pw1 = read_private_input(Path::new(pw1), 127).map_err(error)?;
            let pw3 = read_private_input(Path::new(pw3), 127).map_err(error)?;
            HostOpenPgpBackend::open(Path::new(directory))
                .map_err(error)?
                .provision(&pw1, &pw3)
                .map_err(error)
        }
        [mode, directory, address] if mode == "serve-vpcd" => {
            let backend = HostOpenPgpBackend::open(Path::new(directory)).map_err(error)?;
            let address = address
                .to_str()
                .ok_or_else(|| error("invalid address"))?
                .parse()
                .map_err(error)?;
            manekey_linux_uhid::vpcd::serve(
                address,
                HostApduWorker::<CAPACITY, CAPACITY>::spawn(
                    backend,
                    OpenPgpApplication::<CAPACITY>::new().with_chaining::<CAPACITY>(),
                    Duration::from_secs(120),
                )?,
            )
        }
        _ => Err(error(
            "usage: openpgp-card init STORAGE PW1_FILE PW3_FILE | serve-vpcd STORAGE LOOPBACK:PORT | serve-vpcd-composite[-uhid] PGP PIV FIDO LOOPBACK:PORT [UHID_PATH]",
        )),
    }
}
