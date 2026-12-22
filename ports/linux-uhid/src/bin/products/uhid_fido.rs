// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::path::PathBuf;

use manekey::{crypto_service::SignatureAlgorithm, ctaphid::pin_uv_auth::TokenTransport};

use manekey_linux_uhid::uhid_product;
use std::sync::atomic::AtomicBool;

fn main() -> io::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let directory = PathBuf::from(arguments.next().ok_or_else(|| {
        io::Error::other("usage: uhid-fido STORAGE_DIRECTORY [UHID_PATH] [--rsa-bits=2048|3072]")
    })?);
    let path = arguments.next().unwrap_or_else(|| "/dev/uhid".into());
    #[cfg(feature = "host-signatures")]
    let rsa = match arguments.next().as_deref() {
        None | Some("--rsa-bits=2048") => SignatureAlgorithm::Rs2562048,
        Some("--rsa-bits=3072") => SignatureAlgorithm::Rs2563072,
        Some(_) => return Err(io::Error::other("invalid RSA generation profile")),
    };
    #[cfg(not(feature = "host-signatures"))]
    let rsa = SignatureAlgorithm::Rs2562048;
    if arguments.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    let (worker, control, _root) =
        manekey_linux_uhid::fido_runtime::open(&directory, rsa, TokenTransport::Usb)?;
    let device = uhid_product::open(&path)?;
    let input = control.clone();
    std::thread::spawn(move || manekey_linux_uhid::fido_runtime::read_confirmations(input));
    uhid_product::serve(device, worker, control, &AtomicBool::new(false), || {})
}
