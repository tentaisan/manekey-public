use esp_hal::{
    efuse,
    peripherals::SHA,
    sha::{Sha, Sha256},
};
use esp_println::println;
use manekey::ctaphid::{
    hash::{Sha256Backend, Sha256Error, SoftwareSha256},
    key_store::DerivedPrivateKeyStore,
};

/// Hardware SHA adapter with blocking polling; no hardware timeout is imposed.
pub struct EspSha256<'d> {
    sha: Sha<'d>,
}

impl<'d> EspSha256<'d> {
    pub fn new(sha: SHA<'d>) -> Self {
        Self { sha: Sha::new(sha) }
    }
}

impl Sha256Backend for EspSha256<'_> {
    fn digest(&mut self, data: &[u8]) -> Result<[u8; 32], Sha256Error> {
        self.digest_parts(&[data])
    }

    fn digest_parts(&mut self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        let mut hasher = self.sha.start::<Sha256>();
        for part in parts {
            let mut remaining = *part;
            while !remaining.is_empty() {
                remaining = match hasher.update(remaining) {
                    Ok(remaining) => remaining,
                    Err(nb::Error::WouldBlock) => continue,
                    Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
                };
            }
        }
        let mut output = [0u8; 32];
        loop {
            match hasher.finish(&mut output) {
                Ok(()) => return Ok(output),
                Err(nb::Error::WouldBlock) => {}
                Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
            }
        }
    }
}

pub fn verify_sha256_accelerator<H: Sha256Backend>(sha: &mut H) {
    let expected_abc = SoftwareSha256
        .digest(b"abc")
        .expect("software SHA-256 is infallible");
    let hardware_abc = sha
        .digest(b"abc")
        .expect("ESP SHA-256 accelerator known-answer test");
    assert_eq!(hardware_abc, expected_abc);
}

/// Public device IDs do not supply a secret root; backend failure panics.
pub fn build_derived_key_store<H: Sha256Backend>(
    device_id: &[u8],
    sha: H,
) -> DerivedPrivateKeyStore<H> {
    DerivedPrivateKeyStore::from_device_id_with_hash(device_id, sha)
        .expect("derive ESP key store with SHA accelerator")
}

/// Derives reproducible material from the public MAC, not a hardware-protected secret root.
pub fn build_device_key_store_from_sha(
    sha: SHA<'static>,
) -> DerivedPrivateKeyStore<EspSha256<'static>> {
    let mut sha = EspSha256::new(sha);
    verify_sha256_accelerator(&mut sha);
    println!("ESP SHA-256 accelerator known-answer test passed");
    let device_mac = efuse::base_mac_address();
    let key_store = build_derived_key_store(device_mac.as_bytes(), sha);
    println!("ESP SHA-256 accelerator key store enabled");
    key_store
}
