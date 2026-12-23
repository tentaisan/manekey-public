
use core::cell::RefCell;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use manekey::ctaphid::hash::{Sha256Backend, Sha256Error};

use crate::crypto::EspSha256;





/// Critical-section shared SHA state; platform must provide cross-core exclusion and protected placement.
pub type SharedEspShaPeripheral = Mutex<CriticalSectionRawMutex, RefCell<EspSha256<'static>>>;

#[derive(Clone, Copy)]
pub struct SharedEspSha256 {
    pub(super) shared: &'static SharedEspShaPeripheral,
}

impl Sha256Backend for SharedEspSha256 {
    fn digest(&mut self, data: &[u8]) -> Result<[u8; 32], Sha256Error> {
        self.shared.lock(|sha| sha.borrow_mut().digest(data))
    }

    fn digest_parts(&mut self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        self.shared.lock(|sha| sha.borrow_mut().digest_parts(parts))
    }
}
