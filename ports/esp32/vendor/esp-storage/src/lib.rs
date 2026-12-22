// Modified by ManeKey for the product build. See NOTICE.








































#![cfg_attr(not(all(test, feature = "emulation")), no_std)]

#[macro_use]
extern crate esp_metadata_generated;

#[cfg_attr(not(feature = "emulation"), path = "hardware.rs")]
#[cfg_attr(feature = "emulation", path = "stub.rs")]
mod chip_specific;

mod buffer;
mod common;

pub use common::{Flash, FlashStorage, FlashStorageError};

pub mod ll;
mod nor_flash;
mod storage;

#[cfg(not(feature = "emulation"))]
mod mmu;

mod encrypted;

#[cfg(not(feature = "emulation"))]
#[inline(always)]
fn maybe_with_critical_section<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(all(feature = "critical-section", not(feature = "wroom-cooperative-flash")))]
    {
        static LOCK: esp_sync::RawMutex = esp_sync::RawMutex::new();

        LOCK.lock(f)
    }

    #[cfg(any(not(feature = "critical-section"), feature = "wroom-cooperative-flash"))]
    f()
}

#[cfg(feature = "emulation")]
fn maybe_with_critical_section<R>(f: impl FnOnce() -> R) -> R {
    f()
}


#[cfg(not(feature = "emulation"))]
pub fn flash_encryption() -> bool {
    esp_hal::efuse::flash_encryption()
}
