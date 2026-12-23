#![no_std]

extern crate alloc;

#[cfg(not(feature = "usb-worker-image"))]
pub mod applications;
#[cfg(not(feature = "usb-worker-image"))]
pub mod fido;
#[cfg(not(feature = "usb-worker-image"))]
pub mod media;

#[cfg(all(target_os = "none", not(feature = "usb-worker-image")))]
pub mod rom_flash;

#[cfg(all(
    target_os = "none",
    feature = "firmware",
    not(feature = "usb-worker-image")
))]
mod firmware;

#[cfg(all(
    target_os = "none",
    any(feature = "firmware", feature = "usb-worker-image")
))]
mod usb_io;

#[cfg(all(
    target_os = "none",
    any(feature = "usb-worker-image", feature = "firmware")
))]
mod usb_descriptors;
