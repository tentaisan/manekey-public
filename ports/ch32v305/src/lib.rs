#![no_std]

#[cfg(all(feature = "usb-3ap-es256", feature = "fido-setup"))]
compile_error!("Use the separate FIDO image to provision blank key storage");

#[cfg(feature = "fido-mldsa-native")]
pub mod clock;

#[cfg(feature = "fido-base")]
pub mod fido;
pub mod hardware_rng;
#[cfg(feature = "fido-base")]
pub mod media;
pub mod media_layout;
pub mod rng_core;
pub mod rx_queue;


pub mod uart;
#[cfg(feature = "usb-stack")]
pub mod usb_clock;
#[cfg(feature = "usb-stack")]
pub mod usb_driver;
pub mod usb_policy;
