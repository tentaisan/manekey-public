
#![no_std]
#![allow(async_fn_in_trait)]

#[cfg(all(
    feature = "compose",
    not(any(
        feature = "compose-fido",
        feature = "compose-piv",
        feature = "compose-openpgp"
    ))
))]
compile_error!(
    "compose requires at least one compose-fido, compose-piv, or compose-openpgp feature"
);





pub mod card_reader;




#[cfg(any(
    feature = "composite",
    all(feature = "compose-piv", feature = "compose-openpgp")
))]
pub mod composite;
#[cfg(feature = "maintenance")]
pub mod composite_maintenance;
#[cfg(feature = "composite-batch-maintenance")]
pub mod composite_setup_frame;
#[cfg(feature = "composite-batch-maintenance")]
pub mod composite_setup_serial;
#[cfg(feature = "composite-setup-usb")]
pub mod composite_setup_usb;
#[cfg(feature = "composite-batch-maintenance")]
pub mod composite_setup_worker;
#[cfg(any(
    feature = "compose-fido",
    feature = "compose-piv",
    feature = "compose-openpgp"
))]
pub mod composition;
#[cfg(feature = "guarded-storage")]
pub mod guarded_storage;
#[cfg(feature = "maintenance")]
pub mod maintenance_control;
#[cfg(feature = "maintenance-polling-usb")]
pub mod maintenance_polling_usb;
#[cfg(feature = "maintenance-usb")]
pub mod maintenance_usb;
#[cfg(all(
    feature = "maintenance",
    any(feature = "piv-only", feature = "openpgp-only")
))]
pub mod native_maintenance;
#[cfg(feature = "openpgp-only")]
pub mod openpgp_only;
#[cfg(feature = "maintenance")]
pub mod piv_maintenance;
#[cfg(feature = "piv-only")]
pub mod piv_only;
pub mod spi;
pub mod time_units;
pub mod uart_rx;

#[cfg(feature = "boxed-ap-owner")]
pub mod boxed_apdu;

#[cfg(any(
    feature = "boxed-ap-owner",
    feature = "object-media-alloc",
    feature = "composite",
    all(feature = "compose-piv", feature = "compose-openpgp"),
    feature = "piv-media",
    feature = "openpgp-media"
))]
extern crate alloc;



#[cfg(feature = "embassy-time")]
pub mod embassy_time;
#[cfg(feature = "gpio-i2c")]
pub mod gpio_i2c;
#[cfg(feature = "object-media")]
pub mod object_media;



pub trait Timing {
    fn delay_ticks(&mut self, ticks: u32);
    async fn delay_us(&mut self, micros: u64);
}
