// Modified by ManeKey for product packaging. See the port NOTICE.
#![no_std]
#![allow(incomplete_features)]
#![cfg_attr(
    docsrs,
    doc = "<div style='padding:30px;background:#810;color:#fff;text-align:center;'><p>You might want to <a href='https://docs.embassy.dev/nrf-softdevice'>browse the `nrf-softdevice` documentation on the Embassy website</a> instead.</p><p>The documentation here on `docs.rs` is built for a single chip and single softdevice only (nRF52840 and s140 in particular), while on the Embassy website you can pick your exact combination from the top menu. Available APIs change depending on the chip and softdevice.</p></div>\n\n"
)]

pub(crate) mod util;

#[cfg(not(any(any()                  , feature = "ble-peripheral",)))]
compile_error!("You must activate at least one of the following features: ble-central, ble-peripheral");

#[cfg(not(any(
    any()           ,
    any()           ,
    any()           ,
    feature = "s132",
    any()
)))]
compile_error!("No softdevice feature activated. You must activate exactly one of the following features: s112, s113, s122, s132, s140");
















#[cfg(not(any(
    any()               ,
    any()               ,
    any()               ,
    any()               ,
    feature = "nrf52832",
    any()               ,
    any()               ,
)))]
compile_error!("No chip feature activated. You must activate exactly one of the following features: nrf52810, nrf52811, nrf52832, nrf52833, nrf52840");




































#[cfg(not(any(
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , feature = "s132"),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(feature = "nrf52832", any()           ),
    all(feature = "nrf52832", any()           ),
    all(feature = "nrf52832", feature = "s132"),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
    all(any()               , any()           ),
)))]
compile_error!("The selected chip and softdevice are not compatible.");







#[cfg(all(
    feature = "ble-peripheral",
    not(any(any()           , any()           , feature = "s132", any()           ))
))]
compile_error!("The selected softdevice does not support ble-peripheral.");















#[cfg(feature = "nrf52832")]
use nrf52832_pac as pac;










#[cfg(feature = "s132")]
pub use nrf_softdevice_s132 as raw;




pub(crate) mod fmt;

#[cfg(feature = "critical-section-impl")]
mod critical_section_impl;

mod events;
pub use events::*;
mod flash;
pub use flash::*;
mod raw_error;
pub use raw_error::*;
pub mod ble;
mod softdevice;
pub use softdevice::*;

mod temperature;
pub use temperature::temperature_celsius;

mod random;
pub use nrf_softdevice_macro::*;
pub use random::random_bytes;
