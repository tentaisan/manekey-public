#![no_std]






#[cfg(all(feature = "fido", not(any(any()              , feature = "page-512"))))]
compile_error!("FIDO requires an explicit journal geometry");







#[cfg(all(feature = "card-ccid", any(feature = "fido", feature = "usb-probe")))]
compile_error!("card, FIDO, and USB HID probes require separate builds");
#[cfg(all(
    feature = "card-ccid",
    any(
        all(feature = "card-piv", feature = "card-openpgp"),
        not(any(feature = "card-piv", feature = "card-openpgp"))
    )
))]
compile_error!("select exactly one card application");
#[cfg(all(
    feature = "card-ccid",
    not(any(any()              , feature = "page-512"))
))]
compile_error!("card images require an explicit journal geometry");
#[cfg(all(feature = "card-compact", not(feature = "page-512")))]
compile_error!("compact card images require 512-byte journal pages");
#[cfg(all(feature = "card-compact", feature = "card-setup"))]
compile_error!("the compact provider is only needed in the normal card image");












#[cfg(all(feature = "pmp-monitor", feature = "usb-task"))]
compile_error!("Task and PMP use separate runtime images");

#[cfg(feature = "atecc-entropy")]
pub mod clock;
#[cfg(feature = "atecc-entropy")]
pub mod entropy;
#[cfg(feature = "fido")]
pub mod fido;


#[cfg(any(feature = "fido", feature = "card-ccid"))]
pub mod media;
#[cfg(feature = "card-setup")]
mod physical_presence;
#[cfg(feature = "pmp-monitor")]
pub mod pmp;
#[cfg(feature = "card-setup")]
pub use physical_presence::PhysicalPresence;


#[cfg(feature = "usb-bus")]
pub mod usb;
#[cfg(feature = "usb-bus")]
mod usb_event;
#[cfg(feature = "usb-bus")]
pub mod usb_layout;
