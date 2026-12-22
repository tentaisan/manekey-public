

pub mod ccid_bulk;
pub mod ccid_control;
pub mod ccid_mutation_admission;
pub mod ccid_polling_session;
pub mod ccid_tracking;
pub mod direct_ccid;

#[cfg(all(feature = "embassy-usb-transport", any(target_os = "none", test)))]
pub mod embassy;
pub mod exchange;
#[cfg(feature = "usb-device-transport")]
pub mod polling_ccid;
#[cfg(feature = "usb-device-transport")]
pub mod polling_hid;
#[cfg(all(
    feature = "privileged-ccid-owner-host-test",
    not(target_os = "none"),
    not(test)
))]
#[path = "embassy/privileged_ccid_owner.rs"]
pub mod privileged_ccid_owner;
