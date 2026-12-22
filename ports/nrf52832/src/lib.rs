#![no_std]
















































#[cfg(all(
    feature = "ble-single-unbounded-physical-candidate",
    any(
        any()                               ,
        any()                           ,
        any()                                        ,
        any()                                ,
        feature = "composite-3ap"
    )
))]
compile_error!("single physical candidate cannot use diagnostic or 3AP features");

















#[cfg(all(
    feature = "experimental-ble-fido",
    not(any(
        feature = "ble-fido-1k",
        feature = "ble-uart-3ap-probe",
        any()
    ))
))]
compile_error!("select ble-fido-1k for existing BLE FIDO media or an explicit 3AP probe");
#[cfg(all(
    any(feature = "ble-fido-1k", any()                             ),
    feature = "composite-3ap"
))]
compile_error!("1 KiB FIDO logical pages cannot be combined with 4 KiB card roots");
#[cfg(all(feature = "experimental-ble-fido", feature = "direct-critical-section"))]
compile_error!("BLE requires --no-default-features: SoftDevice owns the critical-section provider");


#[cfg(all(
    feature = "experimental-ble-fido",
    feature = "composite-3ap",
    not(any(any()                         , feature = "ble-uart-3ap-probe"))
))]
compile_error!("Direct NVMC composite media cannot be enabled with BLE");






























#[cfg(all(
    any(
        any()                           ,
        any()                                    ,
        feature = "composite-setup-candidate"
    ),
    any(
        any()                            ,
        feature = "composite-uart-candidate"
    ),
))]
compile_error!("composite setup and runtime modes must not be combined");

#[cfg(feature = "fido-core")]
pub mod ble_keepalive;
pub mod ble_service_gate;






pub mod ble_callback_gate;
#[cfg(any(feature = "ble-event-pump-core", test))]
pub mod ble_event_pump;


pub mod board;
#[cfg(any(feature = "ble-volatile-bond-probe", test))]
#[path = "../../nrf-common/src/bond_record.rs"]
pub mod bond_record;
#[cfg(all(
    any(feature = "composite-3ap", feature = "ble-single-journal-probe"),
    any(feature = "ble-volatile-bond-probe", test)
))]
pub mod bond_journal;
#[cfg(all(any(feature = "ble-single-journal-probe", feature = "ble-single-two-state-probe"), feature = "composite-3ap"))]
compile_error!("standalone FIDO bond evaluation cannot be combined with 3AP");
#[cfg(feature = "fido-core")]
pub mod clock;
#[cfg(feature = "composite-3ap")]
pub mod composite;
#[cfg(feature = "fido-core")]
pub mod entropy;
#[cfg(any(
    any()                   ,
    feature = "composite-3ap",
    feature = "ble-sync-flash-probe"
))]
pub mod fido_media;
#[cfg(all(
    any(any()                              , feature = "ble-uart-fido-probe"),
    target_arch = "arm"
))]
pub mod internal_uart;
#[cfg(any(
    any()                   ,
    feature = "composite-3ap",
    feature = "ble-sync-flash-probe"
))]
pub mod managed;
#[cfg(any(any()                   , feature = "composite-3ap"))]
pub mod media;






































#[cfg(any(
    any()                  ,
    feature = "composite-uart-candidate",
    any()                                    ,
    feature = "composite-setup-candidate",
    feature = "ble-physical-up-probe"
))]
pub mod presence;
#[cfg(all(feature = "ble-sync-flash-probe", target_arch = "arm"))]
pub mod sync_sd_flash;
#[cfg(any(feature = "ble-sync-flash-probe", test))]
mod sync_sd_flash_state;
