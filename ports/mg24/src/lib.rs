#![cfg_attr(not(test), no_std)]

pub mod ble_event;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_pskey_request;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_its_request;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_bond_key_policy;
#[cfg(feature = "composite-tz-owner-offline")]
pub mod tz_irk_owner;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_bond_key_gateway;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_bond_cipher_gateway;
#[cfg(feature = "composite-existing-offline")]
pub mod tz_rng_request;




#[cfg(feature = "media-backend")]
pub mod ble_gatt;
#[cfg(feature = "media-backend")]
pub mod ble_link;
#[cfg(feature = "media-backend")]
pub mod ble_session;
#[cfg(any(test, feature = "runtime-msc"))]
pub mod dma_fence;


#[cfg(any(test, feature = "runtime-msc"))]
pub mod radio_pause;
#[cfg(feature = "shared-entropy-owner")]
pub mod random_owner;
#[cfg(any(test, feature = "runtime-msc"))]
pub mod sdk_storage;
pub mod se_command;
#[cfg(any(all(test, feature = "media-backend"), feature = "hse-es256-candidate"))]
pub mod se_es256_candidate;




#[cfg(any(test, all(feature = "se-sdk-command", target_arch = "arm")))]
mod se_sdk;
#[cfg(any(test, feature = "runtime-msc"))]
pub mod storage_access;
#[cfg(any(test, feature = "runtime-msc"))]
pub mod storage_epoch;
#[cfg(any(test, feature = "runtime-msc"))]
pub mod storage_observation;
#[cfg(feature = "up-physical")]
pub mod ui;



#[cfg(all(feature = "persistent-runtime", target_arch = "arm"))]
pub mod boot_media;
#[cfg(feature = "media-backend")]
pub mod flash_media;
#[cfg(feature = "media-backend")]
pub mod its;
#[cfg(feature = "its-ffi")]
pub mod its_ffi;
#[cfg(feature = "media-backend")]
pub mod media_bootstrap;
pub mod media_layout;
pub mod composite_layout;
#[cfg(feature = "composite-existing-offline")]
pub mod composite_existing;
#[cfg(feature = "composite-rsa-candidate")]
pub mod composite_rsa;
#[cfg(feature = "composite-existing-offline")]
pub mod composite_flash;
#[cfg(feature = "composite-existing-offline")]
pub mod composite_uart;
#[cfg(all(feature = "composite-tz-frontend-offline", target_arch = "arm", target_os = "none"))]
pub mod composite_tz_frontend;
#[cfg(any(test, feature = "composite-tz-frontend-offline"))]
pub mod composite_tz_flow;
#[cfg(all(feature = "composite-tz-frontend-offline", any(test, all(target_arch = "arm", target_os = "none"))))]
pub mod local_ble;
#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-frontend-offline", feature = "composite-tz-owner-offline")))]
pub mod composite_tz_uart;
#[cfg(all(feature = "composite-tz-owner-offline", any(test, all(target_arch = "arm", target_os = "none"))))]
pub mod composite_tz_owner;
#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub mod composite_tz_clock;
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub mod secure_counter_candidate;
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub mod composite_tz_presence;
#[cfg(any(test, all(feature = "composite-tz-owner-offline", target_arch = "arm")))]
mod tz_interrupt;
#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub mod composite_tz_run;
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub mod composite_tz_mpu;
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub mod composite_tz_event;
#[cfg(feature = "composite-existing-offline")]
pub mod composite_uart_pump;
#[cfg(feature = "composite-existing-offline")]
pub mod composite_task_owner;
#[cfg(all(feature = "composite-rtos-candidate", feature = "persistent-runtime"))]
pub mod composite_task_run;
#[cfg(feature = "composite-msc-candidate")]
pub mod composite_scoped;
#[cfg(feature = "composite-msc-candidate")]
pub mod composite_schedule;
#[cfg(feature = "composite-msc-candidate")]
pub mod composite_drain;
#[cfg(feature = "composite-msc-candidate")]
pub mod composite_direct;
#[cfg(all(feature = "composite-msc-candidate", feature = "persistent-runtime"))]
pub mod composite_run;
#[cfg(feature = "composite-setup-candidate")]
pub mod composite_setup;
#[cfg(any(test, feature = "composite-setup-candidate", feature = "composite-tz-owner-offline"))]
pub mod clock_watch;
#[cfg(any(all(test, feature = "media-backend"), feature = "composite-sdk-ffi-candidate"))]
pub mod composite_sdk_ffi;
#[cfg(any(test, feature = "composite-rtos-candidate"))]
pub mod composite_rtos_notification;
#[cfg(all(feature = "composite-irq-candidate", target_arch = "arm"))]
pub mod composite_uart_init;
#[cfg(all(feature = "composite-irq-candidate", target_arch = "arm"))]
mod serial_config;
#[cfg(feature = "composite-irq-candidate")]
pub mod composite_rx;
#[cfg(all(feature = "composite-msc-candidate", feature = "persistent-runtime", target_arch = "arm"))]
pub mod composite_boot;


pub mod msc_worker;


#[cfg(feature = "media-backend")]
pub mod persistent_ctap;
#[cfg(feature = "persistent-runtime")]
pub mod persistent_runtime;
#[cfg(feature = "media-backend")]
pub mod pskey;
#[cfg(feature = "pskey-ffi")]
pub mod pskey_ffi;


#[cfg(any(feature = "ble-ram-runtime-probe", any()                             , all(test, feature = "composite-tz-owner-offline")))]
pub mod ram_pskey;






#[cfg(all(feature = "runtime-msc", target_arch = "arm"))]
pub mod runtime_msc;
#[cfg(feature = "media-backend")]
pub mod runtime_provision;
