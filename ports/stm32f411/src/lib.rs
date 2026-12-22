#![no_std]






















#[cfg(all(feature = "f411-standalone-setup", any(any()                               , feature = "f411-standalone-blank-link-analysis", any()                                 )))]
compile_error!("standalone blank setup cannot include public policy or link analysis");

#[cfg(all(feature = "f411-direct-standalone", feature = "f411-dual-standalone"))]
compile_error!("select one standalone boundary model");




pub mod board;
#[cfg(feature = "f411-otg-ccid-tracking")]
pub use manekey::transport::usb::ccid_tracking;
#[cfg(feature = "f411-otg-ccid-tracking")]
pub mod ccid_flash_candidate;
#[cfg(feature = "composite-capture-link")]
pub mod composite_flash_migration_link;
#[cfg(feature = "composite-flash-readonly")]
pub mod composite_flash_readonly;
#[cfg(feature = "composite-runtime-experimental")]
pub mod composite_runtime;
#[cfg(feature = "f411-setup-worker-core")]
pub mod composite_setup;


#[cfg(feature = "composite-link-fixture")]
pub mod composite_shared;
#[cfg(feature = "experimental-adc-lsi-entropy")]
pub mod entropy;




pub mod flash_geometry;
pub mod device_root_provision;
#[cfg(feature = "product-layout")]
pub mod device_root_flash;
#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-setup-transport-core"))]
pub mod turn_flash;
#[path = "../../stm32-common/src/internal_uart.rs"]
pub mod internal_uart;
#[cfg(feature = "product-layout")]
pub mod key_store;
#[cfg(feature = "mpu-usb-hid")]
pub mod mpu_usb;


#[cfg(feature = "product-layout")]
pub mod storage;
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
mod paired_lease;
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
mod paired_idle;
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
mod paired_pages;
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
mod paired_runtime;
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
mod paired_preerase;
#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"))]
mod flash_reservation;
pub mod ui;
#[cfg(feature = "mpu-fido-worker-link-probe")]
pub mod fido_flash_turn;
