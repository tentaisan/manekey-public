#![no_std]
#![cfg_attr(feature = "wroom-cooperative-flash", feature(asm_experimental_arch))]

#[cfg(all(
    feature = "board-wroom-32e",
    feature = "ble-dual-core",
    feature = "ap-three-app-base",
    not(feature = "wroom-cooperative-flash")
))]
compile_error!("WROOM 3AP dual-core requires wroom-cooperative-flash");

#[cfg(feature = "wroom-cooperative-flash")]
pub mod flash_rendezvous;

#[cfg(feature = "ap-ecc-composite")]
#[path = "../../esp-common/src/ap_composite.rs"]
pub mod ap_composite;
#[cfg(feature = "ap-object-media")]
#[path = "../../esp-common/src/object_flash.rs"]
pub mod object_flash;
#[cfg(feature = "ap-uart-ccid")]
#[path = "../../esp-common/src/chunk_uart.rs"]
pub mod chunk_uart;
#[cfg(feature = "ble-dual-core")]
#[path = "../../esp-common/src/app_core.rs"]
pub mod app_core;
#[cfg(feature = "ble")]
#[path = "../../esp-common/src/ble_fido.rs"]
pub mod ble_fido;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/ble_ingress.rs"]
pub mod ble_ingress;
pub mod board;
pub mod board_ui;
#[cfg(feature = "client-pin-flash")]
#[path = "../../esp-common/src/client_pin.rs"]
pub mod client_pin;
#[path = "../../esp-common/src/crypto.rs"]
pub mod crypto;
#[path = "../../esp-common/src/entropy.rs"]
pub mod entropy;
#[cfg(feature = "ble")]
pub mod fido;
#[path = "../../esp-common/src/flash_region.rs"]
pub mod flash_region;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/ingress.rs"]
pub mod ingress;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/internal_ingress.rs"]
pub mod internal_ingress;
#[cfg(any(feature = "ble-dual-task", feature = "ble-dual-core"))]
#[path = "../../esp-common/src/mailbox.rs"]
pub mod mailbox;
#[cfg(feature = "flash-managed-keys")]
#[path = "../../esp-common/src/managed_key_storage.rs"]
pub mod managed_key_storage;
#[cfg(feature = "experimental-ml-dsa-fips204-scratch")]
pub mod ml_dsa_scratch;
#[cfg(feature = "client-pin-flash")]
#[path = "../../esp-common/src/pin_flash_storage.rs"]
pub mod pin_flash_storage;
#[path = "../../esp-common/src/presence.rs"]
pub mod presence;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/fido.rs"]
pub mod shared_fido;
#[cfg(feature = "ble-security")]
#[path = "../../esp-common/src/shared_flash_storage.rs"]
pub mod shared_flash_storage;
#[path = "../../esp-common/src/storage.rs"]
pub mod storage;
#[path = "../../esp-common/src/ui.rs"]
pub mod ui;
