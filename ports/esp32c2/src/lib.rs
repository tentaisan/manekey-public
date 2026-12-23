#![no_std]

#[cfg(feature = "ap-ecc-composite")]
#[path = "../../esp-common/src/ap_composite.rs"]
pub mod ap_composite;
#[cfg(feature = "ap-single-core")]
#[path = "../../esp-common/src/ap_single.rs"]
pub mod ap_single;
#[cfg(any(any()                        , feature = "ap-single-uart"))]
#[path = "../../esp-common/src/chunk_uart.rs"]
pub mod chunk_uart;
#[cfg(feature = "ap-single-hw-ecc")]
#[path = "../../esp-common/src/ecc_point.rs"]
pub mod ecc_point;
#[cfg(feature = "ap-single-hw-sha")]
pub mod card_sha;
#[cfg(any(feature = "ap-ecc-composite", feature = "ap-single-core"))]
#[path = "../../esp-common/src/object_flash.rs"]
pub mod object_flash;






#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    esp_println::println!("ESP8684 fatal error; execution stopped; RAM dump disabled");
    loop {
        core::hint::spin_loop();
    }
}

#[path = "../../esp-common/src/aes_known_answer.rs"]
mod aes_known_answer;
#[path = "../../esp-common/src/sha.rs"]
mod sha;
pub mod crypto {
    pub use crate::{aes_known_answer::*, sha::*};

    pub type EspAes256<'d> = manekey::crypto_service::aes::SoftwareAes256Block;
}






pub mod board;
#[cfg(feature = "status-led-gpio8")]
pub mod board_ui;
#[cfg(feature = "status-led-gpio8")]
pub type StatusObserver = board_ui::StatusLed;
#[cfg(all(feature = "internal-uart", not(feature = "status-led-gpio8")))]
pub type StatusObserver = presence::EspTextPresenceObserver;
#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/client_pin.rs"]
pub mod client_pin;
#[path = "../../esp-common/src/entropy.rs"]
pub mod entropy;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/fido_gpio2_boot9.rs"]
pub mod fido;
#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/flash_region.rs"]
pub mod flash_region;
#[cfg(any(any()          , feature = "ap-single-uart"))]
#[path = "../../esp-common/src/ingress.rs"]
pub mod ingress;
#[cfg(any(any()          , feature = "ap-single-uart"))]
#[path = "../../esp-common/src/internal_ingress.rs"]
pub mod internal_ingress;



#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/managed_key_storage.rs"]
pub mod managed_key_storage;
#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/pin_flash_storage.rs"]
pub mod pin_flash_storage;
#[cfg(feature = "internal-uart")]
#[path = "../../esp-common/src/presence.rs"]
pub mod presence;
#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/shared_flash_storage.rs"]
pub mod shared_flash_storage;
#[cfg(feature = "shared-flash")]
#[path = "../../esp-common/src/storage.rs"]
pub mod storage;
