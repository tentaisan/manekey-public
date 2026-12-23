#![no_std]

#[cfg(all(feature = "nrf-cc310-rsa-keygen", any(feature = "nrf-cryptocell-p256", feature = "nrf-cryptocell-rsa-probe", feature = "nrf-ble-mpu-product")))]
compile_error!("CC310 RSA keygen trial excludes other uncoordinated CryptoCell and MPU implementations");

pub mod board;
#[path = "../../nrf-common/src/bond_record.rs"]
pub mod bond_record;
#[cfg(feature = "nrf-composite-ecc-existing-experimental")]
pub mod composite_existing;
#[cfg(feature = "nrf-3ap-setup-experimental")]
pub mod composite_setup;
#[cfg(feature = "nrf-cryptocell-sha256")]
pub mod crypto;
pub mod entropy;
pub mod fido;
#[cfg(feature = "nrf-flash-storage")]
mod flash_lease;
#[cfg(feature = "nrf-internal-uart")]
pub mod internal_uart;
pub mod key_store;
#[cfg(any(feature = "nrf-mpu-product", feature = "nrf-ble-mpu-product"))]
pub mod mpu_usb;


#[cfg(feature = "nrf-object-media-experimental")]
mod object_region;
#[cfg(feature = "nrf-cryptocell-p256")]
pub mod p256;
pub mod presence;
#[cfg(any(
    feature = "nrf-3ap-mpu-core",
    feature = "nrf-3ap-task-experimental"
))]
mod rtc_elapsed;
#[cfg(feature = "experimental-ml-dsa-fips204")]
pub mod signature_backend;


pub mod storage;
#[cfg(feature = "client-pin-volatile")]
pub mod token_clock;
#[cfg(any(feature = "nrf-ccid-experimental", feature = "nrf-usb-ccid"))]
pub mod usb_ccid;
pub mod usb_hid;
#[cfg(feature = "nrf-internal-uart")]
pub mod usb_ingress;
