// SPDX-License-Identifier: AGPL-3.0-only
#![no_std]

#[cfg(all(
    any(feature = "nrf54-3ap-candidate", feature = "nrf54-3ap-direct-candidate"),
    any(
        any()                     ,
        any()                                   ,
        feature = "up-always-present",
        any()                             ,
        any()                              ,
        any()                          ,
        any()
    )
))]
compile_error!("3AP candidate cannot include test presence or diagnostic features");

#[cfg(all(feature = "nrf54-3ap-direct-candidate", feature = "nrf54l15-dual-task"))]
compile_error!("3AP direct candidate cannot select the task boundary");









#[cfg(all(feature = "nrf54-tz-3ap-secure-core", feature = "nrf54-tz-3ap-ns-core"))]
compile_error!("Secure and Non-Secure TZ trials require separate images");

#[cfg(all(
    any(feature = "nrf54-tz-3ap-secure-candidate", feature = "nrf54-tz-3ap-ns-candidate"),
    feature = "ble"
))]
compile_error!("3AP TrustZone candidate is BLE-less");

#[cfg(all(
    feature = "runtime",
    not(any(
        feature = "flash-managed-keys",
        feature = "kmu-key-store",
        any()
    ))
))]
compile_error!("product runtime requires a persistent managed key store");

#[cfg(all(feature = "flash-managed-keys", feature = "kmu-key-store"))]
compile_error!("select one persistent managed key backend");




#[cfg(all(
    feature = "cracen-sha256",
    any(
        feature = "trustzone-nonsecure-image",
        feature = "trustzone-nonsecure-shared-image",
        any()
    )
))]
compile_error!("CRACEN product adapters are Secure-owned; initialize them in a Secure entrypoint");

#[cfg(any(
    all(
        feature = "experimental-ml-dsa-fips204",
        feature = "experimental-ml-dsa-fips204-scratch"
    ),
    all(
        feature = "experimental-ml-dsa-fips204",
        feature = "experimental-ml-dsa-mldsa-native"
    ),
    all(
        feature = "experimental-ml-dsa-fips204-scratch",
        feature = "experimental-ml-dsa-mldsa-native"
    )
))]
compile_error!("select exactly one nRF54L15 experimental ML-DSA backend");

#[cfg(any(feature = "ble", any()                                      ))]
pub mod ble_ingress;
pub mod board;
#[cfg(feature = "nrf54-3ap-ble-layout")]
pub mod composite_uart;
#[cfg(any(
    feature = "nrf54-3ap-ble-media",
    any()                                             ,
    feature = "nrf54-3ap-owner-core"
))]
pub mod composite_owner;
#[cfg(any(
    any()                                ,
    feature = "nrf54-3ap-setup-candidate"
))]
pub mod composite_setup;
#[cfg(feature = "cracen-sha256")]
pub mod crypto;
#[cfg(feature = "runtime")]
pub mod crypto_config;
#[cfg(feature = "runtime")]
pub mod entropy;
#[cfg(feature = "runtime")]
pub mod fido;
#[cfg(feature = "experimental-ml-dsa-fips204-scratch")]
pub mod fips204_scratch_workspace;
#[cfg(feature = "flash-managed-keys")]
pub mod flash_key_store;
pub mod interconnect;
#[cfg(feature = "kmu-key-store")]
pub mod kmu;
#[cfg(feature = "kmu-key-store")]
pub mod kmu_key_store;


#[cfg(feature = "nrf54l15-dual-task")]
pub mod mailbox;
#[cfg(feature = "runtime")]
pub mod presence;
#[cfg(feature = "ble")]
pub mod samd11_virtual_hid;






#[cfg(feature = "runtime")]
pub mod storage;
#[cfg(feature = "trustzone-secure-layout")]
pub mod trustzone;
#[cfg(any(feature = "nrf54-tz-3ap-secure-core", feature = "nrf54-tz-3ap-ns-core"))]
pub mod tz_3ap_limits;
#[cfg(feature = "runtime")]
pub mod ui;
