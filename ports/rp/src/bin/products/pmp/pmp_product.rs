#![no_std]
#![no_main]

#[cfg(any(
    any()                                    ,
    any()                                        ,
    any()                                              ,
    feature = "up-always-present"
))]
compile_error!("PMP product entry excludes private diagnostics; use the private probe entry");

#[cfg(all(
    feature = "riscv-pmp-composite-owner-common",
    not(feature = "experimental-ml-dsa-mldsa-native")
))]
compile_error!(
    "PMP 3AP product requires the native ML-DSA backend; the stack-based backend is not qualified"
);

#[cfg(not(any(
    feature = "riscv-pmp-usb-frontend",
    feature = "riscv-pmp-ble-monitor-image"
)))]
compile_error!("PMP product entry requires a USB frontend or split BLE monitor");

include!("pmp_entrypoint.rs");
