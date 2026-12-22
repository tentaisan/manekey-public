#![no_std]
#![no_main]










#[cfg(all(feature = "nrf54-tz-3ap-secure-core", not(feature = "nrf54-tz-3ap-secure-candidate")))]
compile_error!("3AP Secure core requires its explicit physical-UP candidate");
#[cfg(all(feature = "nrf54-tz-3ap-secure-candidate", feature = "up-always-present"))]
compile_error!("3AP Secure candidate cannot use Always UP");

#[cfg(feature = "nrf54-tz-3ap-secure-candidate")]
#[unsafe(no_mangle)]
#[used]
static MANEKEY_NRF54_TZ_3AP_ABI_12K_2048: u32 = 0x4d4b5432;

#[cfg(feature = "nrf54-tz-3ap-secure-candidate")]
#[unsafe(no_mangle)]
#[used]
static MANEKEY_NRF54_TZ_3AP_SECURE_CANDIDATE: u32 = 0x4d4b5453;

#[path = "../../tz_uart_secure_app.rs"]
mod app;
type SelectedObserver = ();
