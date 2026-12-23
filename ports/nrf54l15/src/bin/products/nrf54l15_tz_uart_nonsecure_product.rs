#![no_std]
#![no_main]













#[cfg(all(feature = "nrf54-tz-3ap-ns-core", not(feature = "nrf54-tz-3ap-ns-candidate")))]
compile_error!("3AP Non-Secure core requires its explicit candidate");

#[cfg(feature = "nrf54-tz-3ap-ns-candidate")]
#[unsafe(no_mangle)]
#[used]
static MANEKEY_NRF54_TZ_3AP_ABI_12K_2048: u32 = 0x4d4b5432;

#[cfg(feature = "nrf54-tz-3ap-ns-candidate")]
#[unsafe(no_mangle)]
#[used]
static MANEKEY_NRF54_TZ_3AP_NS_CANDIDATE: u32 = 0x4d4b544e;

#[path = "../../tz_uart_ns_app.rs"]
mod app;

#[cortex_m_rt::entry]
/// Requires the matching initialized Secure image, NSC gateway and delegated UART/DMA/shared-memory layout.
fn main() -> ! {
    #[cfg(feature = "nrf54-tz-3ap-ns-candidate")]
    core::hint::black_box(&MANEKEY_NRF54_TZ_3AP_ABI_12K_2048);
    #[cfg(feature = "nrf54-tz-3ap-ns-candidate")]
    core::hint::black_box(&MANEKEY_NRF54_TZ_3AP_NS_CANDIDATE);
    app::run::<()>()
}
