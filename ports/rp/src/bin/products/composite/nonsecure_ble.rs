
use super::Irqs;
use defmt::{info, warn};
use embassy_futures::join::join;
use manekey::transport::ble::{BleFidoProfileHandler, FidoBleProfile};
use trouble_host::prelude::*;

include!("../ble/pico_cyw43_ble_common.rs");

struct MultiBleRuntime;
impl PicoBleFidoRuntime for MultiBleRuntime {
    const TICK_MS: u64 = 100;
}
include!("../ble/pico_cyw43_multi_ble_run.rs");

#[embassy_executor::task]
pub(super) async fn radio_task() {
    let frontend = loop {
        if let Some(frontend) = super::ble_ingress::CompositeBleIngress::attach(BLE_PACKET_LEN) {
            break frontend;
        }
        embassy_time::Timer::after_millis(1).await;
    };
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    let (bt, control) = init_cyw43_bluetooth(
        &spawner,
        unsafe { embassy_rp::peripherals::PIN_23::steal() },
        unsafe { embassy_rp::peripherals::PIN_25::steal() },
        unsafe { embassy_rp::peripherals::PIO0::steal() },
        unsafe { embassy_rp::peripherals::PIN_24::steal() },
        unsafe { embassy_rp::peripherals::PIN_29::steal() },
        unsafe { embassy_rp::peripherals::DMA_CH0::steal() },
        unsafe { embassy_rp::peripherals::DMA_CH1::steal() },
    )
    .await;
    spawner.spawn(cyw43_board_ui_task(control).unwrap());
    let store = unsafe {
        manekey::boundary::ble_bond_gateway::ArmBleBondGatewayStore::new(
            manekey::security::layout::COMPOSITE_BLE_BOND_GATEWAY_ADDRESS,
        )
    };
    run_multi_ble(ExternalController::<_, 10>::new(bt), (), frontend, store).await;
}
