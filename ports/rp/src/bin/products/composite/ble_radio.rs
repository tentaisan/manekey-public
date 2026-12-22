
#![allow(dead_code)]
use super::Irqs;
use defmt::{info, warn};
use embassy_futures::join::join;
use embassy_rp::peripherals::PIO0;
use manekey::transport::ble::{BleFidoProfileHandler, FidoBleProfile};
use manekey_rp::platform::rp::storage::SharedRpFlash;
use trouble_host::prelude::*;

include!("../ble/pico_cyw43_ble_common.rs");

struct MultiBleRuntime;
impl PicoBleFidoRuntime for MultiBleRuntime {
    const TICK_MS: u64 = 100;
}

include!("../ble/pico_cyw43_multi_ble_run.rs");

pub(super) struct Hardware {
    pwr: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_23>,
    cs: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_25>,
    pio: embassy_rp::Peri<'static, embassy_rp::peripherals::PIO0>,
    dio: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_24>,
    clk: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_29>,
    dma0: embassy_rp::Peri<'static, embassy_rp::peripherals::DMA_CH0>,
    dma1: embassy_rp::Peri<'static, embassy_rp::peripherals::DMA_CH1>,
}

impl Hardware {
    pub(super) fn new(
        pwr: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_23>,
        cs: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_25>,
        pio: embassy_rp::Peri<'static, embassy_rp::peripherals::PIO0>,
        dio: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_24>,
        clk: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_29>,
        dma0: embassy_rp::Peri<'static, embassy_rp::peripherals::DMA_CH0>,
        dma1: embassy_rp::Peri<'static, embassy_rp::peripherals::DMA_CH1>,
    ) -> Self {
        Self {
            pwr,
            cs,
            pio,
            dio,
            clk,
            dma0,
            dma1,
        }
    }
}

pub(super) struct Prepared {
    bt: cyw43::bluetooth::BtDriver<'static>,
    control: cyw43::Control<'static>,
}

impl Prepared {
    pub(super) async fn set_led(&mut self, on: bool) {
        self.control.gpio_set(0, on).await;
    }
}

pub(super) enum Radio {
    Pending(Hardware),
    Prepared(Prepared),
}

pub(super) async fn prepare(spawner: &embassy_executor::Spawner, hardware: Hardware) -> Prepared {
    let (bt, control) = init_cyw43_bluetooth(
        spawner,
        hardware.pwr,
        hardware.cs,
        hardware.pio,
        hardware.dio,
        hardware.clk,
        hardware.dma0,
        hardware.dma1,
    )
    .await;
    Prepared { bt, control }
}

#[embassy_executor::task]
async fn composite_led_task(mut control: cyw43::Control<'static>) -> ! {
    let mut previous = true;
    loop {
        let on = super::FIDO_LED.load(core::sync::atomic::Ordering::Acquire)
            || super::NATIVE_LED.load(core::sync::atomic::Ordering::Acquire);
        if on != previous {
            control.gpio_set(0, on).await;
            previous = on;
        }
        embassy_time::Timer::after_millis(20).await;
    }
}

#[embassy_executor::task]
pub(super) async fn radio_task(radio: Radio, flash: &'static SharedRpFlash<'static>) {
    let mut frontend = None;
    for _ in 0..5000 {
        frontend = super::ble_ingress::CompositeBleIngress::attach(BLE_PACKET_LEN);
        if frontend.is_some() {
            break;
        }
        embassy_time::Timer::after_millis(1).await;
    }
    let Some(frontend) = frontend else {
        defmt::error!("Composite BLE arbiter unavailable");
        return;
    };
    let spawner = unsafe { embassy_executor::Spawner::for_current_executor() }.await;
    let Prepared { bt, control } = match radio {
        Radio::Pending(hardware) => prepare(&spawner, hardware).await,
        Radio::Prepared(prepared) => prepared,
    };
    spawner.spawn(composite_led_task(control).unwrap());
    let controller: ExternalController<_, 10> = ExternalController::new(bt);
    run_multi_ble(controller, (), frontend, selected_ble_bond_store(flash)).await;
}
