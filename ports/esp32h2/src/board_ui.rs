

use esp_hal::{
    Blocking,
    gpio::Level,
    peripherals::{GPIO8, RMT},
    rmt::{Channel, PulseCode, Rmt, Tx, TxChannelConfig, TxChannelCreator},
    time::{Duration, Instant, Rate},
};
use manekey::presence::{PresenceEvent, PresenceObserver, PresenceUiHint};

pub struct StatusPixel {
    channel: Option<Channel<'static, Blocking, Tx>>,
}

impl StatusPixel {
    pub fn new(rmt: RMT<'static>, pin: GPIO8<'static>) -> Self {

        let rmt = Rmt::new(rmt, Rate::from_mhz(32)).expect("RMT clock");
        let channel = rmt
            .channel0
            .configure_tx(
                &TxChannelConfig::default()
                    .with_clk_divider(2)
                    .with_idle_output(true)
                    .with_idle_output_level(Level::Low),
            )
            .expect("RMT TX")
            .with_pin(pin);
        let mut output = Self {
            channel: Some(channel),
        };
        for _ in 0..10 {
            output.send(false);
            esp_hal::delay::Delay::new().delay_millis(20);
        }
        output
    }

    fn send(&mut self, on: bool) {
        let color = if on { 0x202020u32 } else { 0 };
        let mut codes = [PulseCode::end_marker(); 26];
        for (index, code) in codes[..24].iter_mut().enumerate() {
            *code = if color & (1 << (23 - index)) != 0 {
                PulseCode::new(Level::High, 13, Level::Low, 7)
            } else {
                PulseCode::new(Level::High, 6, Level::Low, 14)
            };
        }
        codes[24] = PulseCode::new(Level::Low, 4800, Level::Low, 1);
        let channel = self.channel.take().expect("status pixel owned");
        let mut tx = channel
            .transmit(&codes)
            .unwrap_or_else(|(e, _)| panic!("pixel start: {e:?}"));
        let deadline = Instant::now() + Duration::from_millis(20);
        while !tx.poll() {
            assert!(Instant::now() < deadline, "pixel timeout");
        }
        self.channel = Some(
            tx.wait()
                .unwrap_or_else(|(e, _)| panic!("pixel transfer: {e:?}")),
        );
    }
}

impl PresenceObserver for StatusPixel {
    fn on_presence_event(&mut self, event: PresenceEvent) {
        self.send(event.ui_hint() == PresenceUiHint::TouchRequired);
        crate::presence::EspTextPresenceObserver.on_presence_event(event);
    }
}
