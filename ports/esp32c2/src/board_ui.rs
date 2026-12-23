

use esp_hal::{
    gpio::{Level, Output},
    peripherals::GPIO8,
};
use manekey::presence::{PresenceEvent, PresenceObserver, PresenceUiHint};

pub struct StatusLed {
    blue: Output<'static>,
}

impl StatusLed {
    pub fn new(pin: GPIO8<'static>) -> Self {

        let blue = Output::new(pin, Level::High, Default::default());
        esp_println::println!(
            "ESP8684 GPIO8 active-low blue status selected; observation required"
        );
        Self { blue }
    }
}

impl PresenceObserver for StatusLed {
    fn on_presence_event(&mut self, event: PresenceEvent) {
        self.blue
            .set_level(if event.ui_hint() == PresenceUiHint::TouchRequired {
                Level::Low
            } else {
                Level::High
            });
        crate::presence::EspTextPresenceObserver.on_presence_event(event);
    }
}
