pub struct PhysicalPresence {
    pin: ch32_hal::gpio::Input<'static>,
    state: manekey::presence::TimedPresenceState,
}

impl PhysicalPresence {
    pub fn new(pin: ch32_hal::Peri<'static, ch32_hal::peripherals::PA0>) -> Self {
        Self {
            pin: ch32_hal::gpio::Input::new(pin, ch32_hal::gpio::Pull::Up),
            state: manekey::presence::TimedPresenceConfig::low_active_button("pa0", 30, 20_000)
                .state(),
        }
    }
}

impl manekey::presence::UserPresence for PhysicalPresence {
    fn is_present(&mut self) -> bool {
        self.pin.is_low()
    }

    fn begin_wait(&mut self) {
        self.state.begin_wait(crate::clock::milliseconds());
    }

    fn poll(&mut self) -> manekey::presence::PresenceStatus {
        self.state
            .poll(crate::clock::milliseconds(), self.pin.is_low())
    }

    fn cancel(&mut self) {
        self.state.cancel();
    }

    fn wait_for_presence(&mut self) -> bool {
        self.state.is_confirmed() || self.pin.is_low()
    }
}
