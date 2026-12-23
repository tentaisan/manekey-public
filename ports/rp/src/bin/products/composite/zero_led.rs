
use embassy_rp::{
    Peri,
    gpio::{Level, Pull},
    interrupt::typelevel::Binding,
    peripherals::{PIN_16, PIO0},
    pio::{Config, Direction, InterruptHandler, Pio, ShiftDirection, StateMachine},
};

pub(super) struct PresenceLed {
    sm: StateMachine<'static, PIO0, 0>,
    level: Option<Level>,
}

impl PresenceLed {
    pub(super) fn new(
        pio: Peri<'static, PIO0>,
        pin: Peri<'static, PIN_16>,
        irq: impl Binding<embassy_rp::interrupt::typelevel::PIO0_IRQ_0, InterruptHandler<PIO0>>,
    ) -> Self {
        let Pio {
            mut common,
            mut sm0,
            ..
        } = Pio::new(pio, irq);
        let mut pin = common.make_pio_pin(pin);
        pin.set_pull(Pull::None);
        // 8 MHz PIO, ten cycles per data bit. Hold low for over 380 us
        // between pixels so even back-to-back FIFO entries latch separately.
        let program = pio::pio_asm!(
            ".side_set 1",
            ".wrap_target",
            "reset:",
            "set y, 31       side 0",
            "reset_outer:",
            "set x, 31       side 0",
            "reset_inner:",
            "jmp x-- reset_inner side 0 [2]",
            "jmp y-- reset_outer side 0",
            "pull block      side 0",
            "set y, 23       side 0",
            "bitloop:",
            "out x, 1        side 0 [2]",
            "jmp !x zero     side 1 [2]",
            "jmp y-- bitloop side 1 [3]",
            "jmp reset      side 0",
            "zero:",
            "jmp y-- bitloop side 0 [3]",
            ".wrap",
        );
        let mut config = Config::default();
        config.use_program(&common.load_program(&program.program), &[&pin]);
        let divider_milli = embassy_rp::clocks::clk_sys_freq() / 8_000;
        config.clock_divider = u16::try_from(divider_milli)
            .expect("WS2812 clock divider")
            .into();
        config.clock_divider /= 1000;
        config.shift_out.direction = ShiftDirection::Left;
        sm0.set_config(&config);
        sm0.set_pins(Level::Low, &[&pin]);
        sm0.set_pin_dirs(Direction::Out, &[&pin]);
        sm0.set_enable(true);
        let mut led = Self {
            sm: sm0,
            level: None,
        };
        led.set_low();
        led
    }

    pub(super) fn set_level(&mut self, level: Level) {
        if self.level == Some(level) {
            return;
        }
        // Only the green channel of the GRB frame is used for the UP cue.
        let frame = if level == Level::High {
            0x18_00_00_00
        } else {
            0
        };
        if self.sm.tx().try_push(frame) {
            self.level = Some(level);
        }
    }

    pub(super) fn set_high(&mut self) {
        self.set_level(Level::High);
    }

    pub(super) fn set_low(&mut self) {
        self.set_level(Level::Low);
    }
}
