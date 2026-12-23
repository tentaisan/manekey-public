

const MASK: u32 = 0x00ff_ffff;
const TICK_MS: u32 = 125;

pub(crate) struct RtcElapsed {
    last: u32,
    milliseconds: u32,
}

impl RtcElapsed {
    pub(crate) const fn new() -> Self {
        Self {
            last: 0,
            milliseconds: 0,
        }
    }


    pub(crate) fn sample(&mut self, counter: u32) -> u32 {
        let counter = counter & MASK;
        let ticks = counter.wrapping_sub(self.last) & MASK;
        self.last = counter;
        self.milliseconds = self.milliseconds.wrapping_add(ticks.wrapping_mul(TICK_MS));
        self.milliseconds
    }
}
