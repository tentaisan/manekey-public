
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub(crate) const fn dwt_usable(demcr: u32, control: u32) -> bool {
    demcr & (1 << 24) != 0 && control & 1 != 0
        && control & ((1 << 23) | (1 << 25)) == 0
}



#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub(crate) const fn initial_progress(first: (u64, u32, u32), second: (u64, u32, u32)) -> bool {
    let elapsed = second.1.wrapping_sub(first.1);
    first.2 != 0 && second.2 == first.2 && second.0 > first.0
        && elapsed != 0 && elapsed < 0x4000_0000
}

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub(crate) fn await_initial_progress(mut sample: impl FnMut() -> Option<(u64, u32, u32)>, limit: usize) -> Option<(u64, u32, u32)> {
    let first = sample()?;
    for _ in 0..limit {
        let next = sample()?;
        if next.0 < first.0 || next.2 != first.2
            || next.1.wrapping_sub(first.1) >= 0x4000_0000 { return None; }
        if initial_progress(first, next) { return Some(next); }
    }
    None
}

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub(crate) fn guarded_sample<T>(mut fault: impl FnMut() -> bool, sample: impl FnOnce() -> Option<T>) -> Option<T> {
    if fault() { return None; }
    let value = sample()?;
    if fault() { None } else { Some(value) }
}

pub struct ClockWatch {
    frequency: u32,
    previous: u64,
    progress_cycles: u32,
}




































































impl ClockWatch {
    pub fn new(ticks: u64, cycles: u32, frequency: u32) -> Option<Self> {
        (frequency != 0).then_some(Self { frequency, previous: ticks, progress_cycles: cycles })
    }
    pub fn observe(&mut self, ticks: u64, cycles: u32, frequency: u32) -> Option<u64> {
        if frequency != self.frequency || ticks < self.previous { return None; }
        if ticks != self.previous {
            self.previous = ticks;
            self.progress_cycles = cycles;
        } else if cycles.wrapping_sub(self.progress_cycles) >= 0x4000_0000 {
            return None;
        }
        u64::try_from(u128::from(ticks) * 1000 / u128::from(frequency)).ok()
    }
}
