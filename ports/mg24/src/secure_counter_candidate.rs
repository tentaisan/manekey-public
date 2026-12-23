

use crate::clock_watch::ClockWatch;

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
core::arch::global_asm!(".global __ManeKeyTzBurtcClockUnqualified", ".equ __ManeKeyTzBurtcClockUnqualified, 1");

pub struct Counter32 {
    raw: u32,
    ticks: u64,
    watch: ClockWatch,
    fault: bool,
}

impl Counter32 {





    pub fn new(raw: u32, cycles: u32, frequency: u32) -> Option<Self> {
        Some(Self { raw, ticks: 0, watch: ClockWatch::new(0, cycles, frequency)?, fault: false })
    }



    pub fn observe(&mut self, raw: u32, cycles: u32, frequency: u32) -> Option<u64> {
        if self.fault { return None; }
        let delta = raw.wrapping_sub(self.raw);
        let result = if delta >= 0x8000_0000 { None } else {
            self.ticks.checked_add(u64::from(delta))
                .and_then(|ticks| self.watch.observe(ticks, cycles, frequency).map(|ms| (ticks, ms)))
        };
        match result {
            Some((ticks, ms)) if ms != u64::MAX => {
                self.raw = raw;
                self.ticks = ticks;
                Some(ms)
            }
            _ => { self.fault = true; None }
        }
    }
}





























pub trait BurtcStartup {
    fn enabled(&mut self) -> Option<u32>;
    fn sync_busy(&mut self) -> Option<u32>;
    fn running(&mut self) -> Option<u32>;
    fn default_profile(&mut self) -> bool;
    fn enable(&mut self) -> bool;
    fn start(&mut self) -> bool;
    fn count(&mut self) -> Option<u32>;
}












pub unsafe fn start_burtc_candidate(io: &mut impl BurtcStartup, polls: usize) -> Option<u32> {
    if polls == 0 || io.sync_busy()? != 0 || !io.default_profile() { return None; }
    match (io.enabled()?, io.running()?) {
        (0, 0) => {
            if !io.enable() || io.enabled()? != 1 || !io.start() { return None; }
            let mut ready = false;
            for _ in 0..polls {
                if io.sync_busy()? == 0 && io.running()? == 1 { ready = true; break; }
            }
            if !ready { return None; }
        }
        (1, 1) => {}
        _ => return None,
    }
    let first = io.count()?;
    for _ in 0..polls {
        let value = io.count()?;
        let delta = value.wrapping_sub(first);
        if delta > 0 && delta < 0x8000_0000 {
            if io.enabled()? == 1 && io.running()? == 1 && io.sync_busy()? == 0
                && io.default_profile() { return Some(value); }
            return None;
        }
        if delta >= 0x8000_0000 { return None; }
    }
    None
}


#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub struct BurtcSecureMmio { _private: () }

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
impl BurtcSecureMmio {



    pub unsafe fn new() -> Self { Self { _private: () } }
    fn read(offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((0x4006_4000usize + offset) as *const u32) }
    }
    fn write(offset: usize, value: u32) {
        unsafe { core::ptr::write_volatile((0x4006_4000usize + offset) as *mut u32, value) };
        cortex_m::asm::dsb();
    }
}

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
impl BurtcStartup for BurtcSecureMmio {
    fn enabled(&mut self) -> Option<u32> { Some(Self::read(0x04) & 0x03) }
    fn sync_busy(&mut self) -> Option<u32> { Some(Self::read(0x28) & 0x1f) }
    fn running(&mut self) -> Option<u32> { Some(Self::read(0x10) & 1) }
    fn default_profile(&mut self) -> bool {

        Self::read(0x08) & 0xf3 == 0 && Self::read(0x18) & 3 == 0
            && Self::read(0x24) & 3 == 0
    }
    fn enable(&mut self) -> bool { Self::write(0x1004, 1); Self::read(0x04) & 1 == 1 }
    fn start(&mut self) -> bool { Self::write(0x0c, 1); true }
    fn count(&mut self) -> Option<u32> { Some(Self::read(0x20)) }
}
















































#[derive(Clone, Copy)]
pub struct CounterSample {
    pub raw: u32,
    pub cycles: u32,
    pub frequency: u32,
}









pub unsafe trait ProtectedCounterSource {
    fn sample(&mut self) -> Option<CounterSample>;
}



pub struct ProtectedCounterClock<S> {
    source: S,
    counter: Counter32,
    fault: bool,
}
impl<S: ProtectedCounterSource> ProtectedCounterClock<S> {



    pub unsafe fn new(mut source: S) -> Option<Self> {
        let first = source.sample()?;
        Some(Self { source, counter: Counter32::new(first.raw, first.cycles, first.frequency)?, fault: false })
    }
}
impl<S: ProtectedCounterSource> crate::composite_tz_presence::CheckedMillis for ProtectedCounterClock<S> {
    fn checked_millis(&mut self) -> Option<u64> {
        if self.fault { return None; }
        let result = self.source.sample().and_then(|s| self.counter.observe(s.raw, s.cycles, s.frequency));
        if result.is_none() { self.fault = true; }
        result
    }
}

unsafe impl<S: ProtectedCounterSource> crate::composite_tz_presence::ProtectedCheckedMillis
    for ProtectedCounterClock<S> {}


























#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurtcProfile {
    pub secure_peripherals: u32,
    pub clock_enable: u32,
    pub clock_select: u32,
    pub enable: u32,
    pub config: u32,
    pub interrupts: u32,
    pub wakeup: u32,
    pub sync_busy: u32,
    pub status: u32,
    pub demcr: u32,
    pub dwt_control: u32,
}
impl BurtcProfile {
    pub fn matches(&self) -> bool {
        self.secure_peripherals & (1 << 21) != 0
            && self.clock_enable & (1 << 29) != 0
            && self.clock_select & 3 == 1
            && self.enable & 3 == 1 && self.config & 0xf3 == 0
            && self.interrupts & 3 == 0 && self.wakeup & 3 == 0
            && self.sync_busy & 0x1f == 0 && self.status & 1 == 1
            && crate::clock_watch::dwt_usable(self.demcr, self.dwt_control)
    }
}




#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub struct BurtcProtectedSource { _private: () }
#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
impl BurtcProtectedSource {







    pub unsafe fn new() -> Self { Self { _private: () } }
    fn read(address: usize) -> u32 { unsafe { core::ptr::read_volatile(address as *const u32) } }
    fn profile() -> BurtcProfile {
        BurtcProfile {
            secure_peripherals: Self::read(0x4400_8060),
            clock_enable: Self::read(0x5000_8064),
            clock_select: Self::read(0x5000_8160),
            enable: Self::read(0x4006_4004), config: Self::read(0x4006_4008),
            interrupts: Self::read(0x4006_4018), wakeup: Self::read(0x4006_4024),
            sync_busy: Self::read(0x4006_4028), status: Self::read(0x4006_4010),
            demcr: Self::read(0xe000_edfc), dwt_control: Self::read(0xe000_1000),
        }
    }
}
#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
unsafe impl ProtectedCounterSource for BurtcProtectedSource {
    fn sample(&mut self) -> Option<CounterSample> {
        let previous = crate::tz_interrupt::mask();
        let result = (|| {
            if unsafe { crate::tz_interrupt::up_observation_fault() } { return None; }
            let before = Self::profile();
            if !before.matches() { return None; }
            let raw = Self::read(0x4006_4020);
            let cycles = Self::read(0xe000_1004);
            cortex_m::asm::dsb();
            if Self::profile() != before || unsafe { crate::tz_interrupt::up_observation_fault() } {
                return None;
            }
            Some(CounterSample { raw, cycles, frequency: 32768 })
        })();
        unsafe { crate::tz_interrupt::restore(previous); }
        result
    }
}























pub struct ClockBootGate(core::sync::atomic::AtomicU8);
impl ClockBootGate {
    pub const fn new() -> Self { Self(core::sync::atomic::AtomicU8::new(0)) }
    pub fn run<T>(&self, init: impl FnOnce() -> Option<T>) -> Option<T> {
        use core::sync::atomic::Ordering;
        if self.0.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return None;
        }
        let result = init();
        self.0.store(if result.is_some() { 2 } else { 3 }, Ordering::Release);
        result
    }
}

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
static BURTC_BOOT_GATE: ClockBootGate = ClockBootGate::new();










#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn initialize_shared_burtc_candidate<'a>(
    slot: &'a mut core::mem::MaybeUninit<core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>>,
    polls: usize,
) -> Option<&'a core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>> {
    BURTC_BOOT_GATE.run(|| unsafe { start_shared_burtc_candidate(slot, polls) })
}

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
unsafe fn start_shared_burtc_candidate<'a>(
    slot: &'a mut core::mem::MaybeUninit<core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>>,
    polls: usize,
) -> Option<&'a core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>> {
        let mut io = unsafe { BurtcSecureMmio::new() };
        unsafe { start_burtc_candidate(&mut io, polls)?; }
        let source = unsafe { BurtcProtectedSource::new() };
        let clock = unsafe { ProtectedCounterClock::new(source)? };
        Some(&*slot.write(core::cell::RefCell::new(clock)))
}










#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn initialize_attributed_shared_burtc_candidate<'a>(
    registers: &mut impl crate::dma_fence::Registers,
    slot: &'a mut core::mem::MaybeUninit<core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>>,
    polls: usize,
) -> Option<&'a core::cell::RefCell<ProtectedCounterClock<BurtcProtectedSource>>> {
    BURTC_BOOT_GATE.run(|| {
        unsafe { crate::composite_tz_mpu::BurtcAttributionCandidate::new().install(registers)?; }
        unsafe { start_shared_burtc_candidate(slot, polls) }
    })
}
