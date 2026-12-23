
use manekey::{
    presence::TimedPresenceConfig,
    user_interface::{ButtonInput, TimedButtonPresence, TouchPromptLed, UiClock},
};

unsafe extern "C" {
    fn manekey_mg24_ui_init() -> u32;
    fn manekey_mg24_ui_pressed() -> u32;
    fn manekey_mg24_ui_millis() -> u64;
    fn manekey_mg24_ui_led(on: u32);
}

pub struct Button;
impl ButtonInput for Button {
    fn is_pressed(&mut self) -> bool {
        unsafe { manekey_mg24_ui_pressed() == 1 }
    }
}




#[cfg(any(test, all(target_arch = "arm", feature = "composite-tz-owner-offline")))]
fn checked_button(fault: &mut bool, mut ppu_fault: impl FnMut() -> bool, pressed: impl FnOnce() -> bool) -> bool {
    if *fault { return false; }
    if ppu_fault() {
        *fault = true;
        return false;
    }
    let pressed = pressed();
    if ppu_fault() {
        *fault = true;
        return false;
    }
    pressed
}



#[cfg(any(test, all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline")))]
fn relocated_pc2_ready(clken0: u32, control: u32, model: u32, dout: u32) -> bool {
    clken0 & (1 << 26) != 0 && control & (1 << 12) == 0
        && (model >> 8) & 0xf == 2 && dout & (1 << 2) != 0
}

#[cfg(any(test, all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline")))]
trait RelocatedUiRegisters {
    fn read(&mut self, offset: usize) -> Option<u32>;
    fn write(&mut self, offset: usize, value: u32) -> bool;
    fn clock(&mut self) -> Option<u32>;
    fn fault(&mut self) -> bool;
    fn barrier(&mut self);
}



#[cfg(any(test, all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline")))]
fn configure_relocated_ui(io: &mut impl RelocatedUiRegisters) -> Option<()> {
    if io.fault() || io.clock()? & (1 << 26) == 0 || io.read(0x90)? & (1 << 12) != 0 { return None; }

    for (offset, clear, set) in [(0x40, 0, 1 << 7), (0x34, 0xf << 28, 4 << 28),
                                  (0xa0, 0, 1 << 2), (0x94, 0xf << 8, 2 << 8)] {
        let value = (io.read(offset)? & !clear) | set;
        if !io.write(offset, value) { return None; }
        io.barrier();
        if io.fault() || io.read(offset)? != value { return None; }
    }
    let (clock, control, model, dout) = (io.clock()?, io.read(0x90)?, io.read(0x94)?, io.read(0xa0)?);
    let (led_model, led_out) = (io.read(0x34)?, io.read(0x40)?);
    (relocated_pc2_ready(clock, control, model, dout)
        && (led_model >> 28) & 0xf == 4 && led_out & (1 << 7) != 0 && !io.fault()).then_some(())
}




#[cfg(all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline"))]
unsafe fn initialize_relocated_pc2() -> bool {
    struct Mmio;
    impl RelocatedUiRegisters for Mmio {
        fn read(&mut self, offset: usize) -> Option<u32> {
            Some(unsafe { core::ptr::read_volatile((0x5003_c000 + offset) as *const u32) })
        }
        fn write(&mut self, offset: usize, value: u32) -> bool {
            unsafe { core::ptr::write_volatile((0x5003_c000 + offset) as *mut u32, value) }; true
        }
        fn clock(&mut self) -> Option<u32> { Some(unsafe { core::ptr::read_volatile(0x5000_8064 as *const u32) }) }
        fn fault(&mut self) -> bool { unsafe { crate::tz_interrupt::up_observation_fault() } }
        fn barrier(&mut self) { cortex_m::asm::dsb(); }
    }
    configure_relocated_ui(&mut Mmio).is_some()
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline"))]
fn relocated_led(on: bool) {
    let previous = crate::tz_interrupt::mask();
    let read = |address: usize| unsafe { core::ptr::read_volatile(address as *const u32) };
    if !unsafe { crate::tz_interrupt::up_observation_fault() }
        && read(0x5000_8064) & (1 << 26) != 0
        && (read(0x5003_c034) >> 28) & 0xf == 4 {
        let current = read(0x5003_c040);
        let next = if on { current & !(1 << 7) } else { current | (1 << 7) };
        unsafe { core::ptr::write_volatile(0x5003_c040 as *mut u32, next) };
        cortex_m::asm::dsb();
    }
    unsafe { crate::tz_interrupt::restore(previous) };
}



#[cfg(any(test, feature = "composite-tz-burtc-clock-offline"))]
fn frc_routes_avoid_d2(enable: u32, routes: [u32; 3]) -> bool {
    if enable & !7 != 0 { return false; }
    routes.into_iter().enumerate().all(|(index, route)| {
        enable & (1 << index) == 0 || (route & 0x000f_0003) != 0x0002_0002
    })
}



#[cfg(any(test, feature = "composite-tz-burtc-clock-offline"))]
fn modem_routes_avoid_d2(enable: u32, routes: [u32; 16]) -> bool {
    if enable & !0x7fff != 0 { return false; }
    (0..15).all(|bit| {
        let slot = if bit == 14 { 15 } else { bit };
        enable & (1 << bit) == 0 || routes[slot] & 0x000f_0003 != 0x0002_0002
    })
}


#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
pub struct TzButtonCandidate {
    fault: bool,
    _local: core::marker::PhantomData<*mut ()>,
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
impl TzButtonCandidate {









    pub unsafe fn try_new() -> Option<Self> {
        use core::sync::atomic::{AtomicBool, Ordering};
        static CLAIMED: AtomicBool = AtomicBool::new(false);
        let read = |address: usize| unsafe { core::ptr::read_volatile(address as *const u32) };
        let snapshot = || (
            read(0x4400_8004),
            [read(0x4400_8060), read(0x4400_8064)],
            [read(0x4400_8040), read(0x4400_8044)],
            read(0x4400_8150),
        );
        let (status, secure, privileged, masters) = snapshot();
        if status & !1 != 0
            || !crate::composite_tz_mpu::matches_up_privilege_candidate(secure, privileged, masters)
            || snapshot() != (status, secure, privileged, masters) {
            return None;
        }
        CLAIMED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        #[cfg(feature = "composite-tz-burtc-clock-offline")]
        {
            let previous = crate::tz_interrupt::mask();
            let initialized = unsafe { initialize_relocated_pc2() };
            unsafe { crate::tz_interrupt::restore(previous) };
            if !initialized { return None; }
        }
        Some(Self { fault: false, _local: core::marker::PhantomData })
    }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
impl ButtonInput for TzButtonCandidate {
    fn is_pressed(&mut self) -> bool {
        let previous = crate::tz_interrupt::mask();
        let ppu_fault = || {
            if unsafe { crate::tz_interrupt::up_observation_fault() } { return true; }
            #[cfg(feature = "composite-tz-burtc-clock-offline")]
            {


                let read = |offset: usize| unsafe { core::ptr::read_volatile((0x5003_c000 + offset) as *const u32) };
                let clken0 = unsafe { core::ptr::read_volatile(0x5000_8064 as *const u32) };
                if !relocated_pc2_ready(clken0, read(0x90), read(0x94), read(0xa0)) { return true; }
                if !frc_routes_avoid_d2(read(0x4d4), [read(0x4d8), read(0x4dc), read(0x4e0)]) { return true; }
                let modem_routes = core::array::from_fn(|index| read(0x55c + index * 4));
                if !modem_routes_avoid_d2(read(0x558), modem_routes) { return true; }
                if unsafe { crate::tz_interrupt::up_observation_fault() } { return true; }
            }
            false
        };
        let pressed = checked_button(&mut self.fault, ppu_fault, || {
            #[cfg(feature = "composite-tz-burtc-clock-offline")]
            let pressed = unsafe { core::ptr::read_volatile(0x5003_c0a4 as *const u32) } & (1 << 2) == 0;
            #[cfg(not(feature = "composite-tz-burtc-clock-offline"))]
            let pressed = unsafe { manekey_mg24_ui_pressed() == 1 };
            cortex_m::asm::dsb();
            pressed
        });
        unsafe { crate::tz_interrupt::restore(previous); }
        pressed
    }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
impl crate::composite_tz_presence::CheckedButton for TzButtonCandidate {
    fn checked_pressed(&mut self) -> Option<bool> {
        let pressed = self.is_pressed();
        if self.fault { None } else { Some(pressed) }
    }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
unsafe impl crate::composite_tz_presence::ProtectedButton for TzButtonCandidate {}
pub struct Clock;
impl UiClock for Clock {
    fn now(&mut self) -> u64 {
        unsafe { manekey_mg24_ui_millis() }
    }
    fn ticks_per_second(&self) -> Option<u64> {
        Some(1000)
    }
}

pub type PhysicalPresence = TimedButtonPresence<Button, Clock>;

pub fn presence() -> PhysicalPresence {
    TimedButtonPresence::new(
        Button,
        Clock,
        TimedPresenceConfig::low_active_button("D2 / PC2", 30, 60_000),
    )
}
pub fn led() -> TouchPromptLed {
    #[cfg(all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline"))]
    return TouchPromptLed::new(|| relocated_led(true), || relocated_led(false));
    #[cfg(not(all(target_arch = "arm", feature = "composite-tz-burtc-clock-offline")))]
    TouchPromptLed::new(
        || unsafe { manekey_mg24_ui_led(1) },
        || unsafe { manekey_mg24_ui_led(0) },
    )
}

#[cfg(feature = "composite-setup-candidate")]
pub fn setup_presence() -> crate::composite_setup::SetupPrompt<PhysicalPresence, TouchPromptLed> {
    crate::composite_setup::SetupPrompt::new(presence(), led())
}


pub fn start() -> bool {
    unsafe { manekey_mg24_ui_init() == 1 }
}
