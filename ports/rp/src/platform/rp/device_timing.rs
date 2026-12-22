
pub struct CycleDelay;
impl manekey_platform_support::embassy_time::BusyDelay for CycleDelay {
    fn delay_ticks(&mut self, ticks: u32) {
        cortex_m::asm::delay(ticks);
    }
}
pub type Timing = manekey_platform_support::embassy_time::Timing<CycleDelay>;
pub const TIMING: Timing = manekey_platform_support::embassy_time::Timing(CycleDelay);
