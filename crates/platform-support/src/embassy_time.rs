
pub trait BusyDelay {
    fn delay_ticks(&mut self, ticks: u32);
}
pub struct Timing<B>(pub B);
impl<B: BusyDelay> crate::Timing for Timing<B> {
    fn delay_ticks(&mut self, ticks: u32) {
        self.0.delay_ticks(ticks);
    }
    async fn delay_us(&mut self, micros: u64) {
        embassy_time::Timer::after_micros(micros).await;
    }
}
