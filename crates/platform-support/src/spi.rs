

pub trait ChipSelect {
    fn set_low(&mut self);
    fn set_high(&mut self);
}
pub trait ConfigureSpi {
    fn set_frequency(&mut self, frequency: u32);
}
