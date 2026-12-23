


pub fn milliseconds_from_microseconds(micros: u64) -> u64 {
    units_from_ticks::<1000>(micros)
}


pub fn units_from_ticks<const RATIO: u32>(ticks: u64) -> u64 {
    const {
        assert!(RATIO > 0 && RATIO <= 65536);
    }
    let high = (ticks >> 32) as u32;
    let low = ticks as u32;
    let high_quotient = high / RATIO;
    // The ratio bound ensures every remainder/limb combination fits in u32.
    let middle = (high % RATIO) * 65536 + (low >> 16);
    let middle_quotient = middle / RATIO;
    let bottom = (middle % RATIO) * 65536 + (low & 0xffff);
    ((high_quotient as u64) << 32) | ((middle_quotient as u64) << 16) | (bottom / RATIO) as u64
}


pub fn read_split_counter(mut high: impl FnMut() -> u32, mut low: impl FnMut() -> u32) -> u64 {
    loop {
        let before = high();
        let value = low();
        if high() == before {
            return ((before as u64) << 32) | value as u64;
        }
    }
}
