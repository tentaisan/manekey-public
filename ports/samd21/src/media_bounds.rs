#[cfg(not(feature = "fido-adc"))]
pub const BASE: usize = 0x3e000;
#[cfg(not(feature = "fido-adc"))]
pub const SIZE: usize = 8192;
#[cfg(feature = "fido-adc")]
pub const BASE: usize = 0x3f000;
#[cfg(feature = "fido-adc")]
pub const SIZE: usize = 4096;
pub const ROW: usize = 256;
pub const PAGE: usize = 64;
#[cfg(feature = "adc-3ap")]
pub const PIV_TRIAL_BASE: usize = 0x3a000;
#[cfg(feature = "adc-3ap")]
pub const PGP_TRIAL_BASE: usize = 0x3c000;
#[cfg(feature = "adc-3ap")]
pub const CARD_TRIAL_SIZE: usize = 8192;
#[cfg(feature = "adc-3ap")]
const _: () = {
    assert!(PIV_TRIAL_BASE + CARD_TRIAL_SIZE == PGP_TRIAL_BASE);
    assert!(PGP_TRIAL_BASE + CARD_TRIAL_SIZE == 0x3e000);
    assert!(0x3e000 + 4096 == BASE && BASE + SIZE == 0x40000);
};














pub fn region_contains(capacity: usize, offset: u32, size: usize, alignment: usize) -> bool {
    alignment != 0
        && offset as usize % alignment == 0
        && size % alignment == 0
        && (offset as usize)
            .checked_add(size)
            .is_some_and(|end| end <= capacity)
}
