
pub const fn endpoint(status: u8) -> usize {
    match status & 0x30 {
        0x30 | 0x10 => 0,
        _ => (status & 0x0f) as usize,
    }
}
