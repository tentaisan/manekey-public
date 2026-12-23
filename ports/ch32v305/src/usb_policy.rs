
pub const NAK: u8 = 2;
pub const STALL: u8 = 3;

pub fn with_control_endpoint(config: u32) -> u32 {
    config | 1 | (1 << 16)
}

pub fn control_dma_address(raw: u32, base: u32, bytes: u32) -> Option<u32> {
    let end = base.checked_add(bytes)?;
    let address = 0x2000_0000 | (raw & 0xffff);
    let upper = raw & 0xffff_0000;
    if (upper != 0 && upper != 0x2000_0000)
        || base < 0x2000_0000
        || end > 0x2000_8000
        || base % 4 != 0
        || address % 4 != 0
        || address < base
        || address.checked_add(64)? > end
    {
        None
    } else {
        Some(address)
    }
}

pub fn halt_response(current: u8, saved: &mut Option<u8>, halted: bool) -> u8 {
    if halted {
        if current != STALL && saved.is_none() {
            *saved = Some(current);
        }
        STALL
    } else {
        let previous = saved.take();
        if current == STALL {
            previous.unwrap_or(NAK)
        } else {
            current
        }
    }
}
