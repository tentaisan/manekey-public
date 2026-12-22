
pub const APP_END: usize = 120 * 1024;
pub const MEDIA_SIZE: usize = 8 * 1024;
pub const PHYSICAL_BASE: usize = 0x0800_0000 + APP_END;
pub const KEYS: usize = 0;
pub const CREDENTIALS: usize = 2048;
pub const PIN_RESERVED: usize = 4096;
pub const JOURNAL_BYTES: usize = 2048;
pub const PIV_BASE: usize = 0x0801_c000;
pub const OPENPGP_BASE: usize = 0x0801_d000;
pub const CARD_MEDIA_SIZE: usize = 4096;

pub fn nor_transition(old: &[u8], new: &[u8]) -> bool {
    old.len() == new.len() && old.iter().zip(new).all(|(old, new)| old & new == *new)
}

pub fn normalize_page(page: &mut [u8; 256]) {
    if page
        .iter()
        .enumerate()
        .all(|(i, v)| *v == if i % 2 == 0 { 0x39 } else { 0xe3 })
    {
        page.fill(0xff);
    }
}

const _: () = {
    assert!(APP_END + MEDIA_SIZE == 128 * 1024);
    assert!(KEYS + JOURNAL_BYTES <= CREDENTIALS);
    assert!(CREDENTIALS + JOURNAL_BYTES <= PIN_RESERVED);
    assert!(PIN_RESERVED + JOURNAL_BYTES <= MEDIA_SIZE);
    assert!(PIV_BASE + CARD_MEDIA_SIZE == OPENPGP_BASE);
    assert!(OPENPGP_BASE + CARD_MEDIA_SIZE == PHYSICAL_BASE);
};

pub const fn contains(size: usize, offset: u32, len: usize, alignment: usize) -> bool {
    if alignment == 0 || offset as usize % alignment != 0 || len % alignment != 0 {
        return false;
    }
    match (offset as usize).checked_add(len) {
        Some(end) => end <= size,
        None => false,
    }
}
