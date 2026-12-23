


const BOUNDARIES: [u32; 9] = [
    0, 0x4000, 0x8000, 0xc000, 0x10000, 0x20000, 0x40000, 0x60000, 0x80000,
];


pub fn erase_range_valid(start: u32, end: u32) -> bool {
    start < end && BOUNDARIES.contains(&start) && BOUNDARIES.contains(&end)
}

#[cfg(any(test, feature = "composite-blank-3ap"))]
pub(crate) fn blank_setup_credential_read_valid(offset: u32, len: usize) -> bool {
    len > 0 && offset >= 0x4000
        && (offset as usize).checked_add(len).is_some_and(|end| end <= 0xc000)
}

#[cfg(any(test, feature = "composite-flash-readonly"))]
pub(crate) fn managed_read_valid(offset: u32, len: usize) -> bool {
    offset >= 0x10000
        && (offset as usize)
            .checked_add(len)
            .is_some_and(|end| end <= 0x40000)
}

#[cfg(any(test, feature = "composite-flash-readonly"))]
pub(crate) fn managed_page_offset(page: usize) -> Option<u32> {
    match page {
        0 => Some(0x10000),
        1 => Some(0x20000),
        _ => None,
    }
}

#[cfg(any(test, feature = "composite-capture-link"))]
pub(crate) fn managed_erase_valid(start: u32, end: u32) -> bool {
    matches!((start, end), (0x10000, 0x20000) | (0x20000, 0x40000))
}

#[cfg(any(test, feature = "composite-capture-link"))]
pub(crate) fn managed_program_valid(offset: u32, len: usize) -> bool {
    if len == 0 || offset % 4 != 0 || len % 4 != 0 {
        return false;
    }
    let Some(end) = (offset as usize).checked_add(len) else {
        return false;
    };
    (offset >= 0x10000 && end <= 0x20000) || (offset >= 0x20000 && end <= 0x40000)
}
