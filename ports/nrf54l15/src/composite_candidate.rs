
pub const BASE: u32 = 0x0016_c000;
pub const SIZE: usize = 40 * 1024;
pub const PAGE: usize = 4096;
pub const PIV_ROOT: usize = 0;
pub const PIV_BANKS: usize = PIV_ROOT + 2 * PAGE;
pub const OPENPGP_ROOT: usize = PIV_BANKS + 2 * PAGE;
pub const OPENPGP_BANKS: usize = OPENPGP_ROOT + 2 * PAGE;
pub const END: usize = OPENPGP_BANKS + 4 * PAGE;
const _: () = assert!(END == SIZE);

pub fn range(offset: u32, len: usize, alignment: usize) -> Option<u32> {
    let offset = offset as usize;
    if alignment == 0
        || len == 0
        || offset % alignment != 0
        || len % alignment != 0
        || offset.checked_add(len)? > SIZE
    {
        return None;
    }
    BASE.checked_add(offset.try_into().ok()?)
}
