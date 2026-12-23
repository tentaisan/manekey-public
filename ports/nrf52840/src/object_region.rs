pub(crate) const START: usize = 0xEA000;
pub(crate) const END: usize = 0xF4000;
pub(crate) const PAGE: usize = 4096;
pub(crate) const MPU_BASE: usize = 0xE0000;
pub(crate) const MPU_LOG2: u32 = 17;
pub(crate) const PIV_ROOT: usize = START;
pub(crate) const PIV_BANKS: usize = PIV_ROOT + 2 * PAGE;
pub(crate) const OPENPGP_ROOT: usize = PIV_BANKS + 2 * PAGE;
pub(crate) const OPENPGP_BANKS: usize = OPENPGP_ROOT + 2 * PAGE;
pub(crate) const RESERVED: usize = OPENPGP_BANKS + 4 * PAGE;

const _: () = assert!(RESERVED <= END);
const _: () = assert!(
    MPU_BASE % (1 << MPU_LOG2) == 0 && START >= MPU_BASE && END <= MPU_BASE + (1 << MPU_LOG2)
);

pub(crate) fn end(start: usize, length: usize) -> Option<usize> {
    start
        .checked_add(length)
        .filter(|end| start >= START && *end <= END)
}

pub(crate) fn erase_valid(start: usize, end: usize) -> bool {
    start >= START && start < end && end <= END && start % PAGE == 0 && end % PAGE == 0
}
