
const CODE_END: usize = 0x0800_F800;
const FIDO_MEDIA_START: usize = CODE_END - 1024;
pub const SIZE: usize = if cfg!(feature = "card-ccid") {
    if cfg!(feature = "page-512") {
        2048
    } else {
        4096
    }
} else if cfg!(any()              ) {
    8192
} else if cfg!(feature = "fido-record-keys") {
    if cfg!(feature = "page-512") {
        1024
    } else {
        2048
    }
} else if cfg!(feature = "page-512") {
    2048
} else {
    4096
};
const OPENPGP_MEDIA_START: usize = FIDO_MEDIA_START - SIZE;
const PIV_MEDIA_START: usize = OPENPGP_MEDIA_START - SIZE;
pub const BASE: usize = if cfg!(feature = "card-piv") {
    PIV_MEDIA_START
} else if cfg!(feature = "card-openpgp") {
    OPENPGP_MEDIA_START
} else {
    CODE_END - SIZE
};
pub const PAGE: usize = 256;

pub fn contains(offset: u32, len: usize, alignment: usize) -> bool {
    alignment != 0
        && offset as usize % alignment == 0
        && len % alignment == 0
        && (offset as usize)
            .checked_add(len)
            .is_some_and(|end| end <= SIZE)
}
