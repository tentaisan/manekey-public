


pub const AES: u16 = 0x2400;
pub const AES_BITS: u16 = 128;
pub const PERSISTENT_HSE: u32 = 0x0000_0101;
pub const ECB_NO_PADDING: u32 = 0x0440_4400;
pub const ENCRYPT: u32 = 0x0000_0100;
pub const EXPORT: u32 = 0x0000_0001;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportAttributes {
    pub key_id: u32,
    pub key_type: u16,
    pub bits: u16,
    pub lifetime: u32,
    pub usage: u32,
    pub algorithm: u32,
}






pub fn allows_trial_import(attr: ImportAttributes, key_length: usize) -> bool {
    matches!(attr.key_id, 0x48000 | 0x48003)
        && attr.key_type == AES
        && attr.bits == AES_BITS
        && attr.lifetime == PERSISTENT_HSE
        && (attr.usage == ENCRYPT || attr.usage == (ENCRYPT | EXPORT))
        && attr.algorithm == ECB_NO_PADDING
        && key_length == 16
}
