
pub type FlashKeyStorage<B> =
    crate::application::key_storage::flash::FlashKeyStorage<B, { super::storage::MAX_RECORDS }>;
pub const FLASH_KEY_STORAGE_USED_LEN: usize =
    crate::application::key_storage::flash::used_len(super::storage::MAX_RECORDS);
