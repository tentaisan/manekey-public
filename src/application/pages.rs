
#[cfg(all(feature = "storage-page-1k", feature = "storage-page-512"))]
compile_error!("select one logical journal geometry");
pub const FLASH_SECTOR_SIZE: usize = if cfg!(feature = "storage-page-512") {
    512
} else if cfg!(feature = "storage-page-1k") {
    1024
} else {
    4096
};
pub const STORAGE_PAGE_COUNT: usize = 2;
pub const STORAGE_PAGE_COMMIT_MARKER: [u8; 4] = *b"CMIT";
pub const STORAGE_PAGE_COMMIT_OFFSET: usize = 16;
/// Marks bytes in memory only; does not validate a page or establish durable persistence.
pub fn mark_storage_page_committed(page: &mut [u8]) -> Result<(), StorageError> {
    let end = STORAGE_PAGE_COMMIT_OFFSET
        .checked_add(STORAGE_PAGE_COMMIT_MARKER.len())
        .ok_or(StorageError::WriteFailed)?;
    let marker = page
        .get_mut(STORAGE_PAGE_COMMIT_OFFSET..end)
        .ok_or(StorageError::WriteFailed)?;
    marker.copy_from_slice(&STORAGE_PAGE_COMMIT_MARKER);
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageError {

    ReadFailed,

    WriteFailed,
}







/// Page media contract; adapters own write/commit ordering, durability, exclusion and protection.
pub trait StorageBackend {

    fn read_page(
        &mut self,
        page: usize,
        buf: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError>;


    fn write_page(
        &mut self,
        page: usize,
        buf: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError>;


    fn commit_page(&mut self, page: usize) -> Result<(), StorageError>;



    fn cancel_page(&mut self) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }


    fn clear_pages(&mut self) -> Result<(), StorageError>;
}
