
use manekey::ctaphid::{
    pin_uv_auth::{PIN_UV_AUTH_PAGE_SIZE, PinStorageError, PinUvAuthPageBackend},
    storage::{FLASH_SECTOR_SIZE, StorageBackend, StorageError},
};






pub unsafe trait MutationGuard {
    type Lease;
    fn acquire(&self) -> Option<Self::Lease>;
}


#[cfg(feature = "object-media")]
#[derive(Clone)]
pub struct GuardedFlash<F, G> {
    flash: F,
    guard: G,
}

#[cfg(feature = "object-media")]
impl<F, G: MutationGuard> GuardedFlash<F, G> {


    pub unsafe fn new(flash: F, guard: G) -> Self {
        Self { flash, guard }
    }
}

#[cfg(feature = "object-media")]
impl<F: crate::object_media::Flash, G: MutationGuard> crate::object_media::Flash
    for GuardedFlash<F, G>
{
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        self.flash.erase_range_valid(start, end)
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), manekey::application::ObjectError> {
        self.flash.read(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.erase(start, end)
    }
    fn erase_inactive(
        &self,
        start: u32,
        end: u32,
        proof: manekey::paired_journal::InactiveErase<'_>,
    ) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.erase_inactive(start, end, proof)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.program(offset, data)
    }
    fn program_prepared(
        &self,
        offset: u32,
        data: &[u8],
        proof: manekey::paired_journal::PreparedProgram<'_>,
    ) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.program_prepared(offset, data, proof)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.replace(offset, data)
    }
    fn replace_padded<const P: usize>(
        &self,
        offset: u32,
        data: &[u8],
    ) -> Result<(), manekey::application::ObjectError> {
        let _lease = self
            .guard
            .acquire()
            .ok_or(manekey::application::ObjectError::Io)?;
        self.flash.replace_padded::<P>(offset, data)
    }
}

pub struct GuardedStorage<B, G> {
    backend: B,
    guard: G,
}

impl<B, G: MutationGuard> GuardedStorage<B, G> {


    pub unsafe fn new(backend: B, guard: G) -> Self {
        Self { backend, guard }
    }
}

impl<B: StorageBackend, G: MutationGuard> StorageBackend for GuardedStorage<B, G> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.backend.read_page(page, out)
    }
    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        let _lease = self.guard.acquire().ok_or(StorageError::WriteFailed)?;
        self.backend.write_page(page, data)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        let _lease = self.guard.acquire().ok_or(StorageError::WriteFailed)?;
        self.backend.commit_page(page)
    }
    fn cancel_page(&mut self) -> Result<(), StorageError> {
        let _lease = self.guard.acquire().ok_or(StorageError::WriteFailed)?;
        self.backend.cancel_page()
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        let _lease = self.guard.acquire().ok_or(StorageError::WriteFailed)?;
        self.backend.clear_pages()
    }
}

impl<B: PinUvAuthPageBackend, G: MutationGuard> PinUvAuthPageBackend for GuardedStorage<B, G> {
    fn read_pin_page(
        &mut self,
        page: usize,
        out: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        self.backend.read_pin_page(page, out)
    }
    fn write_pin_page(
        &mut self,
        page: usize,
        data: &[u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        let _lease = self.guard.acquire().ok_or(PinStorageError::WriteFailed)?;
        self.backend.write_pin_page(page, data)
    }
    fn commit_pin_page(&mut self, page: usize) -> Result<(), PinStorageError> {
        let _lease = self.guard.acquire().ok_or(PinStorageError::WriteFailed)?;
        self.backend.commit_pin_page(page)
    }
    fn cancel_pin_page(&mut self) -> Result<(), PinStorageError> {
        let _lease = self.guard.acquire().ok_or(PinStorageError::WriteFailed)?;
        self.backend.cancel_pin_page()
    }
}
