// Modified by ManeKey for the product build. See NOTICE.
#[cfg(feature = "bytewise-read")]
use crate::buffer::FlashWordBuffer;
use crate::{
    FlashStorage,
    FlashStorageError,
    buffer::{FlashSectorBuffer, uninit_slice, uninit_slice_mut},
};

impl FlashStorage<'_> {
    #[cfg(not(feature = "bytewise-read"))]

    pub const READ_SIZE: usize = Self::WORD_SIZE as _;

    #[cfg(feature = "bytewise-read")]

    pub const READ_SIZE: usize = 1;


    pub const WRITE_SIZE: usize = Self::WORD_SIZE as _;


    pub const ERASE_SIZE: usize = Self::SECTOR_SIZE as _;

    #[inline(always)]
    fn is_word_aligned(bytes: &[u8]) -> bool {
        // TODO: Use is_aligned_to when stabilized (see `pointer_is_aligned`)
        (bytes.as_ptr() as usize).is_multiple_of(Self::WORD_SIZE as usize)
    }



















    pub fn read_nor(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashStorageError> {
        const RS: u32 = FlashStorage::READ_SIZE as u32;
        self.check_alignment::<{ RS }>(offset, bytes.len())?;
        self.check_bounds(offset, bytes.len())?;

        #[cfg(feature = "bytewise-read")]
        let (offset, bytes) = {
            let byte_offset = (offset % Self::WORD_SIZE) as usize;
            if byte_offset > 0 {
                let mut word_buffer = FlashWordBuffer::uninit();

                let offset = offset - byte_offset as u32;
                let length = bytes.len().min(Self::WORD_SIZE as usize - byte_offset);

                self.internal_read(offset, word_buffer.as_bytes_mut())?;
                let word_buffer = unsafe { word_buffer.assume_init_bytes_mut() };
                bytes[..length].copy_from_slice(&word_buffer[byte_offset..][..length]);

                (offset + Self::WORD_SIZE, &mut bytes[length..])
            } else {
                (offset, bytes)
            }
        };

        if Self::is_word_aligned(bytes) {
            // Bytes buffer is word-aligned so we can read directly to it
            for (offset, chunk) in (offset..)
                .step_by(Self::SECTOR_SIZE as _)
                .zip(bytes.chunks_mut(Self::SECTOR_SIZE as _))
            {
                // Chunk already is word aligned so we can read directly to it
                #[cfg(not(feature = "bytewise-read"))]
                self.internal_read(offset, uninit_slice_mut(chunk))?;

                #[cfg(feature = "bytewise-read")]
                {
                    let length = chunk.len();
                    let byte_length = length % Self::WORD_SIZE as usize;
                    let length = length - byte_length;

                    self.internal_read(offset, &mut uninit_slice_mut(chunk)[..length])?;

                    // Read not aligned rest of data
                    if byte_length > 0 {
                        let mut word_buffer = FlashWordBuffer::uninit();

                        self.internal_read(offset + length as u32, word_buffer.as_bytes_mut())?;
                        let word_buffer = unsafe { word_buffer.assume_init_bytes_mut() };
                        chunk[length..].copy_from_slice(&word_buffer[..byte_length]);
                    }
                }
            }
        } else {
            // Bytes buffer isn't word-aligned so we might read only via aligned buffer
            let mut buffer = FlashSectorBuffer::uninit();

            for (offset, chunk) in (offset..)
                .step_by(Self::SECTOR_SIZE as _)
                .zip(bytes.chunks_mut(Self::SECTOR_SIZE as _))
            {
                // Read to temporary buffer first (chunk length is aligned)
                #[cfg(not(feature = "bytewise-read"))]
                self.internal_read(offset, &mut buffer.as_bytes_mut()[..chunk.len()])?;

                // Read to temporary buffer first (chunk length is not aligned)
                #[cfg(feature = "bytewise-read")]
                {
                    let length = chunk.len();
                    let byte_length = length % Self::WORD_SIZE as usize;
                    let length = if byte_length > 0 {
                        length - byte_length + Self::WORD_SIZE as usize
                    } else {
                        length
                    };

                    self.internal_read(offset, &mut buffer.as_bytes_mut()[..length])?;
                }
                let buffer = unsafe { buffer.assume_init_bytes() };

                // Copy to bytes buffer
                chunk.copy_from_slice(&buffer[..chunk.len()]);
            }
        }

        Ok(())
    }

























    pub fn write_nor(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashStorageError> {
        const WS: u32 = FlashStorage::WORD_SIZE;
        self.check_alignment::<{ WS }>(offset, bytes.len())?;
        self.check_bounds(offset, bytes.len())?;

        if Self::is_word_aligned(bytes) {
            // Bytes buffer is word-aligned so we can write directly from it
            for (offset, chunk) in (offset..)
                .step_by(Self::SECTOR_SIZE as _)
                .zip(bytes.chunks(Self::SECTOR_SIZE as _))
            {
                // Chunk already is word aligned so we can write directly from it
                self.internal_write(offset, chunk)?;
            }
        } else {
            // Bytes buffer isn't word-aligned so we might write only via aligned buffer
            let mut buffer = FlashSectorBuffer::uninit();

            for (offset, chunk) in (offset..)
                .step_by(Self::SECTOR_SIZE as _)
                .zip(bytes.chunks(Self::SECTOR_SIZE as _))
            {
                // Copy to temporary buffer first
                buffer.as_bytes_mut()[..chunk.len()].copy_from_slice(uninit_slice(chunk));
                // Write from temporary buffer
                self.internal_write(offset, unsafe {
                    &buffer.assume_init_bytes()[..chunk.len()]
                })?;
            }
        }

        Ok(())
    }














    pub fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashStorageError> {
        if to < from {
            return Err(FlashStorageError::OutOfBounds);
        }

        let len = (to - from) as _;
        const SZ: u32 = FlashStorage::SECTOR_SIZE;
        self.check_alignment::<{ SZ }>(from, len)?;
        self.check_bounds(from, len)?;

        // First erase by sector up to the block boundary.
        let mut address = from;
        while address < to && !address.is_multiple_of(Self::BLOCK_SIZE) {
            self.internal_erase_sector(address / Self::SECTOR_SIZE)?;
            address += Self::SECTOR_SIZE;
        }

        // Then erase as much as possible by blocks.
        while (to - address) >= Self::BLOCK_SIZE {
            self.internal_erase_block(address / Self::BLOCK_SIZE)?;
            address += Self::BLOCK_SIZE;
        }

        // Finally, erase any remaining sectors.
        while address < to {
            self.internal_erase_sector(address / Self::SECTOR_SIZE)?;
            address += Self::SECTOR_SIZE;
        }

        Ok(())
    }
}

#[cfg(feature = "embedded-storage")]
mod embedded_storage_traits {
    use ::embedded_storage::nor_flash::{
        ErrorType,
        MultiwriteNorFlash,
        NorFlash,
        NorFlashError,
        NorFlashErrorKind,
        ReadNorFlash,
    };

    use super::*;

    impl NorFlashError for FlashStorageError {
        fn kind(&self) -> NorFlashErrorKind {
            match self {
                FlashStorageError::NotAligned => NorFlashErrorKind::NotAligned,
                FlashStorageError::OutOfBounds => NorFlashErrorKind::OutOfBounds,
                _ => NorFlashErrorKind::Other,
            }
        }
    }

    impl ErrorType for FlashStorage<'_> {
        type Error = FlashStorageError;
    }

    impl ReadNorFlash for FlashStorage<'_> {
        const READ_SIZE: usize = FlashStorage::READ_SIZE;

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            FlashStorage::read_nor(self, offset, bytes)
        }

        fn capacity(&self) -> usize {
            FlashStorage::capacity(self)
        }
    }

    impl NorFlash for FlashStorage<'_> {
        const WRITE_SIZE: usize = FlashStorage::WRITE_SIZE;
        const ERASE_SIZE: usize = FlashStorage::ERASE_SIZE;

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            FlashStorage::write_nor(self, offset, bytes)
        }

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            FlashStorage::erase(self, from, to)
        }
    }

    impl MultiwriteNorFlash for FlashStorage<'_> {}
}

// Run the tests with `--test-threads=1` - the emulation is not multithread safe
