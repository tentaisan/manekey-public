// Modified by ManeKey for the product build. See NOTICE.
use core::mem::MaybeUninit;

#[cfg(not(feature = "emulation"))]
pub use esp_hal::peripherals::FLASH as Flash;

#[cfg(multi_core)]
esp_hal::if_unstable_hal! {
    use esp_hal::peripherals::CPU_CTRL;
    use esp_hal::system::Cpu;
    use esp_hal::system::CpuControl;
    use esp_hal::system::is_running;
}

use crate::chip_specific;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]

pub enum FlashStorageError {

    IoError,

    IoTimeout,

    CantUnlock,

    NotAligned,

    OutOfBounds,

    NotSupported,




    #[cfg(multi_core)]
    OtherCoreRunning,

    Other(i32),
}

#[inline(always)]

pub fn check_rc(rc: i32) -> Result<(), FlashStorageError> {
    match rc {
        0 => Ok(()),
        1 => Err(FlashStorageError::IoError),
        2 => Err(FlashStorageError::IoTimeout),
        _ => Err(FlashStorageError::Other(rc)),
    }
}

#[cfg(feature = "emulation")]
#[derive(Debug)]
pub struct Flash<'d> {
    _phantom: core::marker::PhantomData<&'d ()>,
}

#[cfg(feature = "emulation")]
impl<'d> Flash<'d> {
    pub fn new() -> Self {
        Flash {
            _phantom: core::marker::PhantomData,
        }
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]




#[cfg_attr(
    not(feature = "emulation"),
    doc = concat!(
        "[partition](https://docs.espressif.com/projects/esp-idf/en/latest/",
        esp_metadata_generated::chip!(),
        "/api-guides/partition-tables.html)"
    )
)]
#[cfg_attr(
    feature = "emulation",
    doc = "[partition](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/partition-tables.html)"
)]









pub struct FlashStorage<'d> {
    pub(crate) capacity: usize,
    unlocked: bool,
    pub(crate) multi_core_strategy: MultiCoreStrategy,
    _flash: Flash<'d>,
}

impl<'d> FlashStorage<'d> {

    pub const WORD_SIZE: u32 = 4;

    pub const SECTOR_SIZE: u32 = 4096;

    pub const BLOCK_SIZE: u32 = 65536;






    pub fn new(flash: Flash<'d>) -> Self {
        Self {
            capacity: chip_specific::get_flash_size() as usize,
            unlocked: false,
            multi_core_strategy: cfg_select! {
                multi_core => MultiCoreStrategy::Error,
                _ => MultiCoreStrategy::Ignore,
            },
            _flash: flash,
        }
    }

    #[inline(always)]
    pub(crate) fn check_alignment<const ALIGN: u32>(
        &self,
        offset: u32,
        length: usize,
    ) -> Result<(), FlashStorageError> {
        let offset = offset as usize;
        if !offset.is_multiple_of(ALIGN as usize) || !length.is_multiple_of(ALIGN as usize) {
            return Err(FlashStorageError::NotAligned);
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn check_bounds(&self, offset: u32, length: usize) -> Result<(), FlashStorageError> {
        let offset = offset as usize;
        if length > self.capacity || offset > self.capacity - length {
            return Err(FlashStorageError::OutOfBounds);
        }
        Ok(())
    }

    pub(crate) fn internal_read(
        &mut self,
        offset: u32,
        bytes: &mut [MaybeUninit<u8>],
    ) -> Result<(), FlashStorageError> {
        #[cfg(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation")))]
        return crate::maybe_with_critical_section(|| self.multi_core_strategy.with(|| {
            check_rc(unsafe {
                crate::mmu::esp32_cache::read_with_caches_off(
                    offset,
                    bytes.as_mut_ptr() as *mut u32,
                    bytes.len() as u32,
                )
            })
        }));
        #[cfg(not(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation"))))]
        check_rc(chip_specific::spiflash_read(
            offset,
            bytes.as_mut_ptr() as *mut u32,
            bytes.len() as u32,
        ))
    }

    #[inline(always)]
    fn unlock_once(&mut self) -> Result<(), FlashStorageError> {
        if !self.unlocked {
            if chip_specific::spiflash_unlock() != 0 {
                return Err(FlashStorageError::CantUnlock);
            }
            self.unlocked = true;
        }
        Ok(())
    }

    #[cfg(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation")))]
    fn unlock_once_with_lock_held(&mut self) -> Result<(), FlashStorageError> {
        if !self.unlocked {
            if unsafe { chip_specific::unlock_with_lock_held() } != 0 {
                return Err(FlashStorageError::CantUnlock);
            }
            self.unlocked = true;
        }
        Ok(())
    }

    pub(crate) fn internal_erase_sector(&mut self, sector: u32) -> Result<(), FlashStorageError> {
        #[cfg(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation")))]
        return crate::maybe_with_critical_section(|| self.multi_core_strategy.with(|| {
            self.unlock_once_with_lock_held()?;
            check_rc(unsafe { chip_specific::erase_sector_with_lock_held(sector) })
        }));
        #[cfg(not(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation"))))]
        self.multi_core_strategy.with(|| {
            self.unlock_once()?;
            check_rc(chip_specific::spiflash_erase_sector(sector))
        })
    }

    pub(crate) fn internal_erase_block(&mut self, block: u32) -> Result<(), FlashStorageError> {
        #[cfg(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation")))]
        return crate::maybe_with_critical_section(|| self.multi_core_strategy.with(|| {
            self.unlock_once_with_lock_held()?;
            check_rc(unsafe { chip_specific::erase_block_with_lock_held(block) })
        }));
        #[cfg(not(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation"))))]
        self.multi_core_strategy.with(|| {
            self.unlock_once()?;
            check_rc(chip_specific::spiflash_erase_block(block))
        })
    }

    pub(crate) fn internal_write(
        &mut self,
        offset: u32,
        bytes: &[u8],
    ) -> Result<(), FlashStorageError> {
        #[cfg(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation")))]
        {
            let mut scratch = [0u32; 64];
            for (index, chunk) in bytes.chunks(256).enumerate() {
                let buffer = unsafe {
                    core::slice::from_raw_parts_mut(scratch.as_mut_ptr().cast::<u8>(), 256)
                };
                buffer[..chunk.len()].copy_from_slice(chunk);
                let result = crate::maybe_with_critical_section(|| self.multi_core_strategy.with(|| {
                    self.unlock_once_with_lock_held()?;
                    check_rc(unsafe {
                        chip_specific::write_with_lock_held(
                            offset + (index as u32) * 256,
                            scratch.as_ptr(),
                            chunk.len() as u32,
                        )
                    })
                }));
                // The staging buffer can contain credential material, including on failure.
                for word in &mut scratch {
                    unsafe { core::ptr::write_volatile(word, 0) };
                }
                result?;
            }
            return Ok(());
        }
        #[cfg(not(all(esp32, feature = "wroom-cooperative-flash", not(feature = "emulation"))))]
        self.multi_core_strategy.with(|| {
            self.unlock_once()?;
            check_rc(chip_specific::spiflash_write(
                offset,
                bytes.as_ptr() as *const u32,
                bytes.len() as u32,
            ))
        })
    }

    pub(crate) fn internal_read_encrypted(
        &mut self,
        offset: u32,
        bytes: &mut [MaybeUninit<u8>],
    ) -> Result<(), FlashStorageError> {
        // SAFETY: `read_flash_encrypted` fully initializes every byte in `bytes`.
        let initialized = unsafe {
            core::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<u8>(), bytes.len())
        };
        // Reading encrypted flash changes the flash MMU and the cache, which the other core must
        // not use while this happens.
        self.multi_core_strategy
            .with(|| chip_specific::read_flash_encrypted(offset, initialized))
    }

    pub(crate) fn internal_write_encrypted(
        &mut self,
        offset: u32,
        bytes: &[u8],
    ) -> Result<(), FlashStorageError> {
        self.multi_core_strategy.with(|| {
            check_rc(chip_specific::spiflash_write_encrypted(
                offset,
                bytes.as_ptr() as *mut u32,
                bytes.len() as u32,
            ))
        })
    }
}



#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum MultiCoreStrategy {


    #[cfg(multi_core)]
    Error,


    #[cfg(multi_core)]
    AutoPark,




    Ignore,
}

#[cfg(multi_core)]
impl<'d> FlashStorage<'d> {


    pub fn multicore_auto_park(mut self) -> FlashStorage<'d> {
        self.multi_core_strategy = MultiCoreStrategy::AutoPark;
        self
    }






    pub unsafe fn multicore_ignore(mut self) -> FlashStorage<'d> {
        self.multi_core_strategy = MultiCoreStrategy::Ignore;
        self
    }
}

impl MultiCoreStrategy {





    pub(crate) fn pre_write(&self) -> Result<bool, FlashStorageError> {
        match self {
            #[cfg(multi_core)]
            MultiCoreStrategy::Error => {
                esp_hal::if_unstable_hal! {
                    for other_cpu in Cpu::other() {
                        if is_running(other_cpu) {
                            return Err(FlashStorageError::OtherCoreRunning);
                        }
                    }
                }
                Ok(false)
            }

            #[cfg(multi_core)]
            MultiCoreStrategy::AutoPark => {
                esp_hal::if_unstable_hal! {
                    let mut cpu_ctrl = CpuControl::new(unsafe { CPU_CTRL::steal() });
                    for other_cpu in Cpu::other() {
                        if is_running(other_cpu) {
                            unsafe { cpu_ctrl.park_core(other_cpu) };
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }

            MultiCoreStrategy::Ignore => Ok(false),
        }
    }






    pub(crate) fn post_write(&self, unpark: bool) {
        cfg_select! {
            multi_core => {
                if let MultiCoreStrategy::AutoPark = self
                    && unpark
                {
                    esp_hal::if_unstable_hal! {
                        let mut cpu_ctrl = CpuControl::new(unsafe { CPU_CTRL::steal() });
                        for other_cpu in Cpu::other() {
                            cpu_ctrl.unpark_core(other_cpu);
                        }
                    }
                }
            }
            _ => {
                let _ = unpark;
            }
        }
    }






    pub(crate) fn with<R>(
        self,
        f: impl FnOnce() -> Result<R, FlashStorageError>,
    ) -> Result<R, FlashStorageError> {
        let unpark = self.pre_write()?;

        let result = f();

        self.post_write(unpark);
        result
    }
}
