
use super::storage::SharedRpFlash;
use manekey::application::ObjectError;
use manekey_platform_support::object_media as shared;
#[cfg(all(
    feature = "rp2040-composite-flash-irq-gaps-experimental",
    any(
        feature = "rp-composite-direct-role",
        feature = "rp-composite-core-role",
        feature = "rp-composite-tz-secure",
        feature = "rp-composite-cyw43-role"
    )
))]
compile_error!("flash IRQ gaps require the single-worker USB-only task configuration");

#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
static USB_EXECUTOR_STARTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);


#[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
pub fn mark_usb_executor_started() {
    assert!(cortex_m::register::primask::read().is_active());
    assert!(cortex_m::peripheral::NVIC::is_enabled(
        rp_pac::Interrupt::SWI_IRQ_0
    ));
    USB_EXECUTOR_STARTED.store(true, core::sync::atomic::Ordering::Release);
}

#[derive(Clone, Copy)]
pub struct FlashRef<'a>(&'a SharedRpFlash<'a>);
impl<'a> FlashRef<'a> {
    pub fn new(flash: &'a SharedRpFlash<'a>) -> Self {
        Self(flash)
    }
}
impl shared::Flash for FlashRef<'_> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;
    fn capacity(&self) -> usize {
        super::flash_layout::FLASH_SIZE
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
        {
            self.check_worker();
            (offset as usize)
                .checked_add(out.len())
                .filter(|end| *end <= self.capacity())
                .ok_or(ObjectError::Io)?;
            for (index, chunk) in out.chunks_mut(embassy_rp::flash::PAGE_SIZE).enumerate() {
                self.check_worker();
                let pos = offset as usize + index * embassy_rp::flash::PAGE_SIZE;
                self.0
                    .lock(|f| f.borrow_mut().blocking_read(pos as u32, chunk))
                    .map_err(|_| ObjectError::Io)?;
            }
            return Ok(());
        }
        #[cfg(all(
            feature = "rp2040-composite-flash-irq-gaps-experimental",
            not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")
        ))]
        self.check_worker();
        #[cfg(not(feature = "rp2040-composite-fido-flash-irq-gaps-experimental"))]
        self.0
            .lock(|f| f.borrow_mut().blocking_read(offset, out))
            .map_err(|_| ObjectError::Io)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        #[cfg(feature = "rp2040-composite-flash-irq-gaps-experimental")]
        {
            self.check_worker();
            if start > end
                || end as usize > self.capacity()
                || start as usize % Self::ERASE_SIZE != 0
                || end as usize % Self::ERASE_SIZE != 0
            {
                return Err(ObjectError::Io);
            }
            for sector in (start..end).step_by(Self::ERASE_SIZE) {
                self.check_worker();
                self.0
                    .lock(|f| {
                        f.borrow_mut()
                            .blocking_erase(sector, sector + Self::ERASE_SIZE as u32)
                    })
                    .map_err(|_| ObjectError::Io)?;
            }
            return Ok(());
        }
        #[cfg(not(feature = "rp2040-composite-flash-irq-gaps-experimental"))]
        self.0
            .lock(|f| f.borrow_mut().blocking_erase(start, end))
            .map_err(|_| ObjectError::Io)
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "rp2040-composite-flash-irq-gaps-experimental")]
        {
            self.check_worker();
            let end = (offset as usize)
                .checked_add(data.len())
                .filter(|end| *end <= self.capacity())
                .ok_or(ObjectError::Io)?;
            let mut pos = offset as usize;
            while pos < end {
                self.check_worker();
                let count = (embassy_rp::flash::PAGE_SIZE - pos % embassy_rp::flash::PAGE_SIZE)
                    .min(end - pos);
                let begin = pos - offset as usize;
                self.0
                    .lock(|f| {
                        f.borrow_mut()
                            .blocking_write(pos as u32, &data[begin..begin + count])
                    })
                    .map_err(|_| ObjectError::Io)?;
                pos += count;
            }
            return Ok(());
        }
        #[cfg(not(feature = "rp2040-composite-flash-irq-gaps-experimental"))]
        self.0
            .lock(|f| f.borrow_mut().blocking_write(offset, data))
            .map_err(|_| ObjectError::Io)
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "rp2040-composite-flash-irq-gaps-experimental")]
        {
            self.check_worker();
            let end = (offset as usize)
                .checked_add(data.len())
                .filter(|end| *end <= self.capacity())
                .ok_or(ObjectError::Io)?;
            if offset as usize % Self::ERASE_SIZE != 0 || end % Self::ERASE_SIZE != 0 {
                return Err(ObjectError::Io);
            }
            self.erase(offset, end as u32)?;
            return self.program(offset, data);
        }
        #[cfg(not(feature = "rp2040-composite-flash-irq-gaps-experimental"))]
        self.0
            .lock(|f| {
                let mut f = f.borrow_mut();
                f.blocking_erase(offset, offset + data.len() as u32)?;
                f.blocking_write(offset, data)
            })
            .map_err(|_| ObjectError::Io)
    }
}

#[cfg(feature = "rp2040-composite-flash-irq-gaps-experimental")]
impl FlashRef<'_> {
    fn check_worker(&self) {
        // IRQ gaps are safe only while media ownership remains on core0 thread mode.
        assert!(
            rp_pac::SIO.cpuid().read() == 0
                && cortex_m::peripheral::SCB::vect_active()
                    == cortex_m::peripheral::scb::VectActive::ThreadMode
        );
        #[cfg(feature = "rp2040-composite-fido-flash-irq-gaps-experimental")]
        {
            assert!(cortex_m::register::primask::read().is_active());
            assert!(
                !USB_EXECUTOR_STARTED.load(core::sync::atomic::Ordering::Acquire)
                    || cortex_m::peripheral::NVIC::is_enabled(rp_pac::Interrupt::SWI_IRQ_0)
            );
        }
    }
}
