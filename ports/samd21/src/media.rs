use crate::media_bounds::{region_contains, BASE, PAGE, ROW, SIZE};
use core::cell::RefCell;
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;
use xiao_m0::pac::Nvmctrl;

pub struct Device {
    nvm: Nvmctrl,
    failed: bool,
}
impl Device {
    pub fn new(nvm: Nvmctrl) -> Self {
        Self { nvm, failed: false }
    }
    fn ready(&self) -> Result<(), ObjectError> {
        if self.failed {
            return Err(ObjectError::Io);
        }
        for _ in 0..1_000_000 {
            if self.nvm.intflag().read().ready().bit_is_set() {
                return if self.nvm.status().read().bits() & 0x1c == 0 {
                    Ok(())
                } else {
                    Err(ObjectError::Io)
                };
            }
        }
        Err(ObjectError::Io)
    }
    fn command(&self, command: u16) -> Result<(), ObjectError> {
        self.ready()?;

        if !matches!(command, 2 | 4 | 0x44 | 0x46) {
            return Err(ObjectError::Denied);
        }
        self.nvm
            .ctrla()
            .write(|w| unsafe { w.bits(0xa500 | command) });
        self.ready()
    }
    fn read<const START: usize, const LEN: usize>(
        &self,
        offset: u32,
        output: &mut [u8],
    ) -> Result<(), ObjectError> {
        if !region_contains(LEN, offset, output.len(), 1) {
            return Err(ObjectError::Denied);
        }
        self.ready()?;
        for (i, byte) in output.iter_mut().enumerate() {

            *byte = unsafe { core::ptr::read_volatile((START + offset as usize + i) as *const u8) };
        }
        Ok(())
    }
















    fn erase<const START: usize, const LEN: usize>(
        &self,
        start: u32,
        end: u32,
    ) -> Result<(), ObjectError> {
        let size = end.checked_sub(start).ok_or(ObjectError::Denied)? as usize;
        if size == 0 || !region_contains(LEN, start, size, ROW) {
            return Err(ObjectError::Denied);
        }
        for offset in (start..end).step_by(ROW) {
            self.ready()?;
            self.nvm
                .addr()
                .write(|w| unsafe { w.bits(((START + offset as usize) / 2) as u32) });
            self.command(2)?;
        }
        self.command(0x46)?;
        let mut page = [0; PAGE];
        for offset in (start..end).step_by(PAGE) {
            self.read::<START, LEN>(offset, &mut page)?;
            if page != [255; PAGE] {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }
    fn program<const START: usize, const LEN: usize>(
        &self,
        offset: u32,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        if !region_contains(LEN, offset, data.len(), 4) {
            return Err(ObjectError::Denied);
        }
        let mut old = [0; PAGE];
        for (i, chunk) in data.chunks(PAGE).enumerate() {
            self.read::<START, LEN>(offset + (i * PAGE) as u32, &mut old[..chunk.len()])?;
            if old.iter().zip(chunk).any(|(old, new)| old & new != *new) {
                return Err(ObjectError::Denied);
            }
        }
        let mut consumed = 0;
        while consumed < data.len() {
            let address = offset as usize + consumed;
            let page = address / PAGE * PAGE;
            self.read::<START, LEN>(page as u32, &mut old)?;
            let within = address % PAGE;
            let count = (PAGE - within).min(data.len() - consumed);
            old[within..within + count].copy_from_slice(&data[consumed..consumed + count]);
            self.command(0x44)?;
            for (i, word) in old.chunks_exact(4).enumerate() {

                unsafe {
                    core::ptr::write_volatile(
                        (START + page + 4 * i) as *mut u32,
                        u32::from_le_bytes(word.try_into().unwrap()),
                    );
                }
            }
            self.nvm
                .addr()
                .write(|w| unsafe { w.bits(((START + page) / 2) as u32) });
            self.command(4)?;
            self.command(0x46)?;
            let mut check = [0; PAGE];
            self.read::<START, LEN>(page as u32, &mut check)?;
            if check != old {
                return Err(ObjectError::Io);
            }
            consumed += count;
        }
        Ok(())
    }
    fn mutate(
        &mut self,
        action: impl FnOnce(&Self) -> Result<(), ObjectError>,
    ) -> Result<(), ObjectError> {
        self.ready()?;
        if self.nvm.param().read().bits() != 0x31000 {
            self.failed = true;
            return Err(ObjectError::Io);
        }
        let control = self.nvm.ctrlb().read().bits();
        self.nvm
            .ctrlb()
            .modify(|_, w| w.manw().set_bit().cachedis().set_bit());
        let result = action(self);
        if self.ready().is_ok() {
            self.nvm.ctrlb().write(|w| unsafe { w.bits(control) });
        }
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}




























#[derive(Clone, Copy)]
pub struct Media<'a, const START: usize = BASE, const LEN: usize = SIZE>(&'a RefCell<Device>);

impl<'a> Media<'a> {
    pub fn fido(device: &'a RefCell<Device>) -> Self {
        Self(device)
    }
}

#[cfg(feature = "adc-3ap")]
pub type Piv<'a> =
    Media<'a, { crate::media_bounds::PIV_TRIAL_BASE }, { crate::media_bounds::CARD_TRIAL_SIZE }>;
#[cfg(feature = "adc-3ap")]
pub type OpenPgp<'a> =
    Media<'a, { crate::media_bounds::PGP_TRIAL_BASE }, { crate::media_bounds::CARD_TRIAL_SIZE }>;

#[cfg(feature = "adc-3ap")]
pub fn cards(device: &RefCell<Device>) -> (Piv<'_>, OpenPgp<'_>) {
    (Media(device), Media(device))
}

impl<const START: usize, const LEN: usize> Flash for Media<'_, START, LEN> {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = ROW;
    fn capacity(&self) -> usize {
        LEN
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        self.0
            .try_borrow()
            .map_err(|_| ObjectError::Io)?
            .read::<START, LEN>(offset, out)
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .mutate(|d| d.erase::<START, LEN>(start, end))
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .mutate(|d| d.program::<START, LEN>(offset, data))
    }
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if data.is_empty() || !region_contains(LEN, offset, data.len(), ROW) {
            return Err(ObjectError::Denied);
        }
        self.0
            .try_borrow_mut()
            .map_err(|_| ObjectError::Io)?
            .mutate(|d| {
                d.erase::<START, LEN>(offset, offset + data.len() as u32)?;
                d.program::<START, LEN>(offset, data)
            })
    }
}
