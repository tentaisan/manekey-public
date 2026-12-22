
use ch32_hal::{Peri, peripherals};
use core::cell::Cell;
use critical_section::Mutex;
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;

#[path = "media_layout.rs"]
mod layout;
use layout::{BASE, PAGE, SIZE};
const CR: *mut u32 = 0x4002_2010 as *mut u32;
const SR: *const u32 = 0x4002_200c as *const u32;
static FAILED: Mutex<Cell<bool>> = Mutex::new(Cell::new(false));

#[derive(Clone)]
pub struct MediaFlash {
    _private: (),
}
impl MediaFlash {
    pub fn new(_: Peri<'static, peripherals::FLASH>) -> Self {
        Self { _private: () }
    }
    fn bounds(offset: u32, len: usize, align: usize) -> Result<(), ObjectError> {
        if !layout::contains(offset, len, align) {
            return Err(ObjectError::Io);
        }
        Ok(())
    }
    fn mutate(address: usize, page: Option<&[u8; PAGE]>) -> Result<(), ObjectError> {
        critical_section::with(|cs| {
            let failed = FAILED.borrow(cs);
            if failed.get() {
                return Err(ObjectError::Io);
            }

            if !operate_ram(
                address as u32,
                page.map_or(core::ptr::null(), |p| p.as_ptr()),
            ) {
                failed.set(true);
                return Err(ObjectError::Io);
            }
            Ok(())
        })
    }
}
impl Flash for MediaFlash {
    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, data.len(), PAGE)?;
        if data.is_empty() {
            return Err(ObjectError::Io);
        }

        critical_section::with(|_| {
            self.erase(offset, offset + data.len() as u32)?;
            self.program(offset, data)
        })
    }
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = PAGE;
    fn capacity(&self) -> usize {
        SIZE
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, out.len(), 1)?;
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile((BASE + offset as usize + i) as *const u8) };
        }
        Ok(())
    }
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        let len = end.checked_sub(start).ok_or(ObjectError::Io)? as usize;
        Self::bounds(start, len, PAGE)?;
        if len == 0 {
            return Err(ObjectError::Io);
        }
        for offset in (start..end).step_by(PAGE) {
            Self::mutate(BASE + offset as usize, None)?;
            let mut actual = [0; PAGE];
            self.read(offset, &mut actual)?;
            if actual != [255; PAGE] {
                critical_section::with(|cs| FAILED.borrow(cs).set(true));
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }
    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::bounds(offset, data.len(), 4)?;

        for (i, value) in data.iter().enumerate() {
            let old =
                unsafe { core::ptr::read_volatile((BASE + offset as usize + i) as *const u8) };
            if old & value != *value {
                return Err(ObjectError::Denied);
            }
        }
        let mut position = 0;
        while position < data.len() {
            let absolute = offset as usize + position;
            let base = absolute / PAGE * PAGE;
            let within = absolute % PAGE;
            let count = (PAGE - within).min(data.len() - position);
            let mut page = [0; PAGE];
            self.read(base as u32, &mut page)?;
            page[within..within + count].copy_from_slice(&data[position..position + count]);
            Self::mutate(BASE + base, Some(&page))?;
            let mut actual = [0; PAGE];
            self.read(base as u32, &mut actual)?;
            if actual != page {
                critical_section::with(|cs| FAILED.borrow(cs).set(true));
                return Err(ObjectError::Io);
            }
            position += count;
        }
        Ok(())
    }
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn wait_ram() -> bool {
    for _ in 0..1_000_000 {
        let status = unsafe { core::ptr::read_volatile(SR) };
        if status & 1 == 0 {
            return status & 16 == 0;
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn operate_ram(address: u32, data: *const u8) -> bool {
    if !wait_ram() {
        return false;
    }
    let original = unsafe { core::ptr::read_volatile(CR) };
    if original & !0x8080 != 0 {
        return false;
    }
    for (bit, register) in [(0x80, 0x4002_2004), (0x8000, 0x4002_2024)] {
        if original & bit != 0 {
            unsafe {
                core::ptr::write_volatile(register as *mut u32, 0x4567_0123);
                core::ptr::write_volatile(register as *mut u32, 0xcdef_89ab);
            }
        }
    }
    if unsafe { core::ptr::read_volatile(CR) } != 0 {
        return false;
    }
    let mut success = true;
    unsafe {
        if data.is_null() {
            core::ptr::write_volatile(CR, 1 << 17);
        } else {
            core::ptr::write_volatile(CR, (1 << 16) | (1 << 19));
            success = wait_ram();
            core::ptr::write_volatile(CR, 0);
            let mut i = 0;
            while success && i < PAGE {
                let value = (*data.add(i) as u32)
                    | ((*data.add(i + 1) as u32) << 8)
                    | ((*data.add(i + 2) as u32) << 16)
                    | ((*data.add(i + 3) as u32) << 24);
                core::ptr::write_volatile(CR, 1 << 16);
                core::ptr::write_volatile((address as usize + i) as *mut u32, value);
                core::ptr::write_volatile(CR, (1 << 16) | (1 << 18));
                success = wait_ram();
                core::ptr::write_volatile(CR, 0);
                i += 4;
            }
            core::ptr::write_volatile(CR, 1 << 16);
        }
        if success {
            core::ptr::write_volatile(0x4002_2014 as *mut u32, address);
            core::ptr::write_volatile(
                CR,
                (if data.is_null() { 1 << 17 } else { 1 << 16 }) | (1 << 6),
            );
            success = wait_ram();
        }
        core::ptr::write_volatile(CR, 0);
        core::ptr::write_volatile(CR, original);
    }
    success && unsafe { core::ptr::read_volatile(CR) } == original
}
