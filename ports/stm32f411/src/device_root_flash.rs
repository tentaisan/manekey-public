
use crate::device_root_provision::Flash;
use embassy_stm32::flash::{Blocking, Flash as StmFlash};

impl Flash for StmFlash<'_, Blocking> {
    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), ()> {
        self.blocking_read(offset, out).map_err(|_| ())
    }
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), ()> {
        self.blocking_write(offset, data).map_err(|_| ())
    }
}



#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"))]
struct SharedRootFlash(&'static crate::storage::SharedFlash);
#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"))]
impl Flash for SharedRootFlash {
    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), ()> {
        let end = (offset as usize).checked_add(out.len()).ok_or(())?;
        if offset < super::device_root_provision::SECTOR_START
            || end > (super::device_root_provision::SECTOR_START as usize + super::device_root_provision::SECTOR_SIZE)
        { return Err(()); }
        critical_section::with(|cs| self.0.borrow(cs).try_borrow_mut().map_err(|_| ())?
            .blocking_read(offset, out).map_err(|_| ()))
    }
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), ()> {
        if !matches!((offset, data.len()), (0xc000, 8) | (0xc010, 32)) { return Err(()); }
        critical_section::with(|cs| self.0.borrow(cs).try_borrow_mut().map_err(|_| ())?
            .blocking_write(offset, data).map_err(|_| ()))
    }
}


#[cfg(feature = "f411-blank-fresh-root-core")]
pub fn verify_blank_sector(flash: &'static crate::storage::SharedFlash) -> Result<(), crate::device_root_provision::Error> {
    crate::device_root_provision::verify_blank_sector(&mut SharedRootFlash(flash))
}


#[cfg(any(feature = "mpu-composite-flash-turn-link-probe", feature = "f411-blank-fresh-root-core"))]
#[inline(never)]
pub(crate) fn open_or_create_reserved<E: manekey::crypto_service::entropy::EntropySource>(
    flash: &'static crate::storage::SharedFlash,
    entropy: &mut E,
    _reservation: &crate::flash_reservation::FlashReservation,
) -> Result<zeroize::Zeroizing<[u8; 32]>, crate::device_root_provision::Error> {
    crate::device_root_provision::open_or_create(&mut SharedRootFlash(flash), entropy)
}
