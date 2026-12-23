
use core::cell::RefCell;
use critical_section::Mutex;
use embassy_stm32::flash::{Blocking, Flash};
use manekey::{
    ctaphid::{
        pin_uv_auth::{
            PIN_PAGE_COMMIT_OFFSET, PIN_UV_AUTH_PAGE_SIZE, PinStorageError, PinUvAuthPageBackend,
        },
        storage::{FLASH_SECTOR_SIZE, STORAGE_PAGE_COMMIT_OFFSET, StorageBackend, StorageError},
    },
    storage_region::FixedPageRegion,
};

pub type SharedFlash = Mutex<RefCell<Flash<'static, Blocking>>>;
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
pub(crate) use crate::flash_reservation::FlashReservation;
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
use crate::flash_reservation::{ControllerReservation, PairedReservation};
const WRITE: usize = 4;
const SECRET_BASE: u32 = 0xc000;
#[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
const SECRET_END: u32 = 0x10000;
const _: () = assert!(embassy_stm32::flash::WRITE_SIZE == WRITE);
const _: () = assert!(PIN_PAGE_COMMIT_OFFSET == STORAGE_PAGE_COMMIT_OFFSET);


pub fn existing_device_secret(flash: &SharedFlash) -> Result<[u8; 32], ()> {
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    let _reservation = FlashReservation::acquire()?;
    let mut image = zeroize::Zeroizing::new([0u8; 48]);
    critical_section::with(|cs| {
        flash
            .borrow(cs)
            .try_borrow_mut()
            .map_err(|_| ())?
            .blocking_read(SECRET_BASE, &mut *image)
            .map_err(|_| ())
    })?;
    decode_device_secret(&image)
}

fn decode_device_secret(image: &[u8; 48]) -> Result<[u8; 32], ()> {
    if &image[..8] != b"MKF4KEY1" || image[16..].iter().all(|byte| *byte == 0xff) {
        return Err(());
    }
    image[16..].try_into().map_err(|_| ())
}













pub fn device_secret(flash: &SharedFlash, candidate: [u8; 32]) -> Result<[u8; 32], ()> {
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    let _reservation = FlashReservation::acquire()?;
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    let _ = candidate;
    let mut image = [0xff; 48];
    critical_section::with(|cs| {
        let mut flash = flash.borrow(cs).borrow_mut();
        flash.blocking_read(SECRET_BASE, &mut image).unwrap();
        if image.iter().all(|b| *b == 0xff) {
            #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
            return Err(());
            #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
            {
                image[..8].copy_from_slice(b"MKF4KEY1");
                image[16..].copy_from_slice(&candidate);
                flash.blocking_erase(SECRET_BASE, SECRET_END).unwrap();
                flash
                    .blocking_write(SECRET_BASE + 16, &image[16..])
                    .unwrap();
                flash.blocking_write(SECRET_BASE, &image[..16]).unwrap();
                let expected = image;
                flash.blocking_read(SECRET_BASE, &mut image).unwrap();
                assert_eq!(image, expected);
            }
        }
        Ok::<(), ()>(())
    })?;

    assert_eq!(&image[..8], b"MKF4KEY1");
    image[16..].try_into().map_err(|_| ())
}



pub struct Journal {
    flash: &'static SharedFlash,
    pages: [FixedPageRegion; 2],
    pending: Option<usize>,
    channel: Option<usize>,
    #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
    paired_pages: Option<crate::paired_pages::PairedPages<FlashBanks>>,
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    pending_reservation: Option<PendingReservation>,
}
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
enum PendingReservation { Paired(PairedReservation) }
impl Journal {
    pub const fn credentials(flash: &'static SharedFlash) -> Self {
        Self {
            flash,
            pages: [
                FixedPageRegion::new(0x4000, 0x4000, 1),
                FixedPageRegion::new(0x8000, 0x4000, 1),
            ],
            pending: None,
            #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
            paired_pages: Some(crate::paired_pages::PairedPages::new(&PAIRED, 0)),
            #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
            pending_reservation: None,
            channel: if cfg!(feature = "flash-managed-keys") {
                Some(0)
            } else {
                None
            },
        }
    }
    pub const fn pin(flash: &'static SharedFlash) -> Self {
        Self {
            flash,
            pages: [
                FixedPageRegion::new(0x10000, 0x10000, 1),
                FixedPageRegion::new(0x20000, 0x20000, 1),
            ],
            pending: None,
            #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
            paired_pages: Some(crate::paired_pages::PairedPages::new(&PAIRED, 1)),
            #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
            pending_reservation: None,
            channel: if cfg!(feature = "flash-managed-keys") {
                Some(1)
            } else {
                None
            },
        }
    }
    #[cfg(feature = "flash-managed-keys")]
    pub const fn keys(flash: &'static SharedFlash) -> Self {
        Self {
            flash,
            pages: [
                FixedPageRegion::new(0x10000, 0x10000, 1),
                FixedPageRegion::new(0x20000, 0x20000, 1),
            ],
            pending: None,
            #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
            paired_pages: None,
            #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
            pending_reservation: None,
            channel: None,
        }
    }
    fn region(&self, page: usize) -> Result<FixedPageRegion, ()> {
        self.pages.get(page).copied().ok_or(())
    }
    fn read(&mut self, page: usize, bytes: &mut [u8]) -> Result<(), ()> {






        #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
        if let Some(pages) = self.paired_pages.as_mut() { return pages.read(page, bytes); }
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let (_reservation, _controller) = if self.pending_reservation.is_some() {
            let controller = match ControllerReservation::acquire() {
                Ok(controller) => controller,
                Err(()) => {
                    if self.discard_stage().is_ok() {
                        self.pending_reservation = None;
                    }
                    return Err(());
                }
            };
            (None, Some(controller))
        } else {
            (Some(FlashReservation::acquire()?), None)
        };
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        {
            let result = self.read_inner(page, bytes);
            if result.is_err() && self.pending_reservation.is_some() && self.discard_stage().is_ok()
            {
                self.pending_reservation = None;
            }
            return result;
        }
        #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
        self.read_inner(page, bytes)
    }
    fn read_inner(&mut self, page: usize, bytes: &mut [u8]) -> Result<(), ()> {
        if let Some(channel) = self.channel {
            let bytes: &mut [u8; FLASH_SECTOR_SIZE] = bytes.try_into().map_err(|_| ())?;
            #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
            if self.pending == Some(page) {
                return paired(|j| j.read_staged(channel, page, bytes));
            }
            return paired(|j| j.read(channel, page, bytes));
        }
        if bytes.len() > FLASH_SECTOR_SIZE {
            return Err(());
        }
        let address = self
            .region(page)?
            .page_offset_for_len(0, bytes.len())
            .ok_or(())?;
        critical_section::with(|cs| {
            self.flash
                .borrow(cs)
                .borrow_mut()
                .blocking_read(address as u32, bytes)
                .map_err(|_| ())
        })
    }
    fn erase(&mut self, page: usize) -> Result<(), ()> {
        let region = self.region(page)?;
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        {
            let _ = region;
            return Err(());
        }
        #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
        critical_section::with(|cs| {
            self.flash
                .borrow(cs)
                .borrow_mut()
                .blocking_erase(region.base() as u32, region.end().ok_or(())? as u32)
                .map_err(|_| ())
        })
    }
    fn write(&mut self, page: usize, bytes: &[u8]) -> Result<(), ()> {


        #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
        if let Some(pages) = self.paired_pages.as_mut() { return pages.write(page, bytes); }
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let reservation = match self.pending_reservation.take() {
            Some(reservation) => {
                if self.discard_stage().is_err() {
                    self.pending_reservation = Some(reservation);
                    return Err(());
                }
                reservation
            }
            None => PendingReservation::Paired(PairedReservation::acquire()?),
        };
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _controller = match ControllerReservation::acquire() {
            Ok(controller) => controller,
            Err(()) => return Err(()),
        };
        let result = self.write_inner(page, bytes);
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        if result.is_ok() {
            self.pending = Some(page);
            self.pending_reservation = Some(reservation);
        }
        result
    }
    fn write_inner(&mut self, page: usize, bytes: &[u8]) -> Result<(), ()> {
        if let Some(channel) = self.channel {
            let bytes = bytes.try_into().map_err(|_| ())?;
            return paired(|j| j.stage(channel, page, bytes));
        }
        if bytes.len() != FLASH_SECTOR_SIZE || bytes.len() % WRITE != 0 {
            return Err(());
        }
        self.pending = None;
        let address = self
            .region(page)?
            .page_offset_for_len(0, bytes.len())
            .ok_or(())? as u32;
        self.erase(page)?;
        critical_section::with(|cs| {
            let mut flash = self.flash.borrow(cs).borrow_mut();
            flash
                .blocking_write(address, &bytes[..STORAGE_PAGE_COMMIT_OFFSET])
                .map_err(|_| ())?;
            flash
                .blocking_write(
                    address + STORAGE_PAGE_COMMIT_OFFSET as u32 + 4,
                    &bytes[STORAGE_PAGE_COMMIT_OFFSET + 4..],
                )
                .map_err(|_| ())
        })?;
        self.pending = Some(page);
        Ok(())
    }
    fn commit(&mut self, page: usize) -> Result<(), ()> {
        #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
        if let Some(pages) = self.paired_pages.as_mut() { return pages.commit(page); }
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        if self.pending != Some(page) {
            if self.discard_stage().is_ok() {
                self.pending_reservation = None;
            }
            return Err(());
        }
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _controller = ControllerReservation::acquire()?;
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let mut reservation = match self.pending_reservation.take().ok_or(())? {
            PendingReservation::Paired(reservation) => reservation,
        };
        if let Some(channel) = self.channel {
            #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
            {
                let result = crate::paired_preerase::commit(PAIRED.journal(), &mut reservation, channel, page);
                self.pending = None;
                if result == Err(crate::paired_preerase::CommitError::CleanupUnknown) {
                    core::mem::forget(reservation);
                }
                return result.map_err(|_| ());
            }
            #[cfg(not(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe")))]
            let result = paired(|j| j.commit(channel, page));
            #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", not(feature = "mpu-composite-heap-paired-link-probe")))]
            {
                if result.is_err() {
                    if paired(|j| j.cancel_stage(channel, page)).is_err() {

                        core::mem::forget(reservation);
                        self.pending = None;
                        return result;
                    }
                }
                self.pending = None;
            }
            #[cfg(not(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe")))]
            return result;
        }
        if self.pending.take() != Some(page) {
            return Err(());
        }
        let address = self
            .region(page)?
            .page_offset_for_len(0, FLASH_SECTOR_SIZE)
            .ok_or(())? as u32;
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        {
            let _ = address;
            return Err(());
        }
        #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
        critical_section::with(|cs| {
            self.flash
                .borrow(cs)
                .borrow_mut()
                .blocking_write(address + STORAGE_PAGE_COMMIT_OFFSET as u32, b"CMIT")
                .map_err(|_| ())
        })
    }

    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    fn discard_stage(&mut self) -> Result<(), ()> {
        #[cfg(feature = "mpu-composite-heap-paired-link-probe")]
        if let Some(pages) = self.paired_pages.as_mut() { return pages.cancel(); }
        if let (Some(channel), Some(page)) = (self.channel, self.pending) {
            paired(|j| j.cancel_stage(channel, page))?;
        }
        self.pending = None;
        Ok(())
    }
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    fn cancel_pending(&mut self) {
        if self.discard_stage().is_err() {
            if let Some(reservation) = self.pending_reservation.take() {
                core::mem::forget(reservation);
            }
            return;
        }
        self.pending_reservation = None;
    }
}
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
impl Drop for Journal {
    fn drop(&mut self) {
        self.cancel_pending();
    }
}
impl StorageBackend for Journal {
    fn read_page(
        &mut self,
        page: usize,
        bytes: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.read(page, bytes).map_err(|_| StorageError::ReadFailed)
    }
    fn write_page(
        &mut self,
        page: usize,
        bytes: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        self.write(page, bytes)
            .map_err(|_| StorageError::WriteFailed)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        self.commit(page).map_err(|_| StorageError::WriteFailed)
    }
    fn cancel_page(&mut self) -> Result<(), StorageError> {
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        {
            self.discard_stage()
                .map_err(|_| StorageError::WriteFailed)?;
            self.pending_reservation = None;
            return Ok(());
        }
        #[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
        {
            Err(StorageError::WriteFailed)
        }
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
        if let Some(pages) = self.paired_pages.as_mut() { return pages.clear().map_err(|_| StorageError::WriteFailed); }
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _reservation = {
            let reservation = self
                .pending_reservation
                .take()
                .map_or_else(|| PairedReservation::acquire().map(PendingReservation::Paired), Ok)
                .map_err(|_| StorageError::WriteFailed)?;
            if self.discard_stage().is_err() {
                self.pending_reservation = Some(reservation);
                return Err(StorageError::WriteFailed);
            }
            reservation
        };
        #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
        let _controller = ControllerReservation::acquire().map_err(|_| StorageError::WriteFailed)?;
        if let Some(channel) = self.channel {
            return paired(|j| j.clear(channel)).map_err(|_| StorageError::WriteFailed);
        }
        self.pending = None;
        for page in 0..2 {
            self.erase(page).map_err(|_| StorageError::WriteFailed)?;
        }
        Ok(())
    }
}

#[cfg(feature = "flash-managed-keys")]
type Paired = manekey::paired_journal::PairedJournal<FlashBanks, FLASH_SECTOR_SIZE>;
#[cfg(feature = "mpu-composite-heap-paired-link-probe")]
extern crate alloc;
#[cfg(feature = "mpu-composite-heap-paired-link-probe")]
type PairedSlot = alloc::boxed::Box<Paired>;
#[cfg(all(
    feature = "flash-managed-keys",
    not(feature = "mpu-composite-heap-paired-link-probe")
))]
type PairedSlot = Paired;
#[cfg(all(feature = "flash-managed-keys", not(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))))]
static PAIRED: Mutex<RefCell<Option<PairedSlot>>> = Mutex::new(RefCell::new(None));
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
static PAIRED: crate::paired_idle::Owner<FlashBanks, FLASH_SECTOR_SIZE> = crate::paired_idle::Owner::new();
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
static PAIRED_RUNTIME: crate::paired_runtime::Runtime<FlashBanks, FLASH_SECTOR_SIZE> = crate::paired_runtime::Runtime::new(&PAIRED, cfg!(all(feature = "f411-physical-idle-candidate", not(any()                               ))));


#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
pub fn idle_preerase(admitted: bool, now_ms: u32) -> Result<bool, ()> { PAIRED_RUNTIME.idle(admitted, now_ms) }
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
pub fn idle_frontend(reset: bool, cancel: bool, activity: bool) -> Result<(), ()> { PAIRED_RUNTIME.frontend(reset, cancel, activity) }
#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
pub fn idle_worker_finished(had_request: bool) -> Result<(), ()> { PAIRED_RUNTIME.worker_finished(had_request) }


pub fn initialize_records(flash: &'static SharedFlash) -> Result<(), ()> {



    {
    #[cfg(feature = "mpu-composite-flash-turn-link-probe")]
    let _reservation = FlashReservation::acquire()?;
    #[cfg(feature = "flash-managed-keys")]
    {
        let journal = Paired::open(flash_banks(flash)?, *b"F4-PAIR1").map_err(|_| ())?;
        #[cfg(feature = "mpu-composite-heap-paired-link-probe")]
        let journal = {
            let layout = core::alloc::Layout::new::<Paired>();
            let ptr = unsafe { alloc::alloc::alloc(layout).cast::<Paired>() };
            if ptr.is_null() {
                return Err(());
            }

            unsafe {
                ptr.write(journal);
                alloc::boxed::Box::from_raw(ptr)
            }
        };
        #[cfg(not(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe")))]
        critical_section::with(|cs| {
            let mut slot = PAIRED.borrow(cs).borrow_mut();
            if slot.is_some() {
                return Err(());
            }
            *slot = Some(journal);
            Ok(())
        })?;
        #[cfg(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
        PAIRED.initialize(journal)?;
    }
    let _ = flash;
    Ok(())
    }
}

#[cfg(all(feature = "flash-managed-keys", not(all(feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))))]
fn paired<T>(
    f: impl FnOnce(&mut Paired) -> Result<T, manekey::paired_journal::Error>,
) -> Result<T, ()> {
    critical_section::with(|cs| {
        f(PAIRED.borrow(cs).borrow_mut().as_mut().ok_or(())?).map_err(|_| ())
    })
}

#[cfg(all(feature = "flash-managed-keys", feature = "mpu-composite-flash-turn-link-probe", feature = "mpu-composite-heap-paired-link-probe"))]
fn paired<T>(f: impl FnOnce(&mut Paired) -> Result<T, manekey::paired_journal::Error>) -> Result<T, ()> {
    let mut lease = PAIRED.journal().acquire()?;
    let result = f(lease.get_mut()).map_err(|_| ());
    lease.finish();
    result
}

#[cfg(not(feature = "flash-managed-keys"))]
fn paired<T>(
    _: impl FnOnce(
        &mut manekey::paired_journal::PairedJournal<FlashBanks, FLASH_SECTOR_SIZE>,
    ) -> Result<T, manekey::paired_journal::Error>,
) -> Result<T, ()> {
    Err(())
}

#[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
struct FlashBanks(&'static SharedFlash);
#[cfg(all(feature = "flash-managed-keys", not(feature = "mpu-composite-flash-turn-link-probe")))]
fn flash_banks(flash: &'static SharedFlash) -> Result<FlashBanks, ()> { Ok(FlashBanks(flash)) }
#[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
impl manekey::paired_journal::Banks for FlashBanks {
    fn read(
        &mut self,
        bank: usize,
        offset: usize,
        bytes: &mut [u8],
    ) -> Result<(), manekey::paired_journal::Error> {
        let address = bank_address(bank, offset, bytes.len())?;
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .borrow_mut()
                .blocking_read(address, bytes)
                .map_err(|_| manekey::paired_journal::Error::Io)
        })
    }
    fn erase(&mut self, bank: usize) -> Result<(), manekey::paired_journal::Error> {
        let address = bank_address(bank, 0, 0x4000)?;
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .borrow_mut()
                .blocking_erase(address, address + 0x4000)
                .map_err(|_| manekey::paired_journal::Error::Io)
        })
    }
    fn program(
        &mut self,
        bank: usize,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), manekey::paired_journal::Error> {
        if offset % WRITE != 0 || bytes.len() % WRITE != 0 {
            return Err(manekey::paired_journal::Error::Invalid);
        }
        let address = bank_address(bank, offset, bytes.len())?;
        critical_section::with(|cs| {
            self.0
                .borrow(cs)
                .borrow_mut()
                .blocking_write(address, bytes)
                .map_err(|_| manekey::paired_journal::Error::Io)
        })
    }
}
#[cfg(not(feature = "mpu-composite-flash-turn-link-probe"))]
fn bank_address(
    bank: usize,
    offset: usize,
    len: usize,
) -> Result<u32, manekey::paired_journal::Error> {
    if bank >= 2 || offset.checked_add(len).is_none_or(|end| end > 0x4000) {
        return Err(manekey::paired_journal::Error::Invalid);
    }
    Ok((0x4000 + bank * 0x4000 + offset) as u32)
}

#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
struct PairedRaw(&'static SharedFlash);
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
impl manekey_platform_support::object_media::Flash for PairedRaw {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 0x4000;
    fn capacity(&self) -> usize { 0x80000 }
    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        matches!((start, end), (0x4000, 0x8000) | (0x8000, 0xc000))
    }
    fn read(&self, offset: u32, bytes: &mut [u8]) -> Result<(), manekey::application::ObjectError> {
        if offset < 0x4000 || (offset as usize).checked_add(bytes.len()).is_none_or(|end| end > 0xc000) {
            return Err(manekey::application::ObjectError::Denied);
        }
        critical_section::with(|cs| self.0.borrow(cs).try_borrow_mut()
            .map_err(|_| manekey::application::ObjectError::Io)?
            .blocking_read(offset, bytes).map_err(|_| manekey::application::ObjectError::Io))
    }
    fn erase(&self, _: u32, _: u32) -> Result<(), manekey::application::ObjectError> {
        Err(manekey::application::ObjectError::Denied)
    }
    fn erase_inactive(&self, start: u32, end: u32, proof: manekey::paired_journal::InactiveErase<'_>) -> Result<(), manekey::application::ObjectError> {
        #[cfg(feature = "f411-idle-physical-erase-contract")]
        {
            use manekey::application::ObjectError;
            let expected = match proof.bank() { 0 => (0x4000, 0x8000), 1 => (0x8000, 0xc000), _ => return Err(ObjectError::Denied) };

            if (start, end) != expected || !physical_erase_gate() || !proof.permits_physical_erase() {
                return Err(ObjectError::Denied);
            }
            let result = critical_section::with(|cs| self.0.borrow(cs).try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_erase(start, end).map_err(|_| ObjectError::Io));
            proof.finish_physical_erase(result.is_ok());
            return result;
        }
        #[cfg(not(feature = "f411-idle-physical-erase-contract"))]
        { let _ = (start, end, proof); Err(manekey::application::ObjectError::Denied) }
    }
    fn program(&self, _: u32, _: &[u8]) -> Result<(), manekey::application::ObjectError> {
        Err(manekey::application::ObjectError::Denied)
    }
    fn program_prepared(&self, offset: u32, bytes: &[u8], proof: manekey::paired_journal::PreparedProgram<'_>) -> Result<(), manekey::application::ObjectError> {
        #[cfg(feature = "f411-idle-physical-erase-contract")]
        {
            use manekey::application::ObjectError;
            let start = match proof.bank() { 0 => 0x4000, 1 => 0x8000, _ => return Err(ObjectError::Denied) };
            if offset < start || bytes.is_empty() || offset % WRITE as u32 != 0 || bytes.len() % WRITE != 0
                || (offset as usize).checked_add(bytes.len()).is_none_or(|end| end > start as usize + 0x4000)
                || !physical_erase_gate() || !proof.permits_physical_program()
            { return Err(ObjectError::Denied); }
            return critical_section::with(|cs| self.0.borrow(cs).try_borrow_mut()
                .map_err(|_| ObjectError::Io)?
                .blocking_write(offset, bytes).map_err(|_| ObjectError::Io));
        }
        #[cfg(not(feature = "f411-idle-physical-erase-contract"))]
        { let _ = (offset, bytes, proof); Err(manekey::application::ObjectError::Denied) }
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), manekey::application::ObjectError> {
        Err(manekey::application::ObjectError::Denied)
    }
}
#[cfg(feature = "f411-idle-physical-erase-contract")]
fn physical_erase_gate() -> bool { cfg!(all(any(feature = "f411-physical-idle-candidate", feature = "f411-fido-request-physical-candidate"), not(any()                               ))) }
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
type FlashBanks = manekey_platform_support::object_media::paired_banks::PairedBanks<
    crate::turn_flash::TurnFlash<PairedRaw, fn(&mut dyn FnMut()) -> bool>,
>;
#[cfg(feature = "mpu-composite-flash-turn-link-probe")]
fn flash_banks(flash: &'static SharedFlash) -> Result<FlashBanks, ()> {
    fn valid(offset: u32, len: usize) -> bool {
        let Some(end) = (offset as usize).checked_add(len) else { return false; };
        (offset >= 0x4000 && end <= 0x8000) || (offset >= 0x8000 && end <= 0xc000)
    }
    let media = crate::turn_flash::TurnFlash::new(
        PairedRaw(flash), crate::composite_runtime::reserved_turn as fn(&mut dyn FnMut()) -> bool, valid,
    );
    FlashBanks::new::<FLASH_SECTOR_SIZE>(media, [0x4000, 0x8000], 0x4000).map_err(|_| ())
}
impl PinUvAuthPageBackend for Journal {
    fn read_pin_page(
        &mut self,
        page: usize,
        bytes: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        self.read(page, bytes)
            .map_err(|_| PinStorageError::ReadFailed)
    }
    fn write_pin_page(
        &mut self,
        page: usize,
        bytes: &[u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError> {
        self.write(page, bytes)
            .map_err(|_| PinStorageError::WriteFailed)
    }
    fn commit_pin_page(&mut self, page: usize) -> Result<(), PinStorageError> {
        self.commit(page).map_err(|_| PinStorageError::WriteFailed)
    }
    fn cancel_pin_page(&mut self) -> Result<(), PinStorageError> {
        StorageBackend::cancel_page(self).map_err(|_| PinStorageError::WriteFailed)
    }
}
