




use crate::sync_sd_flash_state::{
    CompletionAction, CompletionEvent, Lease, drive_completion, valid_erase_range, valid_range,
};
use manekey::application::ObjectError;
use manekey_platform_support::object_media::Flash;
use nrf_softdevice::raw;
use zeroize::Zeroize;

#[cfg(not(feature = "ble-persistent-fido-probe"))]
const START: u32 = 0x6a000;
#[cfg(all(
    feature = "ble-persistent-fido-probe",
    not(feature = "ble-3ap-media-probe"),
    not(feature = "ble-single-journal-probe")
))]
const START: u32 = crate::sync_sd_flash_state::VOLATILE_3AP_START;
#[cfg(all(
    feature = "ble-3ap-media-probe",
    not(any()                                  ),
    not(feature = "ble-bond-journal-probe")
))]
const START: u32 = 0x63000;
#[cfg(feature = "ble-bond-journal-probe")]
const START: u32 = 0x62000;
#[cfg(feature = "ble-single-journal-probe")]
const START: u32 = crate::sync_sd_flash_state::SINGLE_JOURNAL_START;


#[cfg(not(feature = "ble-persistent-fido-probe"))]
const END: u32 = START + 4096;
#[cfg(all(
    feature = "ble-persistent-fido-probe",
    not(feature = "ble-persistent-bond-probe")
))]
const END: u32 = 0x6a000;
#[cfg(all(
    feature = "ble-persistent-bond-probe",
    not(feature = "ble-3ap-media-probe"),
    not(feature = "ble-single-journal-probe")
))]
const END: u32 = 0x6b000;
#[cfg(feature = "ble-single-journal-probe")]
const END: u32 = crate::sync_sd_flash_state::SINGLE_JOURNAL_END;
#[cfg(feature = "ble-3ap-media-probe")]
const END: u32 = crate::sync_sd_flash_state::VOLATILE_3AP_END;
const CHUNK: usize = 256;
const TIMEOUT_US: u32 = 5_000_000;
static STATE: Lease = Lease::new();



























static mut WORDS: [u32; CHUNK / 4] = [0; CHUNK / 4];

#[derive(Clone, Copy)]
#[cfg(not(feature = "ble-event-pump-core"))]
pub struct TrialFlash;
#[derive(Clone, Copy)]
#[cfg(feature = "ble-event-pump-core")]
pub struct TrialFlash {
    pump: &'static crate::ble_event_pump::BleEventPump,
}
#[cfg(feature = "ble-event-pump-core")]
impl TrialFlash {
    pub const fn new(pump: &'static crate::ble_event_pump::BleEventPump) -> Self {
        Self { pump }
    }
}

pub fn quarantined() -> bool {
    STATE.quarantined()
}

fn valid(offset: u32, len: usize) -> bool {
    if !valid_range(offset, len, START, END) {
        return false;
    }
    #[cfg(feature = "ble-piv-only-card-probe")]
    return crate::sync_sd_flash_state::valid_single_card_range(offset, len, true);
    #[cfg(feature = "ble-openpgp-only-card-probe")]
    return crate::sync_sd_flash_state::valid_single_card_range(offset, len, false);
    #[cfg(not(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe")))]
    true
}

fn now_ticks() -> u32 {
    let timer = unsafe { &*nrf52832_pac::TIMER2::ptr() };
    timer.tasks_capture[0].write(|w| unsafe { w.bits(1) });
    timer.cc[0].read().bits()
}

fn acquire() -> Result<(), ObjectError> {
    if STATE.acquire() {
        Ok(())
    } else {
        Err(ObjectError::Io)
    }
}

fn release() {
    STATE.release();
}

fn quarantine() {
    STATE.quarantine();
}

fn clear_buffer() {

    unsafe { (&mut *core::ptr::addr_of_mut!(WORDS)).zeroize() };
}

fn require_empty_events() -> Result<(), ObjectError> {
    let mut event = 0u32;










    let result = unsafe { raw::sd_evt_get(&mut event) };
    if result == raw::NRF_ERROR_NOT_FOUND {
        return Ok(());
    }




    clear_buffer();
    quarantine();
    Err(ObjectError::Io)
}

fn wait_for_completion(flash: &TrialFlash) -> Result<(), ObjectError> {






    let started = now_ticks();







    let action = drive_completion(
        started,
        TIMEOUT_US,
        now_ticks,
        || {
            let mut event = 0u32;
            let result = unsafe { raw::sd_evt_get(&mut event) };
            match (result, event) {
                (raw::NRF_SUCCESS, raw::NRF_SOC_EVTS_NRF_EVT_FLASH_OPERATION_SUCCESS) => {
                    CompletionEvent::Success
                }
                (raw::NRF_SUCCESS, raw::NRF_SOC_EVTS_NRF_EVT_FLASH_OPERATION_ERROR) => {
                    CompletionEvent::FlashError
                }
                (raw::NRF_ERROR_NOT_FOUND, _) => CompletionEvent::Empty,
                _ => CompletionEvent::Unexpected,
            }
        },
        || {
            #[cfg(feature = "ble-event-pump-core")]
            let ok = flash.pump.poll_inline().is_ok();
            #[cfg(not(feature = "ble-event-pump-core"))]
            let ok = {
                let _ = flash;
                true
            };
            cortex_m::asm::nop();
            ok
        },
    );
    match action {
        CompletionAction::Complete => Ok(()),
        CompletionAction::ReleaseError => {
            clear_buffer();
            release();
            Err(ObjectError::Io)
        }
        CompletionAction::Quarantine => {
            quarantine();
            Err(ObjectError::Io)
        }
        CompletionAction::PollAgain => unreachable!(),
    }
}

fn erase_owned(flash: &TrialFlash, address: u32) -> Result<(), ObjectError> {
    require_empty_events()?;
    #[cfg(feature = "ble-event-pump-core")]
    if flash.pump.poll_inline().is_err() {
        release();
        return Err(ObjectError::Io);
    }
    let ret = unsafe { raw::sd_flash_page_erase(address / 4096) };
    if ret != raw::NRF_SUCCESS {
        release();
        return Err(ObjectError::Io);
    }
    wait_for_completion(flash)
}

fn program_owned(flash: &TrialFlash, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
    for (index, chunk) in data.chunks(CHUNK).enumerate() {
        require_empty_events()?;
        #[cfg(feature = "ble-event-pump-core")]
        if flash.pump.poll_inline().is_err() {
            clear_buffer();
            release();
            return Err(ObjectError::Io);
        }

        let words = unsafe { &mut *core::ptr::addr_of_mut!(WORDS) };
        words.fill(0);
        for (slot, bytes) in words.iter_mut().zip(chunk.chunks_exact(4)) {
            *slot = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        let address = offset + (index * CHUNK) as u32;
        let ret = unsafe {
            raw::sd_flash_write(
                address as *mut u32,
                words.as_ptr(),
                (chunk.len() / 4) as u32,
            )
        };
        if ret != raw::NRF_SUCCESS {
            clear_buffer();
            release();
            return Err(ObjectError::Io);
        }
        wait_for_completion(flash)?;
    }
    clear_buffer();
    Ok(())
}

impl Flash for TrialFlash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    fn capacity(&self) -> usize {
        0x80000
    }

    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        valid_erase_range(start, end, START, END) && valid(start, (end - start) as usize)
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        if !valid(offset, out.len()) {
            return Err(ObjectError::Io);
        }
        acquire()?;
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = unsafe { ((offset as usize + index) as *const u8).read_volatile() };
        }
        release();
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Io);
        }
        acquire()?;
        for address in (start..end).step_by(4096) {
            erase_owned(self, address)?;
        }
        release();
        Ok(())
    }

    fn program(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if !valid(offset, data.len()) || offset % 4 != 0 || data.is_empty() || data.len() % 4 != 0 {
            return Err(ObjectError::Io);
        }
        acquire()?;
        program_owned(self, offset, data)?;
        release();
        Ok(())
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if data.len() != 4096 {
            return Err(ObjectError::Io);
        }
        self.replace_padded::<4096>(offset, data)
    }

    fn replace_padded<const P: usize>(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        if P != 4096
            || offset % 4096 != 0
            || !valid(offset, P)
            || data.is_empty()
            || data.len() > P
            || data.len() % 4 != 0
        {
            return Err(ObjectError::Io);
        }
        acquire()?;
        erase_owned(self, offset)?;
        program_owned(self, offset, data)?;
        release();
        Ok(())
    }
}
