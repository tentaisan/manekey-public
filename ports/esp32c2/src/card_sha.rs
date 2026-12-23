
use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant};
use esp_hal::{
    peripherals::SHA,
    sha::{Sha, Sha256},
};
use manekey::crypto_service::hash::{Sha256Error, SharedSha256};
use zeroize::Zeroizing;

struct Engine {
    sha: Sha<'static>,
    regs: usize,
    poisoned: bool,
}

static ENGINE: Mutex<CriticalSectionRawMutex, RefCell<Option<Engine>>> =
    Mutex::new(RefCell::new(None));
pub static CARD_SHA: CardSha = CardSha;
pub struct CardSha;

pub fn init(peripheral: SHA<'static>) {
    let regs = peripheral.register_block() as *const _ as usize;
    let engine = Engine {
        sha: Sha::new(peripheral),
        regs,
        poisoned: false,
    };
    ENGINE.lock(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(slot.is_none(), "card SHA already initialized");
        *slot = Some(engine);
    });
}

impl Engine {
    fn clear_registers(&self) -> bool {


        let base = self.regs as *mut u8;
        unsafe {
            if base.add(0x18).cast::<u32>().read_volatile() & 1 != 0 {
                return false;
            }
            for (offset, count) in [(0x40, 8), (0x80, 16)] {
                for index in 0..count {
                    base.add(offset + index * 4).cast::<u32>().write_volatile(0);
                }
                for index in 0..count {
                    if base.add(offset + index * 4).cast::<u32>().read_volatile() != 0 {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn digest(&mut self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        if self.poisoned {
            return Err(Sha256Error::HardwareUnavailable);
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        let result = (|| {
            let mut digest = self.sha.start::<Sha256>();
            for part in parts {
                let mut remaining = *part;
                while !remaining.is_empty() {
                    if Instant::now() >= deadline {
                        return Err(Sha256Error::HardwareUnavailable);
                    }
                    remaining = match digest.update(remaining) {
                        Ok(rest) => rest,
                        Err(nb::Error::WouldBlock) => continue,
                        Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
                    };
                }
            }
            let mut out = Zeroizing::new([0; 32]);
            loop {
                if Instant::now() >= deadline {
                    return Err(Sha256Error::HardwareUnavailable);
                }
                match digest.finish(&mut out[..]) {
                    Ok(()) => break,
                    Err(nb::Error::WouldBlock) => continue,
                    Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
                }
            }


            let zeros = [0u8; 3];
            let mut remaining = &zeros[..];
            while !remaining.is_empty() {
                if Instant::now() >= deadline {
                    return Err(Sha256Error::HardwareUnavailable);
                }
                remaining = match digest.update(remaining) {
                    Ok(rest) => rest,
                    Err(nb::Error::WouldBlock) => continue,
                    Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
                };
            }
            let mut scratch = Zeroizing::new([0; 32]);
            loop {
                if Instant::now() >= deadline {
                    return Err(Sha256Error::HardwareUnavailable);
                }
                match digest.finish(&mut scratch[..]) {
                    Ok(()) => return Ok(out),
                    Err(nb::Error::WouldBlock) => continue,
                    Err(nb::Error::Other(_)) => return Err(Sha256Error::HardwareUnavailable),
                }
            }
        })();
        if !self.clear_registers() {
            self.poisoned = true;
            return Err(Sha256Error::HardwareUnavailable);
        }
        if result.is_err() {
            self.poisoned = true;
        }
        result.map(|out| *out)
    }
}

impl SharedSha256 for CardSha {
    fn digest_parts(&self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        let mut engine = ENGINE
            .lock(|slot| slot.borrow_mut().take())
            .ok_or(Sha256Error::HardwareUnavailable)?;
        let result = engine.digest(parts);
        ENGINE.lock(|slot| *slot.borrow_mut() = Some(engine));
        result
    }
}
