


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ldma {
    pub enabled: u32,
    pub channels: u32,
    pub status: u32,
}









#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
pub unsafe extern "C" fn tz_completion_candidate(_: *const core::ffi::c_void, reserved: u32) -> u32 {
    if reserved != 0 { return 0; }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 { return 0; }
    let masks = crate::tz_interrupt::mask();
    let Some(reservation) = crate::se_command::OWNER.reserve_storage_thread(0) else { return 0; };
    let clocks = unsafe { core::ptr::read_volatile(0x5000_8068 as *const u32) };
    let ready = clocks & 0x14400 == 0x14400
        && unsafe { Observation::current() }.is_ok()
        && unsafe { core::ptr::read_volatile(0xb802_000c as *const u32) } & 0xcf00_0000 == 0
        && unsafe { core::ptr::read_volatile(0x4003_001c as *const u32) } & 0x37 == 0
        && unsafe { core::ptr::read_volatile(0x4003_000c as *const u32) } & 1 == 0;
    if !ready {
        core::mem::forget(reservation);
        return 0;
    }
    drop(reservation);
    unsafe { crate::tz_interrupt::restore(masks) };
    1
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioAes {
    pub status: u32,
    pub flags: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeMailbox {
    pub tx: u32,
    pub rx: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub clocks0: u32,
    pub clocks1: u32,
    pub ldma: Option<Ldma>,
    pub radioaes: Option<RadioAes>,
    pub se: Option<SeMailbox>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Attribution,
    ClockUnavailable,
    MissingObservation,
    LdmaEnabled,
    LdmaPending,
    RadioAesBusy,
    RadioAesError,
    RadioAesIncomplete,
    SeNotEmpty,
    MscNotIdle,
}

fn callback_attribution(secure: [u32; 2]) -> bool {
    secure[0] & 0x2200 == 0x2200 && secure[1] & 0x80018 == 0x80018
}

impl Observation {



    pub fn collect_callback(
        mut read: impl FnMut(u32) -> Option<u32>,
        secure: [u32; 2],
    ) -> Result<Self, Refusal> {
        if !callback_attribution(secure) {
            return Err(Refusal::Attribution);
        }
        Self::collect_read(&mut read, secure)?;
        Self::collect(read, secure)
    }


    pub fn collect_read(
        mut read: impl FnMut(u32) -> Option<u32>,
        secure: [u32; 2],
    ) -> Result<(), Refusal> {
        if secure[0] & (1 << 9) == 0 || secure[1] & 0x18 != 0x18 {
            return Err(Refusal::Attribution);
        }
        let cmu = if secure[0] & 4 != 0 {
            0x40008000
        } else {
            0x50008000
        };
        let clocks = read(cmu + 0x68).ok_or(Refusal::MissingObservation)?;
        if clocks & 0x14000 != 0x14000 {
            return Err(Refusal::ClockUnavailable);
        }
        let status = read(0x4003001c).ok_or(Refusal::MissingObservation)?;
        let control = read(0x4003000c).ok_or(Refusal::MissingObservation)?;
        if status & 0x37 != 0 || control & 1 != 0 {
            return Err(Refusal::MscNotIdle);
        }
        Ok(())
    }






    #[cfg(target_arch = "arm")]
    pub unsafe fn current() -> Result<Self, Refusal> {
        let secure = unsafe {
            [
                core::ptr::read_volatile(0x44008060 as *const u32),
                core::ptr::read_volatile(0x44008064 as *const u32),
            ]
        };
        Self::collect(
            |address| Some(unsafe { core::ptr::read_volatile(address as *const u32) }),
            secure,
        )
    }



    pub fn collect(
        mut read: impl FnMut(u32) -> Option<u32>,
        secure: [u32; 2],
    ) -> Result<Self, Refusal> {
        if !callback_attribution(secure) {

            return Err(Refusal::Attribution);
        }
        let cmu = if secure[0] & 4 != 0 {
            0x40008000
        } else {
            0x50008000
        };
        let aes = if secure[1] & 4 != 0 {
            0x44000000
        } else {
            0x54000000
        };
        let clocks0 = read(cmu + 0x64).ok_or(Refusal::MissingObservation)?;
        let clocks1 = read(cmu + 0x68).ok_or(Refusal::MissingObservation)?;
        if clocks0 & 5 != 5 || clocks1 & 0x10400 != 0x10400 {
            return Err(Refusal::ClockUnavailable);
        }
        let mut word = |address| read(address).ok_or(Refusal::MissingObservation);
        let observation = Self {
            clocks0,
            clocks1,
            ldma: Some(Ldma {
                enabled: word(0x40040004)?,
                channels: word(0x40040024)?,
                status: word(0x4004000c)?,
            }),
            radioaes: Some(RadioAes {
                status: word(aes + 0x3c)?,
                flags: word(aes + 0x28)?,
            }),
            se: Some(SeMailbox {
                tx: word(0x4c000040)?,
                rx: word(0x4c000044)?,
            }),
        };
        observation.check()?;
        Ok(observation)
    }



    pub fn check(self) -> Result<(), Refusal> {

        if self.clocks0 & 5 != 5 || self.clocks1 & 0x10400 != 0x10400 {
            return Err(Refusal::ClockUnavailable);
        }
        let ldma = self.ldma.ok_or(Refusal::MissingObservation)?;
        let aes = self.radioaes.ok_or(Refusal::MissingObservation)?;
        let se = self.se.ok_or(Refusal::MissingObservation)?;


        if ldma.enabled != 0 || ldma.channels != 0 {
            return Err(Refusal::LdmaEnabled);
        }

        if ldma.status & 3 != 0 {
            return Err(Refusal::LdmaPending);
        }
        if aes.status != 0 {
            return Err(Refusal::RadioAesBusy);
        }
        if aes.flags & 0x24 != 0 {
            return Err(Refusal::RadioAesError);
        }
        if !matches!(aes.flags & 0x12, 0 | 0x12) {
            return Err(Refusal::RadioAesIncomplete);
        }

        if se.tx & 0x100000 == 0 || se.tx & 0xa0ffff != 0 || se.rx & 0xf0ffff != 0x200000 {
            return Err(Refusal::SeNotEmpty);
        }
        Ok(())
    }
}
