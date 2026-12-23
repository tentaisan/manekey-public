

const OFFSETS: [u32; 9] = [4, 0xc, 0x170, 0x260, 0x264, 0x270, 0x274, 0x280, 0x284];

const EXPECTED_BOOT: [u32; 9] = [
    0, 0, 0x1ff, 0, 0, 0x0a000000, 0x0c000000, 0x02000000, 0x04000000,
];
const FENCED: [u32; 9] = [0, 0, 0, 0, 0, 0x0a000000, 0x0c000000, 0, 0];



#[cfg(any(test, feature = "composite-tz-owner-offline"))]
const TZ_LAYOUT_CANDIDATE: [u32; 9] = [
    0, 0, 0x100, 0, 0, 0x0816_6000, 0x0816_7000, 0x0003_0000, 0x0003_0000,
];
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
const TZ_RELOCATED_LAYOUT_CANDIDATE: [u32; 9] = [
    0, 0, 0x100, 0, 0, 0x0809_8000, 0x0809_a000, 0x0003_0000, 0x0003_0000,
];
pub trait Registers {
    fn read(&mut self, offset: u32) -> Option<u32>;
    fn write(&mut self, offset: u32, value: u32);
    fn barrier(&mut self);
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Consumed,
    Observation,
    Attribution,
    Completion,
}



pub struct DenialEvidence {
    pub smu_flags: u32,
    pub master: u32,
    pub address: u32,
    pub aes_status: u32,
    pub aes_flags: u32,
    pub output: [u8; 32],
}
impl DenialEvidence {




    pub fn matches_public_bypass(&self, source: u32, master: u8) -> bool {
        source & 31 == 0
            && (0x08006000..=0x0804dfe0).contains(&source)
            && self.smu_flags == 0x20000
            && self.master == u32::from(master)
            && (source..source + 32).contains(&self.address)
            && self.aes_status == 0
            && self.aes_flags & 0x24 == 0
            && self.aes_flags & 0x12 == 0x12
            && self.output == [0; 32]
    }
}
fn snapshot(io: &mut impl Registers) -> Result<[u32; 9], Error> {
    let mut values = [0; 9];
    for (value, offset) in values.iter_mut().zip(OFFSETS) {
        *value = io.read(offset).ok_or(Error::Observation)?;
    }
    Ok(values)
}

pub fn check(io: &mut impl Registers) -> Result<(), Error> {
    if snapshot(io)? == FENCED {
        Ok(())
    } else {
        Err(Error::Attribution)
    }
}






#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub fn check_tz_layout_candidate(io: &mut impl Registers) -> Result<(), Error> {
    if snapshot(io)? == TZ_LAYOUT_CANDIDATE {
        Ok(())
    } else {
        Err(Error::Attribution)
    }
}


#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub fn check_tz_relocated_layout_candidate(io: &mut impl Registers) -> Result<(), Error> {
    if snapshot(io)? == TZ_RELOCATED_LAYOUT_CANDIDATE { Ok(()) } else { Err(Error::Attribution) }
}


#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub struct TzLayoutInstaller { consumed: bool }

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
impl TzLayoutInstaller {
    pub const fn new() -> Self { Self { consumed: false } }








    pub unsafe fn install(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.consumed { return Err(Error::Consumed); }
        self.consumed = true;
        let mut expected = EXPECTED_BOOT;
        if snapshot(io)? != expected || snapshot(io)? != expected { return Err(Error::Attribution); }

        for index in [5, 6, 7, 8, 2] {
            io.write(OFFSETS[index], TZ_LAYOUT_CANDIDATE[index]);
            io.barrier();
            expected[index] = TZ_LAYOUT_CANDIDATE[index];
            if snapshot(io)? != expected { return Err(Error::Attribution); }
        }
        check_tz_layout_candidate(io)
    }
}


#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
pub struct RelocatedTzLayoutInstaller { consumed: bool }

#[cfg(all(feature = "composite-existing-offline", any(test, feature = "composite-tz-owner-offline")))]
impl RelocatedTzLayoutInstaller {
    pub const fn new() -> Self { Self { consumed: false } }







    pub unsafe fn install(&mut self, io: &mut impl Registers, read_word: impl FnMut(u32) -> Result<u32, ()>) -> Result<(), Error> {
        if self.consumed { return Err(Error::Consumed); }
        self.consumed = true;
        crate::composite_layout::legacy_media_blank(read_word).map_err(|_| Error::Attribution)?;
        let mut expected = EXPECTED_BOOT;
        if snapshot(io)? != expected || snapshot(io)? != expected { return Err(Error::Attribution); }
        for index in [5, 6, 7, 8, 2] {
            io.write(OFFSETS[index], TZ_RELOCATED_LAYOUT_CANDIDATE[index]);
            io.barrier();
            expected[index] = TZ_RELOCATED_LAYOUT_CANDIDATE[index];
            if snapshot(io)? != expected { return Err(Error::Attribution); }
        }
        check_tz_relocated_layout_candidate(io)
    }
}



#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub struct TzFlashFenceCandidate {
    state: TzFlashFenceState,
    relocated: bool,
}

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TzFlashFenceState { Ready, Active, Fault }



#[cfg(any(test, feature = "composite-tz-owner-offline"))]
const TZ_FLASH_FENCE_ENTER: [(usize, u32); 3] = [(6, 0x0c00_0000), (5, 0x0a00_0000), (2, 0)];
#[cfg(any(test, feature = "composite-tz-owner-offline"))]
const TZ_FLASH_FENCE_LEAVE: [usize; 3] = [5, 6, 2];

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
impl TzFlashFenceCandidate {
    pub const fn new() -> Self { Self { state: TzFlashFenceState::Ready, relocated: false } }
    pub const fn new_relocated() -> Self { Self { state: TzFlashFenceState::Ready, relocated: true } }
    fn layout(&self) -> [u32; 9] {
        if self.relocated { TZ_RELOCATED_LAYOUT_CANDIDATE } else { TZ_LAYOUT_CANDIDATE }
    }









    pub unsafe fn enter(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.state != TzFlashFenceState::Ready {
            self.state = TzFlashFenceState::Fault;
            return Err(Error::Consumed);
        }
        self.state = TzFlashFenceState::Fault;
        let layout = self.layout();
        let mut expected = layout;
        if snapshot(io)? != expected { return Err(Error::Attribution); }

        for (index, value) in TZ_FLASH_FENCE_ENTER {
            io.write(OFFSETS[index], value);
            io.barrier();
            expected[index] = value;
            if snapshot(io)? != expected { return Err(Error::Attribution); }
        }
        self.state = TzFlashFenceState::Active;
        Ok(())
    }





    pub unsafe fn leave(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.state != TzFlashFenceState::Active {
            self.state = TzFlashFenceState::Fault;
            return Err(Error::Consumed);
        }
        self.state = TzFlashFenceState::Fault;
        let layout = self.layout();
        let mut expected = layout;
        for (index, value) in TZ_FLASH_FENCE_ENTER {
            expected[index] = value;
        }
        if snapshot(io)? != expected { return Err(Error::Attribution); }

        for index in TZ_FLASH_FENCE_LEAVE {
            io.write(OFFSETS[index], layout[index]);
            io.barrier();
            expected[index] = layout[index];
            if snapshot(io)? != expected { return Err(Error::Attribution); }
        }
        self.state = TzFlashFenceState::Ready;
        Ok(())
    }













    pub unsafe fn with_fence<T>(
        &mut self,
        io: &mut impl Registers,
        operation: impl FnOnce() -> T,
        completed: impl FnOnce() -> bool,
        fail_stop: impl FnOnce(Error),
    ) -> T {
        if let Err(error) = unsafe { self.enter(io) } {
            fail_stop(error);
            loop { core::hint::spin_loop(); }
        }
        let result = operation();
        if !completed() {
            self.state = TzFlashFenceState::Fault;
            fail_stop(Error::Completion);
            loop { core::hint::spin_loop(); }
        }
        if let Err(error) = unsafe { self.leave(io) } {
            fail_stop(error);
            loop { core::hint::spin_loop(); }
        }
        result
    }
}



#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub struct TzColdBoundaryTrial {
    consumed: bool,
}

#[cfg(any(test, feature = "composite-tz-owner-offline"))]
impl TzColdBoundaryTrial {
    pub const fn new() -> Self { Self { consumed: false } }






    pub unsafe fn first_boundary_for_recovery(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.consumed { return Err(Error::Consumed); }
        self.consumed = true;
        let mut expected = EXPECTED_BOOT;
        if snapshot(io)? != expected { return Err(Error::Attribution); }
        io.write(OFFSETS[5], 0x0816_6000);
        io.barrier();
        expected[5] = 0x0816_6000;
        if snapshot(io)? != expected { return Err(Error::Attribution); }
        Ok(())
    }









    pub unsafe fn run(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.consumed { return Err(Error::Consumed); }
        self.consumed = true;
        let mut expected = EXPECTED_BOOT;
        if snapshot(io)? != expected { return Err(Error::Attribution); }

        for (index, value) in [(5, 0x0816_6000), (6, 0x0816_7000),
                               (6, EXPECTED_BOOT[6]), (5, EXPECTED_BOOT[5])] {
            io.write(OFFSETS[index], value);
            io.barrier();
            expected[index] = value;
            if snapshot(io)? != expected { return Err(Error::Attribution); }
        }
        Ok(())
    }
}
pub struct Installer {
    consumed: bool,
}
impl Installer {
    pub const fn new() -> Self {
        Self { consumed: false }
    }







    pub unsafe fn install(&mut self, io: &mut impl Registers) -> Result<(), Error> {
        if self.consumed {
            return Err(Error::Consumed);
        }
        self.consumed = true;
        if snapshot(io)? != EXPECTED_BOOT {
            return Err(Error::Attribution);
        }
        let mut expected = EXPECTED_BOOT;

        for (index, offset) in [(7, 0x280), (8, 0x284), (2, 0x170)] {
            io.write(offset, 0);
            io.barrier();
            expected[index] = 0;
            if snapshot(io)? != expected {
                return Err(Error::Attribution);
            }
        }
        check(io)
    }
}
#[cfg(target_arch = "arm")]
pub(crate) struct Mmio;
#[cfg(target_arch = "arm")]
impl Registers for Mmio {
    fn read(&mut self, offset: u32) -> Option<u32> {
        Some(unsafe { core::ptr::read_volatile((0x44008000 + offset) as *const u32) })
    }
    fn write(&mut self, offset: u32, value: u32) {
        unsafe { core::ptr::write_volatile((0x44008000 + offset) as *mut u32, value) };
    }
    fn barrier(&mut self) {
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
}


#[cfg(target_arch = "arm")]
pub unsafe fn check_current() -> Result<(), Error> {
    check(&mut Mmio)
}


#[cfg(all(target_arch = "arm", feature = "composite-entry-candidate"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_dma_fence_ready() -> u32 {
    u32::from(unsafe { check_current() }.is_ok())
}





#[cfg(all(target_arch = "arm", feature = "ble-dma-fence-probe"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_dma_fence_install() -> u32 {
    use core::sync::atomic::{AtomicBool, Ordering};
    static CLAIMED: AtomicBool = AtomicBool::new(false);
    if CLAIMED.swap(true, Ordering::SeqCst) {
        return 0;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 || cortex_m::register::primask::read().is_active() {
        return 0;
    }
    u32::from(unsafe { Installer::new().install(&mut Mmio) }.is_ok())
}
