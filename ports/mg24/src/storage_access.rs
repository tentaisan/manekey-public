

use crate::se_command::Owner;


















pub unsafe trait Platform {
    fn exception(&self) -> u32;
    fn mask(&mut self) -> u32;
    fn ready(&mut self) -> bool;
    fn ready_read(&mut self) -> bool {
        self.ready()
    }
    fn restore(&mut self, previous: u32);
}













#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub unsafe trait SecureStoragePlatform: Platform {



    fn write_completed(&mut self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

#[cfg(any(target_arch = "arm", test))]
struct OneShotClaim(core::sync::atomic::AtomicBool);

#[cfg(any(target_arch = "arm", test))]
impl OneShotClaim {
    const fn new() -> Self {
        Self(core::sync::atomic::AtomicBool::new(false))
    }

    fn claim(&self) -> bool {
        self.0
            .compare_exchange(
                false,
                true,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
    }
}



#[cfg(any(target_arch = "arm", test))]
fn write_ready(fence: impl FnOnce() -> bool, observe: impl FnOnce() -> bool) -> bool {
    fence() && observe()
}



#[cfg(target_arch = "arm")]
pub struct CriticalPlatform {
    _local: core::marker::PhantomData<*mut ()>,
}

#[cfg(target_arch = "arm")]
impl CriticalPlatform {



















    pub unsafe fn try_new() -> Option<Self> {
        static CLAIM: OneShotClaim = OneShotClaim::new();
        if !CLAIM.claim() {
            return None;
        }
        Some(Self {
            _local: core::marker::PhantomData,
        })
    }

    fn secure() -> [u32; 2] {
        unsafe {
            [
                core::ptr::read_volatile(0x44008060 as *const u32),
                core::ptr::read_volatile(0x44008064 as *const u32),
            ]
        }
    }
    fn read(address: u32) -> Option<u32> {
        Some(unsafe { core::ptr::read_volatile(address as *const u32) })
    }
}

#[cfg(target_arch = "arm")]
unsafe impl Platform for CriticalPlatform {
    fn exception(&self) -> u32 {
        let exception;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        exception
    }
    fn mask(&mut self) -> u32 {
        let previous;
        unsafe {
            core::arch::asm!("mrs {}, PRIMASK", "cpsid i", "dsb", out(reg) previous,
                            options(nostack));
        }
        previous
    }
    fn ready(&mut self) -> bool {
        write_ready(
            || unsafe { crate::dma_fence::check_current() }.is_ok(),
            || {
                crate::storage_observation::Observation::collect_callback(
                    Self::read,
                    Self::secure(),
                )
                .is_ok()
            },
        )
    }
    fn ready_read(&mut self) -> bool {
        crate::storage_observation::Observation::collect_read(Self::read, Self::secure()).is_ok()
    }
    fn restore(&mut self, previous: u32) {
        unsafe {
            core::arch::asm!("dsb", "isb", "msr PRIMASK, {}", in(reg) previous,
                            options(nostack));
        }
    }
}


#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
pub struct TzPlatform {
    relocated: bool,
    _local: core::marker::PhantomData<*mut ()>,
}


#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
pub struct TzRegisters {
    _local: core::marker::PhantomData<*mut ()>,
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
static TZ_PLATFORM_CLAIM: OneShotClaim = OneShotClaim::new();

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
impl TzPlatform {







    pub unsafe fn try_new() -> Option<(Self, TzRegisters)> {
        TZ_PLATFORM_CLAIM.claim().then_some((
            Self { relocated: false, _local: core::marker::PhantomData },
            TzRegisters { _local: core::marker::PhantomData },
        ))
    }




    pub unsafe fn try_new_relocated() -> Option<(Self, TzRegisters)> {
        TZ_PLATFORM_CLAIM.claim().then_some((
            Self { relocated: true, _local: core::marker::PhantomData },
            TzRegisters { _local: core::marker::PhantomData },
        ))
    }










    pub unsafe fn try_new_for_boot() -> Option<(Self, TzRegisters)> {
        TZ_PLATFORM_CLAIM.claim().then_some((
            Self { relocated: false, _local: core::marker::PhantomData },
            TzRegisters { _local: core::marker::PhantomData },
        ))
    }

}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
impl crate::dma_fence::Registers for TzRegisters {
    fn read(&mut self, offset: u32) -> Option<u32> {
        Some(unsafe { core::ptr::read_volatile((0x4400_8000 + offset) as *const u32) })
    }
    fn write(&mut self, offset: u32, value: u32) {
        unsafe { core::ptr::write_volatile((0x4400_8000 + offset) as *mut u32, value) }
    }
    fn barrier(&mut self) {
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
    }
}

#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
unsafe impl Platform for TzPlatform {
    fn exception(&self) -> u32 {
        let exception;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        exception
    }
    fn mask(&mut self) -> u32 {
        crate::tz_interrupt::mask()
    }
    fn ready(&mut self) -> bool {
        if !crate::tz_interrupt::active() {
            return false;
        }
        let relocated = self.relocated;
        let mut registers = TzRegisters { _local: core::marker::PhantomData };
        write_ready(
            || if relocated { crate::dma_fence::check_tz_relocated_layout_candidate(&mut registers).is_ok() }
               else { crate::dma_fence::check_tz_layout_candidate(&mut registers).is_ok() },
            || self.write_completed(),
        )
    }
    fn ready_read(&mut self) -> bool {
        if !crate::tz_interrupt::active() { return false; }
        let mut registers = TzRegisters { _local: core::marker::PhantomData };
        write_ready(
            || if self.relocated { crate::dma_fence::check_tz_relocated_layout_candidate(&mut registers).is_ok() }
               else { crate::dma_fence::check_tz_layout_candidate(&mut registers).is_ok() },
            || crate::storage_observation::Observation::collect_read(
                CriticalPlatform::read, CriticalPlatform::secure(),
            ).is_ok(),
        )
    }
    fn restore(&mut self, previous: u32) {
        unsafe { crate::tz_interrupt::restore(previous) }
    }
}



#[cfg(all(target_arch = "arm", feature = "composite-tz-owner-offline"))]
unsafe impl SecureStoragePlatform for TzPlatform {
    fn write_completed(&mut self) -> bool {
        crate::tz_interrupt::active()
            && crate::storage_observation::Observation::collect_callback(
                CriticalPlatform::read,
                CriticalPlatform::secure(),
            )
            .is_ok()
    }
}

struct Mask<'a, P: Platform> {
    platform: &'a mut P,
    previous: u32,
}
impl<P: Platform> Drop for Mask<'_, P> {
    fn drop(&mut self) {
        self.platform.restore(self.previous);
    }
}









pub unsafe fn with_access<P: Platform, T>(
    owner: &Owner,
    platform: &mut P,
    operation: impl FnOnce() -> T,
) -> Result<T, Denied> {
    admitted(owner, platform, P::ready, |_| operation())
}









#[cfg(any(test, feature = "composite-tz-owner-offline"))]
pub unsafe fn with_tz_access<P: SecureStoragePlatform, T>(
    owner: &Owner,
    platform: &mut P,
    fence: &mut crate::dma_fence::TzFlashFenceCandidate,
    registers: &mut impl crate::dma_fence::Registers,
    operation: impl FnOnce() -> T,
    fail_stop: impl FnOnce(crate::dma_fence::Error),
) -> Result<T, Denied> {
    admitted(owner, platform, P::ready, |platform| unsafe {
        fence.with_fence(registers, operation, || platform.write_completed(), fail_stop)
    })
}







pub unsafe fn with_read<P: Platform, T>(
    owner: &Owner,
    platform: &mut P,
    operation: impl FnOnce() -> T,
) -> Result<T, Denied> {
    admitted(owner, platform, P::ready_read, |_| operation())
}

fn admitted<P: Platform, T>(
    owner: &Owner,
    platform: &mut P,
    ready: fn(&mut P) -> bool,
    operation: impl FnOnce(&mut P) -> T,
) -> Result<T, Denied> {
    if platform.exception() != 0 {
        return Err(Denied);
    }
    let previous = platform.mask();
    let mask = Mask { platform, previous };

    let _reservation = owner.reserve_storage_thread(0).ok_or(Denied)?;
    if !ready(mask.platform) {
        return Err(Denied);
    }
    Ok(operation(mask.platform))
}
