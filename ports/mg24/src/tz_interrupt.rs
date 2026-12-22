




































#[cfg(any(test, target_arch = "arm"))]
pub(crate) const fn both_masked(secure: u32, nonsecure: u32) -> bool {
    secure & 1 == 1 && nonsecure & 1 == 1
}

#[cfg(any(test, target_arch = "arm"))]
fn observation_valid(status: u32, secure: [u32; 2], privileged: [u32; 2], masters: u32,
                     secure_fault: u32, nonsecure_fault: u32) -> bool {
    status & !1 == 0
        && crate::composite_tz_mpu::matches_up_privilege_candidate(secure, privileged, masters)
        && !crate::composite_tz_presence::ppu_fault_flags(secure_fault, nonsecure_fault)
}

#[cfg(target_arch = "arm")]
pub(crate) fn mask() -> u32 {
    let secure: u32;
    let nonsecure: u32;
    unsafe {
        core::arch::asm!(
            "mrs {secure}, PRIMASK", "cpsid i",
            "mrs {nonsecure}, PRIMASK_NS", "msr PRIMASK_NS, {masked}",
            "dsb", "isb",
            secure = out(reg) secure, nonsecure = out(reg) nonsecure,
            masked = in(reg) 1u32, options(nostack),
        );
    }
    let previous = (secure & 1) | ((nonsecure & 1) << 1);


    previous
}

#[cfg(target_arch = "arm")]
pub(crate) fn active() -> bool {
    let secure: u32;
    let nonsecure: u32;
    unsafe {
        core::arch::asm!("mrs {secure}, PRIMASK", "mrs {nonsecure}, PRIMASK_NS",
            secure = out(reg) secure, nonsecure = out(reg) nonsecure,
            options(nomem, nostack, preserves_flags));
    }
    both_masked(secure, nonsecure)
}



#[cfg(target_arch = "arm")]
pub(crate) unsafe fn up_observation_fault() -> bool {
    if !active() { return true; }
    let read = |address: usize| unsafe { core::ptr::read_volatile(address as *const u32) };
    let status = read(0x4400_8004);
    if status & !1 != 0 { return true; }
    let secure = [read(0x4400_8060), read(0x4400_8064)];
    let privileged = [read(0x4400_8040), read(0x4400_8044)];
    let masters = read(0x4400_8150);
    if !crate::composite_tz_mpu::matches_up_privilege_candidate(secure, privileged, masters) {
        return true;
    }
    !observation_valid(status, secure, privileged, masters, read(0x4400_800c), read(0x4400_c00c))
}


#[cfg(target_arch = "arm")]
pub(crate) unsafe fn restore(previous: u32) {


    unsafe {
        core::arch::asm!(
            "dsb", "isb", "msr PRIMASK_NS, {nonsecure}", "msr PRIMASK, {secure}",
            nonsecure = in(reg) ((previous >> 1) & 1),
            secure = in(reg) (previous & 1), options(nostack),
        );
    }
}
