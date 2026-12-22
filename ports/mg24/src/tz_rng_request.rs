
#[cfg(all(target_arch = "arm", target_os = "none", feature = "composite-tz-owner-offline", feature = "shared-entropy-owner"))]
use manekey::crypto_service::entropy::EntropySource;

pub const MAX_CHUNK: u32 = 256;



pub fn valid_request(descriptor: u32, address: u32, length: u32, start: u32, end: u32) -> bool {
    let Some(descriptor_end) = descriptor.checked_add(8) else { return false };
    let Some(output_end) = address.checked_add(length) else { return false };
    descriptor & 3 == 0 && start < end && descriptor >= start && descriptor_end <= end
        && length != 0 && length <= MAX_CHUNK && address >= start && output_end <= end
        && (output_end <= descriptor || descriptor_end <= address)
}








#[cfg(all(target_arch = "arm", target_os = "none", feature = "composite-tz-owner-offline", feature = "shared-entropy-owner"))]
pub unsafe fn serve<S: EntropySource>(
    owner: &crate::random_owner::RandomOwner<S>,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> u32 {
    use manekey::boundary::arm_trustzone::{validate_nonsecure_readable, validate_nonsecure_read_write};
    use zeroize::Zeroizing;
    if descriptor & 3 != 0 || !unsafe { validate_nonsecure_readable(range, descriptor, 8) } {
        return 1;
    }
    let pointer = descriptor as *const u32;
    let address = unsafe { core::ptr::read_volatile(pointer) };
    let length = unsafe { core::ptr::read_volatile(pointer.add(1)) };
    if !valid_request(descriptor, address, length, range.start, range.end)
        || !unsafe { validate_nonsecure_read_write(range, address, length as usize) }
    {
        return 1;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    let mut scratch = Zeroizing::new([0u8; MAX_CHUNK as usize]);
    if owner.fill_thread(exception, &mut scratch[..length as usize]).is_err() {
        return 1;
    }
    for (offset, byte) in scratch[..length as usize].iter().enumerate() {
        unsafe { core::ptr::write_volatile((address as *mut u8).add(offset), *byte) };
    }
    0
}

#[cfg(all(target_arch = "arm", target_os = "none", feature = "composite-tz-owner-offline", feature = "shared-entropy-owner"))]
pub struct Gateway<'a, S: EntropySource> {
    pub owner: &'a crate::random_owner::RandomOwner<S>,
    pub range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
}




#[cfg(all(target_arch = "arm", target_os = "none", feature = "composite-tz-owner-offline", feature = "shared-entropy-owner"))]
pub unsafe extern "C" fn gateway_entry<S: EntropySource>(context: *const core::ffi::c_void, descriptor: u32) -> u32 {
    let Some(gateway) = (unsafe { context.cast::<Gateway<'_, S>>().as_ref() }) else { return 1 };
    unsafe { serve(gateway.owner, descriptor, gateway.range) }
}
