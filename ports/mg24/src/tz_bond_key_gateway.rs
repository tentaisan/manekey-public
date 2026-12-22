


use crate::tz_bond_key_policy::{ImportAttributes, allows_trial_import};
use zeroize::Zeroizing;

pub const INPUT_BYTES: u32 = 16;
pub const WRAPPED_BYTES: u32 = 60;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireCall {
    pub key_id: u32,
    pub usage: u32,
    pub input: u32,
    pub output: u32,
    pub actual: u32,
}
fn span(start: u32, length: u32, lo: u32, hi: u32) -> Option<(u32, u32)> {
    let end = start.checked_add(length)?;
    (lo < hi && start >= lo && end <= hi).then_some((start, end))
}
fn overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

pub fn valid_call(call: WireCall, descriptor: u32, lo: u32, hi: u32) -> bool {
    if descriptor & 3 != 0 || call.actual & 3 != 0 {
        return false;
    }
    let Some(d) = span(descriptor, core::mem::size_of::<WireCall>() as u32, lo, hi) else {
        return false;
    };
    let Some(i) = span(call.input, INPUT_BYTES, lo, hi) else {
        return false;
    };
    let Some(o) = span(call.output, WRAPPED_BYTES, lo, hi) else {
        return false;
    };
    let Some(a) = span(call.actual, 4, lo, hi) else {
        return false;
    };
    let ranges = [d, i, o, a];
    for x in 0..ranges.len() {
        for y in x + 1..ranges.len() {
            if overlap(ranges[x], ranges[y]) {
                return false;
            }
        }
    }
    true
}



pub trait Backend {
    fn import(
        &mut self,
        key_id: u32,
        usage: u32,
        key: &[u8; 16],
        out: &mut [u8; 60],
    ) -> Result<usize, i32>;
}



pub fn staged_import<B: Backend>(
    backend: &mut B,
    attr: ImportAttributes,
    input: &[u8; 16],
    output: &mut [u8; 60],
) -> Result<usize, i32> {
    output.fill(0);
    if !allows_trial_import(attr, input.len()) {
        return Err(-133);
    }
    let mut key = Zeroizing::new([0u8; 16]);
    let mut wrapped = Zeroizing::new([0u8; 60]);
    key.copy_from_slice(input);
    match backend.import(attr.key_id, attr.usage, &key, &mut wrapped) {
        Ok(60) => {
            output.copy_from_slice(&wrapped[..]);
            Ok(60)
        }
        Ok(_) => Err(-147),
        Err(status) => Err(status),
    }
}
























































































#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
struct SecureHse;
#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
impl Backend for SecureHse {
    fn import(
        &mut self,
        key_id: u32,
        usage: u32,
        key: &[u8; 16],
        out: &mut [u8; 60],
    ) -> Result<usize, i32> {
        unsafe extern "C" {
            fn manekey_mg24_tz_bond_opaque_import_candidate(
                key_id: u32,
                usage: u32,
                key: *const u8,
                key_len: usize,
                wrapped: *mut u8,
                wrapped_size: usize,
                actual: *mut usize,
            ) -> i32;
        }
        let mut actual = 0usize;
        let status = unsafe {
            manekey_mg24_tz_bond_opaque_import_candidate(
                key_id,
                usage,
                key.as_ptr(),
                key.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut actual,
            )
        };
        if status == 0 { Ok(actual) } else { Err(status) }
    }
}








#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn serve_candidate(
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> i32 {
    use crate::tz_bond_key_policy::{AES, AES_BITS, ECB_NO_PADDING, PERSISTENT_HSE};
    use manekey::boundary::arm_trustzone::{
        validate_nonsecure_read_write, validate_nonsecure_readable,
    };
    if descriptor & 3 != 0
        || !unsafe {
            validate_nonsecure_readable(range, descriptor, core::mem::size_of::<WireCall>())
        }
    {
        return -133;
    }
    let p = descriptor as *const u32;
    let word = |n: usize| unsafe { core::ptr::read_volatile(p.add(n)) };
    let call = WireCall {
        key_id: word(0),
        usage: word(1),
        input: word(2),
        output: word(3),
        actual: word(4),
    };
    let attr = ImportAttributes {
        key_id: call.key_id,
        key_type: AES,
        bits: AES_BITS,
        lifetime: PERSISTENT_HSE,
        usage: call.usage,
        algorithm: ECB_NO_PADDING,
    };
    if !valid_call(call, descriptor, range.start, range.end)
        || !allows_trial_import(attr, 16)
        || !unsafe { validate_nonsecure_readable(range, call.input, INPUT_BYTES as usize) }
        || !unsafe { validate_nonsecure_read_write(range, call.output, WRAPPED_BYTES as usize) }
        || !unsafe { validate_nonsecure_read_write(range, call.actual, 4) }
    {
        return -133;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 {
        return -146;
    }
    unsafe { core::ptr::write_volatile(call.actual as *mut u32, 0) };
    for i in 0..WRAPPED_BYTES as usize {
        unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), 0) };
    }
    let mut key = Zeroizing::new([0u8; 16]);
    let mut wrapped = Zeroizing::new([0u8; 60]);
    for i in 0..INPUT_BYTES as usize {
        key[i] = unsafe { core::ptr::read_volatile((call.input as *const u8).add(i)) };
    }
    match staged_import(&mut SecureHse, attr, &key, &mut wrapped) {
        Ok(n) => {
            for i in 0..n {
                unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), wrapped[i]) };
            }
            unsafe { core::ptr::write_volatile(call.actual as *mut u32, n as u32) };
            0
        }
        Err(status) => status,
    }
}



#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub struct Gateway {
    pub range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
}




#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe extern "C" fn gateway_entry(context: *const core::ffi::c_void, descriptor: u32) -> i32 {
    let Some(gateway) = (unsafe { context.cast::<Gateway>().as_ref() }) else {
        return -133;
    };
    unsafe { serve_candidate(descriptor, gateway.range) }
}
