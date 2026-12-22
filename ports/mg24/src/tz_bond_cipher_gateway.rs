
use crate::tz_bond_key_policy::{ImportAttributes, allows_trial_import};
use zeroize::Zeroizing;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireCall {
    pub key_id: u32,
    pub usage: u32,
    pub wrapped: u32,
    pub input: u32,
    pub output: u32,
    pub actual: u32,
}
fn span(start: u32, len: u32, lo: u32, hi: u32) -> Option<(u32, u32)> {
    let end = start.checked_add(len)?;
    (lo < hi && start >= lo && end <= hi).then_some((start, end))
}
fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

pub fn valid_call(c: WireCall, descriptor: u32, lo: u32, hi: u32) -> bool {
    if descriptor & 3 != 0 || c.actual & 3 != 0 {
        return false;
    }
    let Some(d) = span(descriptor, core::mem::size_of::<WireCall>() as u32, lo, hi) else {
        return false;
    };
    let Some(k) = span(c.wrapped, 60, lo, hi) else {
        return false;
    };
    let Some(i) = span(c.input, 16, lo, hi) else {
        return false;
    };
    let Some(o) = span(c.output, 16, lo, hi) else {
        return false;
    };
    let Some(a) = span(c.actual, 4, lo, hi) else {
        return false;
    };
    let spans = [d, k, i, o, a];
    for x in 0..spans.len() {
        for y in x + 1..spans.len() {
            if overlaps(spans[x], spans[y]) {
                return false;
            }
        }
    }
    true
}


pub trait Backend {
    fn encrypt(
        &mut self,
        id: u32,
        usage: u32,
        wrapped: &[u8; 60],
        input: &[u8; 16],
        output: &mut [u8; 16],
    ) -> Result<usize, i32>;
}
pub fn staged_encrypt<B: Backend>(
    backend: &mut B,
    attr: ImportAttributes,
    wrapped: &[u8; 60],
    input: &[u8; 16],
    output: &mut [u8; 16],
) -> Result<usize, i32> {
    output.fill(0);
    if !allows_trial_import(attr, 16) {
        return Err(-133);
    }
    let mut k = Zeroizing::new([0u8; 60]);
    let mut i = Zeroizing::new([0u8; 16]);
    let mut o = Zeroizing::new([0u8; 16]);
    k.copy_from_slice(wrapped);
    i.copy_from_slice(input);
    match backend.encrypt(attr.key_id, attr.usage, &k, &i, &mut o) {
        Ok(16) => {
            output.copy_from_slice(&o[..]);
            Ok(16)
        }
        Ok(_) => Err(-147),
        Err(e) => Err(e),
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
    fn encrypt(
        &mut self,
        id: u32,
        usage: u32,
        wrapped: &[u8; 60],
        input: &[u8; 16],
        output: &mut [u8; 16],
    ) -> Result<usize, i32> {
        unsafe extern "C" {
            fn manekey_mg24_tz_bond_opaque_ecb_candidate(
                id: u32,
                usage: u32,
                wrapped: *const u8,
                wrapped_len: usize,
                input: *const u8,
                input_len: usize,
                output: *mut u8,
                output_len: usize,
                actual: *mut usize,
            ) -> i32;
        }
        let mut actual = 0usize;
        let status = unsafe {
            manekey_mg24_tz_bond_opaque_ecb_candidate(
                id,
                usage,
                wrapped.as_ptr(),
                wrapped.len(),
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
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
    let word = |i: usize| unsafe { core::ptr::read_volatile(p.add(i)) };
    let call = WireCall {
        key_id: word(0),
        usage: word(1),
        wrapped: word(2),
        input: word(3),
        output: word(4),
        actual: word(5),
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
        || !unsafe { validate_nonsecure_readable(range, call.wrapped, 60) }
        || !unsafe { validate_nonsecure_readable(range, call.input, 16) }
        || !unsafe { validate_nonsecure_read_write(range, call.output, 16) }
        || !unsafe { validate_nonsecure_read_write(range, call.actual, 4) }
    {
        return -133;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR",out(reg) exception,options(nomem,nostack)) };
    if exception != 0 {
        return -146;
    }
    unsafe { core::ptr::write_volatile(call.actual as *mut u32, 0) };
    for i in 0..16 {
        unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), 0) };
    }
    let mut key = Zeroizing::new([0u8; 60]);
    let mut input = Zeroizing::new([0u8; 16]);
    let mut output = Zeroizing::new([0u8; 16]);
    for i in 0..60 {
        key[i] = unsafe { core::ptr::read_volatile((call.wrapped as *const u8).add(i)) };
    }
    for i in 0..16 {
        input[i] = unsafe { core::ptr::read_volatile((call.input as *const u8).add(i)) };
    }
    match staged_encrypt(&mut SecureHse, attr, &key, &input, &mut output) {
        Ok(n) => {
            for i in 0..n {
                unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), output[i]) };
            }
            unsafe { core::ptr::write_volatile(call.actual as *mut u32, n as u32) };
            0
        }
        Err(e) => e,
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
