

use zeroize::Zeroizing;


pub trait IrkStore {
    type Error;
    fn load(&mut self, wrapped: &mut [u8; 60]) -> Result<bool, Self::Error>;
    fn save(&mut self, wrapped: &[u8; 60]) -> Result<(), Self::Error>;
}
pub trait IrkHse {
    type Error;
    fn generate(&mut self, wrapped: &mut [u8; 60]) -> Result<(), Self::Error>;
    fn export(&mut self, wrapped: &[u8; 60], plain: &mut [u8; 16]) -> Result<(), Self::Error>;
}



pub const PRIVATE_IRK_UID: u64 = 0x4d47_4952_4b00_0001;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireCall {

    pub operation: u32,
    pub input: u32,
    pub output: u32,
    pub actual: u32,
}


pub fn valid_wire(call: WireCall, descriptor: u32, lo: u32, hi: u32) -> bool {
    fn span(start: u32, size: u32, lo: u32, hi: u32) -> Option<(u32, u32)> {
        let end = start.checked_add(size)?;
        (lo < hi && start >= lo && end <= hi).then_some((start, end))
    }
    if descriptor & 3 != 0 || call.actual & 3 != 0 {
        return false;
    }
    let Some(d) = span(descriptor, 16, lo, hi) else {
        return false;
    };
    if call.operation == 2 {
        return call.input == 0 && call.output == 0 && call.actual == 0;
    }
    let Some(a) = span(call.actual, 4, lo, hi) else {
        return false;
    };
    let (input, outlen) = match call.operation {
        0 if call.input == 0 => (None, 60),
        1 => (span(call.input, 60, lo, hi), 16),
        _ => return false,
    };
    if call.operation == 1 && input.is_none() {
        return false;
    }
    let Some(o) = span(call.output, outlen, lo, hi) else {
        return false;
    };
    let ranges = [Some(d), Some(a), Some(o), input];
    for i in 0..ranges.len() {
        for j in i + 1..ranges.len() {
            if let (Some(x), Some(y)) = (ranges[i], ranges[j]) {
                if x.0 < y.1 && y.0 < x.1 {
                    return false;
                }
            }
        }
    }
    true
}




pub struct DedicatedStore<'a, B, const S: usize, const N: usize>(
    &'a mut manekey::application::uid_storage::UidStorage<B, S, N>,
);
impl<'a, B, const S: usize, const N: usize> DedicatedStore<'a, B, S, N> {




    pub unsafe fn new(
        store: &'a mut manekey::application::uid_storage::UidStorage<B, S, N>,
    ) -> Self {
        Self(store)
    }
}
impl<B: manekey::application::ObjectBackend, const S: usize, const N: usize> IrkStore
    for DedicatedStore<'_, B, S, N>
{
    type Error = manekey::application::uid_storage::Error;
    fn load(&mut self, wrapped: &mut [u8; 60]) -> Result<bool, Self::Error> {
        use manekey::application::{ObjectError, uid_storage::Error};
        wrapped.fill(0);
        match self.0.size(PRIVATE_IRK_UID) {
            Err(Error::Storage(ObjectError::Missing)) => Ok(false),
            Ok(60) => {
                self.0.get(PRIVATE_IRK_UID, 0, wrapped)?;
                Ok(true)
            }
            Ok(_) => Err(Error::Storage(ObjectError::Corrupt)),
            Err(e) => Err(e),
        }
    }
    fn save(&mut self, wrapped: &[u8; 60]) -> Result<(), Self::Error> {
        self.0.set(PRIVATE_IRK_UID, wrapped, 0)
    }
}



#[cfg(target_arch = "arm")]
pub struct SecureHseCandidate(());
#[cfg(target_arch = "arm")]
impl SecureHseCandidate {



    pub unsafe fn new() -> Self {
        Self(())
    }
}
#[cfg(target_arch = "arm")]
unsafe extern "C" {
    fn manekey_mg24_tz_irk_generate_candidate(
        id: u32,
        out: *mut u8,
        len: usize,
        actual: *mut usize,
    ) -> i32;
    fn manekey_mg24_tz_irk_export_candidate(
        id: u32,
        input: *const u8,
        len: usize,
        out: *mut u8,
        cap: usize,
        actual: *mut usize,
    ) -> i32;
}
#[cfg(target_arch = "arm")]
impl IrkHse for SecureHseCandidate {
    type Error = i32;
    fn generate(&mut self, wrapped: &mut [u8; 60]) -> Result<(), i32> {
        let mut actual = 0;
        let status = unsafe {
            manekey_mg24_tz_irk_generate_candidate(
                0x40037,
                wrapped.as_mut_ptr(),
                wrapped.len(),
                &mut actual,
            )
        };
        if status == 0 && actual == 60 {
            Ok(())
        } else {
            wrapped.fill(0);
            Err(if status == 0 { -147 } else { status })
        }
    }
    fn export(&mut self, wrapped: &[u8; 60], plain: &mut [u8; 16]) -> Result<(), i32> {
        let mut actual = 0;
        let status = unsafe {
            manekey_mg24_tz_irk_export_candidate(
                0x40037,
                wrapped.as_ptr(),
                wrapped.len(),
                plain.as_mut_ptr(),
                plain.len(),
                &mut actual,
            )
        };
        if status == 0 && actual == 16 {
            Ok(())
        } else {
            plain.fill(0);
            Err(if status == 0 { -147 } else { status })
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error<S, H> {
    Storage(S),
    Hse(H),
}




pub fn export_local<S: IrkStore, H: IrkHse>(
    store: &mut S,
    hse: &mut H,
    output: &mut [u8; 16],
) -> Result<(), Error<S::Error, H::Error>> {
    output.fill(0);
    let mut wrapped = Zeroizing::new([0u8; 60]);
    if !store.load(&mut wrapped).map_err(Error::Storage)? {
        hse.generate(&mut wrapped).map_err(Error::Hse)?;
        store.save(&wrapped).map_err(Error::Storage)?;
    }
    let mut plain = Zeroizing::new([0u8; 16]);
    hse.export(&wrapped, &mut plain).map_err(Error::Hse)?;
    output.copy_from_slice(&plain[..]);
    Ok(())
}




pub fn prepare_local<S: IrkStore, H: IrkHse>(
    store: &mut S,
    hse: &mut H,
    output: &mut [u8; 60],
) -> Result<(), Error<S::Error, H::Error>> {
    output.fill(0);
    let mut wrapped = Zeroizing::new([0u8; 60]);
    if !store.load(&mut wrapped).map_err(Error::Storage)? {
        hse.generate(&mut wrapped).map_err(Error::Hse)?;
        store.save(&wrapped).map_err(Error::Storage)?;
    }
    output.copy_from_slice(&wrapped[..]);
    Ok(())
}




pub fn export_matching<S: IrkStore, H: IrkHse>(
    store: &mut S,
    hse: &mut H,
    presented: &[u8; 60],
    output: &mut [u8; 16],
) -> Result<bool, Error<S::Error, H::Error>> {
    output.fill(0);
    let mut wrapped = Zeroizing::new([0u8; 60]);
    if !store.load(&mut wrapped).map_err(Error::Storage)? {
        return Ok(false);
    }
    let mut difference = 0u8;
    for i in 0..60 {
        difference |= wrapped[i] ^ presented[i];
    }
    if difference != 0 {
        return Ok(false);
    }
    let mut plain = Zeroizing::new([0u8; 16]);
    hse.export(&wrapped, &mut plain).map_err(Error::Hse)?;
    output.copy_from_slice(&plain[..]);
    Ok(true)
}








pub unsafe fn export_bound<
    B: manekey::application::ObjectBackend,
    H: IrkHse,
    const S: usize,
    const N: usize,
>(
    binding: &crate::its_ffi::Binding<'_, B, S, N>,
    hse: &mut H,
    output: &mut [u8; 16],
) -> Result<(), Error<manekey::application::uid_storage::Error, H::Error>> {
    output.fill(0);
    binding
        .with_storage(|store| {
            let mut irk = unsafe { DedicatedStore::new(store) };
            Ok(export_local(&mut irk, hse, output))
        })
        .map_err(Error::Storage)?
}









#[cfg(all(target_arch = "arm", target_os = "none"))]
pub unsafe fn serve_candidate<
    B: manekey::application::ObjectBackend,
    const S: usize,
    const N: usize,
>(
    binding: &crate::its_ffi::Binding<'_, B, S, N>,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> i32 {
    use manekey::boundary::arm_trustzone::{
        validate_nonsecure_read_write, validate_nonsecure_readable,
    };
    if descriptor & 3 != 0 || !unsafe { validate_nonsecure_readable(range, descriptor, 16) } {
        return -133;
    }
    let p = descriptor as *const u32;
    let call = WireCall {
        operation: unsafe { core::ptr::read_volatile(p) },
        input: unsafe { core::ptr::read_volatile(p.add(1)) },
        output: unsafe { core::ptr::read_volatile(p.add(2)) },
        actual: unsafe { core::ptr::read_volatile(p.add(3)) },
    };
    if !valid_wire(call, descriptor, range.start, range.end) {
        return -133;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if exception != 0 {
        return -146;
    }
    if call.operation == 2 {
        unsafe extern "C" {
            fn manekey_mg24_tz_irk_init_candidate() -> i32;
        }
        return unsafe { manekey_mg24_tz_irk_init_candidate() };
    }
    if !unsafe { validate_nonsecure_read_write(range, call.actual, 4) }
        || !unsafe {
            validate_nonsecure_read_write(
                range,
                call.output,
                if call.operation == 0 { 60 } else { 16 },
            )
        }
        || (call.operation == 1 && !unsafe { validate_nonsecure_readable(range, call.input, 60) })
    {
        return -133;
    }
    let output_len = if call.operation == 0 { 60 } else { 16 };
    unsafe { core::ptr::write_volatile(call.actual as *mut u32, 0) };
    for i in 0..output_len {
        unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), 0) };
    }
    let mut presented = Zeroizing::new([0u8; 60]);
    if call.operation == 1 {
        for i in 0..60 {
            presented[i] = unsafe { core::ptr::read_volatile((call.input as *const u8).add(i)) };
        }
    }
    let mut result = Zeroizing::new([0u8; 60]);
    let mut hse = unsafe { SecureHseCandidate::new() };
    let operation = binding.with_storage(|store| {
        let mut owner = unsafe { DedicatedStore::new(store) };
        if call.operation == 0 {
            Ok(prepare_local(&mut owner, &mut hse, &mut result).map(|()| 60))
        } else {
            let mut plain = Zeroizing::new([0u8; 16]);
            let status = export_matching(&mut owner, &mut hse, &presented, &mut plain);
            if matches!(status, Ok(true)) {
                result[..16].copy_from_slice(&plain[..]);
            }
            Ok(status.and_then(|ok| if ok { Ok(16) } else { Err(Error::Hse(-133)) }))
        }
    });
    match operation {
        Ok(Ok(n)) => {
            for i in 0..n {
                unsafe { core::ptr::write_volatile((call.output as *mut u8).add(i), result[i]) };
            }
            unsafe { core::ptr::write_volatile(call.actual as *mut u32, n as u32) };
            0
        }
        Ok(Err(Error::Hse(e))) => e,
        _ => -146,
    }
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
pub struct Gateway<'a, B, const S: usize, const N: usize> {
    pub binding: &'a crate::its_ffi::Binding<'a, B, S, N>,
    pub range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
}




#[cfg(all(target_arch = "arm", target_os = "none"))]
pub unsafe extern "C" fn gateway_entry<
    B: manekey::application::ObjectBackend,
    const S: usize,
    const N: usize,
>(
    context: *const core::ffi::c_void,
    descriptor: u32,
) -> i32 {
    let Some(gateway) = (unsafe { context.cast::<Gateway<'_, B, S, N>>().as_ref() }) else {
        return -133;
    };
    unsafe { serve_candidate(gateway.binding, descriptor, gateway.range) }
}
