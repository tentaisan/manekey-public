



pub const MAX_TRANSFER: u32 = 256;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireCall {
    pub operation: u32,
    pub uid_low: u32,
    pub uid_high: u32,
    pub offset: u32,
    pub address: u32,
    pub length: u32,
    pub result_address: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Set,
    Get,
    Size,
    Remove,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub operation: Operation,
    pub uid: u64,
    pub offset: u32,
    pub address: u32,
    pub length: u32,
    pub result_address: u32,
}

fn bounded(start: u32, size: u32, lo: u32, hi: u32) -> Option<(u32, u32)> {
    let end = start.checked_add(size)?;
    (start >= lo && end <= hi && lo < hi).then_some((start, end))
}
fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 < b.1 && b.0 < a.1
}



pub fn validate(call: WireCall, descriptor: u32, ns_start: u32, ns_end: u32) -> Option<Request> {
    let operation = match call.operation {
        0 => Operation::Set,
        1 => Operation::Get,
        2 => Operation::Size,
        3 => Operation::Remove,
        _ => return None,
    };
    let uid = (u64::from(call.uid_high) << 32) | u64::from(call.uid_low);
    if uid == 0 || call.flags != 0 || call.length > MAX_TRANSFER || descriptor & 3 != 0 {
        return None;
    }
    let desc = bounded(
        descriptor,
        core::mem::size_of::<WireCall>() as u32,
        ns_start,
        ns_end,
    )?;
    let data = match operation {
        Operation::Set | Operation::Get if call.length != 0 => {
            let range = bounded(call.address, call.length, ns_start, ns_end)?;
            if overlaps(desc, range) {
                return None;
            }
            Some(range)
        }
        Operation::Set | Operation::Get => None,
        Operation::Size | Operation::Remove if call.address == 0 && call.length == 0 => None,
        _ => return None,
    };
    if call.offset.checked_add(call.length).is_none() {
        return None;
    }
    if !matches!(operation, Operation::Get) && call.offset != 0 {
        return None;
    }
    if matches!(operation, Operation::Size) {
        if call.result_address & 3 != 0 {
            return None;
        }
        let result = bounded(call.result_address, 4, ns_start, ns_end)?;
        if overlaps(desc, result) || data.is_some_and(|x| overlaps(x, result)) {
            return None;
        }
    } else if call.result_address != 0 {
        return None;
    }
    Some(Request {
        operation,
        uid,
        offset: call.offset,
        address: call.address,
        length: call.length,
        result_address: call.result_address,
    })
}

























































































pub fn allowed_trial_uid(uid: u64) -> bool {
    matches!(uid, 0x40037 | 0x48000 | 0x48003 | 0x48006)
}





pub fn allowed_trial_request(uid: u64, operation: Operation) -> bool {
    allowed_trial_uid(uid)
        || (uid == 0x48005 && matches!(operation, Operation::Get | Operation::Size))
}




pub trait SecureStore {
    type Error;
    fn set(&mut self, uid: u64, value: &[u8]) -> Result<(), Self::Error>;
    fn get(&mut self, uid: u64, offset: u32, out: &mut [u8]) -> Result<(), Self::Error>;
    fn size(&mut self, uid: u64) -> Result<u32, Self::Error>;
    fn remove(&mut self, uid: u64) -> Result<(), Self::Error>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum ExecutionError<E> {
    Denied,
    InvalidBuffer,
    Storage(E),
}




pub fn execute<S: SecureStore>(
    store: &mut S,
    request: Request,
    input: &[u8],
    output: &mut [u8],
) -> Result<Option<u32>, ExecutionError<S::Error>> {
    if matches!(request.operation, Operation::Get) {
        output.fill(0);
    }
    if !allowed_trial_request(request.uid, request.operation) {
        return Err(ExecutionError::Denied);
    }
    if request.length > MAX_TRANSFER
        || request.offset.checked_add(request.length).is_none()
        || (!matches!(request.operation, Operation::Get) && request.offset != 0)
        || (matches!(request.operation, Operation::Size | Operation::Remove) && request.length != 0)
    {
        return Err(ExecutionError::InvalidBuffer);
    }
    let length = request.length as usize;
    match request.operation {
        Operation::Set => {
            if input.len() != length || !output.is_empty() {
                return Err(ExecutionError::InvalidBuffer);
            }
            store
                .set(request.uid, input)
                .map_err(ExecutionError::Storage)?;
            Ok(None)
        }
        Operation::Get => {
            if !input.is_empty() || output.len() != length {
                output.fill(0);
                return Err(ExecutionError::InvalidBuffer);
            }
            output.fill(0);
            if let Err(error) = store.get(request.uid, request.offset, output) {
                output.fill(0);
                return Err(ExecutionError::Storage(error));
            }
            Ok(None)
        }
        Operation::Size => {
            if !input.is_empty() || !output.is_empty() {
                return Err(ExecutionError::InvalidBuffer);
            }
            store
                .size(request.uid)
                .map(Some)
                .map_err(ExecutionError::Storage)
        }
        Operation::Remove => {
            if !input.is_empty() || !output.is_empty() {
                return Err(ExecutionError::InvalidBuffer);
            }
            store.remove(request.uid).map_err(ExecutionError::Storage)?;
            Ok(None)
        }
    }
}



























































































































impl<B: manekey::application::ObjectBackend, const S: usize, const N: usize> SecureStore
    for manekey::application::uid_storage::UidStorage<B, S, N>
{
    type Error = manekey::application::uid_storage::Error;

    fn set(&mut self, uid: u64, value: &[u8]) -> Result<(), Self::Error> {
        self.set(uid, value, 0)
    }
    fn get(&mut self, uid: u64, offset: u32, out: &mut [u8]) -> Result<(), Self::Error> {
        self.get(uid, offset as usize, out)
    }
    fn size(&mut self, uid: u64) -> Result<u32, Self::Error> {
        u32::try_from(self.size(uid)?)
            .map_err(|_| manekey::application::ObjectError::Corrupt.into())
    }
    fn remove(&mut self, uid: u64) -> Result<(), Self::Error> {
        self.remove(uid)
    }
}



pub struct Staging {
    bytes: [u8; MAX_TRANSFER as usize],
}
impl Staging {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_TRANSFER as usize],
        }
    }
    fn clear(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}
impl Default for Staging {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        self.clear();
    }
}



pub fn staged_execute<S: SecureStore>(
    store: &mut S,
    staging: &mut Staging,
    request: Request,
    input: &[u8],
    output: &mut [u8],
) -> Result<Option<u32>, ExecutionError<S::Error>> {
    staging.clear();
    output.fill(0);
    let n = request.length as usize;
    let result = if n > staging.bytes.len() {
        Err(ExecutionError::InvalidBuffer)
    } else {
        match request.operation {
            Operation::Set if input.len() == n && output.is_empty() => {
                staging.bytes[..n].copy_from_slice(input);
                execute(store, request, &staging.bytes[..n], &mut [])
            }
            Operation::Get if input.is_empty() && output.len() == n => {
                let result = execute(store, request, &[], &mut staging.bytes[..n]);
                if result.is_ok() {
                    output.copy_from_slice(&staging.bytes[..n]);
                }
                result
            }
            Operation::Size | Operation::Remove if input.is_empty() && output.is_empty() => {
                execute(store, request, &[], &mut [])
            }
            _ => Err(ExecutionError::InvalidBuffer),
        }
    };
    staging.clear();
    result
}

















































#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn serve_candidate<
    B: manekey::application::ObjectBackend,
    const S: usize,
    const N: usize,
>(
    store: &mut manekey::application::uid_storage::UidStorage<B, S, N>,
    staging: &mut Staging,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> i32 {
    use manekey::boundary::arm_trustzone::{
        validate_nonsecure_read_write, validate_nonsecure_readable,
    };
    staging.clear();
    let mut run = || -> Result<(), i32> {
        if descriptor & 3 != 0
            || !unsafe {
                validate_nonsecure_readable(range, descriptor, core::mem::size_of::<WireCall>())
            }
        {
            return Err(-133);
        }
        let p = descriptor as *const u32;
        let word = |i: usize| unsafe { core::ptr::read_volatile(p.add(i)) };
        let wire = WireCall {
            operation: word(0),
            uid_low: word(1),
            uid_high: word(2),
            offset: word(3),
            address: word(4),
            length: word(5),
            result_address: word(6),
            flags: word(7),
        };
        let request = validate(wire, descriptor, range.start, range.end).ok_or(-133)?;
        if !allowed_trial_request(request.uid, request.operation) {
            return Err(-133);
        }
        let n = request.length as usize;
        if n != 0 {
            let valid = match request.operation {
                Operation::Set => unsafe { validate_nonsecure_readable(range, request.address, n) },
                Operation::Get => unsafe {
                    validate_nonsecure_read_write(range, request.address, n)
                },
                _ => false,
            };
            if !valid {
                return Err(-133);
            }
        }
        if matches!(request.operation, Operation::Size)
            && !unsafe { validate_nonsecure_read_write(range, request.result_address, 4) }
        {
            return Err(-133);
        }
        if matches!(request.operation, Operation::Set) {
            for i in 0..n {
                staging.bytes[i] =
                    unsafe { core::ptr::read_volatile((request.address as *const u8).add(i)) };
            }
        }
        if matches!(request.operation, Operation::Get) {
            for i in 0..n {
                unsafe { core::ptr::write_volatile((request.address as *mut u8).add(i), 0) };
            }
        }
        if matches!(request.operation, Operation::Size) {
            unsafe { core::ptr::write_volatile(request.result_address as *mut u32, 0) };
        }
        let result = match request.operation {
            Operation::Set => execute(store, request, &staging.bytes[..n], &mut []),
            Operation::Get => execute(store, request, &[], &mut staging.bytes[..n]),
            Operation::Size | Operation::Remove => execute(store, request, &[], &mut []),
        };
        match result {
            Ok(value) => {
                if matches!(request.operation, Operation::Get) {
                    for i in 0..n {
                        unsafe {
                            core::ptr::write_volatile(
                                (request.address as *mut u8).add(i),
                                staging.bytes[i],
                            )
                        };
                    }
                }
                if let Some(value) = value {
                    unsafe { core::ptr::write_volatile(request.result_address as *mut u32, value) };
                }
                Ok(())
            }
            Err(ExecutionError::Denied) => Err(-133),
            Err(ExecutionError::InvalidBuffer) => Err(-135),
            Err(ExecutionError::Storage(error)) => Err(match error {
                manekey::application::uid_storage::Error::InvalidArgument => -135,
                manekey::application::uid_storage::Error::UnsupportedFlags => -134,
                manekey::application::uid_storage::Error::Storage(error) => match error {
                    manekey::application::ObjectError::Missing => -140,
                    manekey::application::ObjectError::Denied => -133,
                    manekey::application::ObjectError::Full => -142,
                    manekey::application::ObjectError::BufferTooSmall => -138,
                    manekey::application::ObjectError::Corrupt => -152,
                    manekey::application::ObjectError::Unsupported => -134,
                    manekey::application::ObjectError::Io
                    | manekey::application::ObjectError::Expired => -146,
                },
            }),
        }
    };
    let status = run().err().unwrap_or(0);
    staging.clear();
    status
}



#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub struct BoundGateway<'a, B, const S: usize, const N: usize> {
    pub binding: &'a crate::its_ffi::Binding<'a, B, S, N>,
    pub staging: Staging,
    pub range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
}







#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe extern "C" fn bound_gateway_entry<
    B: manekey::application::ObjectBackend,
    const S: usize,
    const N: usize,
>(
    owner: *const core::ffi::c_void,
    descriptor: u32,
) -> i32 {
    let Some(owner) = (unsafe {
        owner
            .cast_mut()
            .cast::<BoundGateway<'_, B, S, N>>()
            .as_mut()
    }) else {
        return -133;
    };
    match owner.binding.with_storage(|store| {
        Ok(unsafe { serve_candidate(store, &mut owner.staging, descriptor, owner.range) })
    }) {
        Ok(status) => status,
        Err(_) => {
            owner.staging.clear();
            -146
        }
    }
}
