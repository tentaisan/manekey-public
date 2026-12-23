


pub const MAX_TRANSFER: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Read,
    Write,
    Size,
    Remove,
    Enumerate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub operation: Operation,
    pub key: u32,
    pub max_key: u32,
    pub address: u32,

    pub length: u32,
}



#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireRequest {
    pub operation: u32,
    pub key: u32,
    pub max_key: u32,
    pub address: u32,
    pub length: u32,
}



#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireCall {
    pub request: WireRequest,
    pub result_address: u32,
}



pub fn valid_result_slot(call: WireCall, descriptor: u32, ns_start: u32, ns_end: u32) -> bool {
    let Some(request) = decode_wire(call.request, ns_start, ns_end) else {
        return false;
    };
    let Some(desc_end) = descriptor.checked_add(core::mem::size_of::<WireCall>() as u32) else {
        return false;
    };
    if descriptor & 3 != 0 || descriptor < ns_start || desc_end > ns_end {
        return false;
    }
    let bytes = match request.operation {
        Operation::Read | Operation::Write => request.length,
        Operation::Enumerate => match request.length.checked_mul(4) {
            Some(n) => n,
            None => return false,
        },
        Operation::Size | Operation::Remove => 0,
    };
    let Some(payload_end) = request.address.checked_add(bytes) else {
        return false;
    };
    if bytes != 0 && request.address < desc_end && descriptor < payload_end {
        return false;
    }
    if call.result_address == 0 {
        return !matches!(request.operation, Operation::Size | Operation::Enumerate);
    }
    let Some(result_end) = call.result_address.checked_add(4) else {
        return false;
    };
    if call.result_address & 3 != 0 || call.result_address < ns_start || result_end > ns_end {
        return false;
    }
    if call.result_address < desc_end && descriptor < result_end {
        return false;
    }
    if bytes != 0 && call.result_address < payload_end && request.address < result_end {
        return false;
    }
    true
}



#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireResult {
    pub status: u32,
    pub value: u32,
}



pub fn wire_result(
    operation: Operation,
    result: Result<usize, manekey::application::ObjectError>,
) -> WireResult {
    use manekey::application::ObjectError;
    match result {
        Ok(value) => match u32::try_from(value) {
            Ok(value) => WireResult { status: 0, value },
            Err(_) => WireResult {
                status: 3,
                value: 0,
            },
        },
        Err(error) => WireResult {
            status: match error {
                ObjectError::Missing => 1,
                ObjectError::Denied => 2,
                ObjectError::BufferTooSmall if operation == Operation::Read => 4,
                _ => 3,
            },
            value: 0,
        },
    }
}

pub fn decode_wire(wire: WireRequest, ns_start: u32, ns_end: u32) -> Option<Request> {
    let operation = match wire.operation {
        0 => Operation::Read,
        1 => Operation::Write,
        2 => Operation::Size,
        3 => Operation::Remove,
        4 => Operation::Enumerate,
        _ => return None,
    };
    let request = Request {
        operation,
        key: wire.key,
        max_key: wire.max_key,
        address: wire.address,
        length: wire.length,
    };
    valid_shape(request, ns_start, ns_end).then_some(request)
}



pub fn descriptor_disjoint(descriptor: u32, request: Request) -> bool {
    let bytes = match request.operation {
        Operation::Read | Operation::Write => request.length,
        Operation::Enumerate => match request.length.checked_mul(4) {
            Some(bytes) => bytes,
            None => return false,
        },
        Operation::Size | Operation::Remove => 0,
    };
    let Some(desc_end) = descriptor.checked_add(core::mem::size_of::<WireRequest>() as u32) else {
        return false;
    };
    if bytes == 0 {
        return true;
    }
    let Some(data_end) = request.address.checked_add(bytes) else {
        return false;
    };
    data_end <= descriptor || desc_end <= request.address
}







#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn read_wire_candidate(
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> Option<Request> {
    use manekey::boundary::arm_trustzone::{
        validate_nonsecure_read_write, validate_nonsecure_readable,
    };
    if descriptor & 3 != 0
        || !unsafe {
            validate_nonsecure_readable(range, descriptor, core::mem::size_of::<WireRequest>())
        }
    {
        return None;
    }
    let source = descriptor as *const u32;
    let wire = WireRequest {
        operation: unsafe { core::ptr::read_volatile(source) },
        key: unsafe { core::ptr::read_volatile(source.add(1)) },
        max_key: unsafe { core::ptr::read_volatile(source.add(2)) },
        address: unsafe { core::ptr::read_volatile(source.add(3)) },
        length: unsafe { core::ptr::read_volatile(source.add(4)) },
    };
    let request = decode_wire(wire, range.start, range.end)?;
    if !descriptor_disjoint(descriptor, request) {
        return None;
    }
    let bytes = match request.operation {
        Operation::Read | Operation::Write => request.length,
        Operation::Enumerate => request.length.checked_mul(4)?,
        Operation::Size | Operation::Remove => 0,
    };
    if bytes != 0 {
        let allowed = match request.operation {
            Operation::Write => unsafe {
                validate_nonsecure_readable(range, request.address, bytes as usize)
            },
            Operation::Read | Operation::Enumerate => unsafe {
                validate_nonsecure_read_write(range, request.address, bytes as usize)
            },
            _ => false,
        };
        if !allowed {
            return None;
        }
    }
    Some(request)
}






#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn read_call_candidate(
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> Option<(Request, u32)> {
    use manekey::boundary::arm_trustzone::{
        validate_nonsecure_read_write, validate_nonsecure_readable,
    };
    if descriptor & 3 != 0
        || !unsafe {
            validate_nonsecure_readable(range, descriptor, core::mem::size_of::<WireCall>())
        }
    {
        return None;
    }
    let request = unsafe { read_wire_candidate(descriptor, range) }?;
    let result_address = unsafe { core::ptr::read_volatile((descriptor as *const u32).add(5)) };
    let operation = match request.operation {
        Operation::Read => 0,
        Operation::Write => 1,
        Operation::Size => 2,
        Operation::Remove => 3,
        Operation::Enumerate => 4,
    };
    let call = WireCall {
        request: WireRequest {
            operation,
            key: request.key,
            max_key: request.max_key,
            address: request.address,
            length: request.length,
        },
        result_address,
    };
    if !valid_result_slot(call, descriptor, range.start, range.end) {
        return None;
    }
    if result_address != 0 && !unsafe { validate_nonsecure_read_write(range, result_address, 4) } {
        return None;
    }
    Some((request, result_address))
}




pub fn valid_shape(request: Request, ns_start: u32, ns_end: u32) -> bool {
    if ns_start >= ns_end {
        return false;
    }
    let bytes = match request.operation {
        Operation::Read | Operation::Write => {
            if request.key & 0xffff_0000 != 0x0004_0000 || request.max_key != 0 {
                return false;
            }
            request.length
        }
        Operation::Size | Operation::Remove => {
            return request.key & 0xffff_0000 == 0x0004_0000
                && request.max_key == 0
                && request.address == 0
                && request.length == 0;
        }
        Operation::Enumerate => {
            if request.key > request.max_key || (request.length != 0 && request.address & 3 != 0) {
                return false;
            }
            match request.length.checked_mul(4) {
                Some(bytes) => bytes,
                None => return false,
            }
        }
    };
    if bytes > MAX_TRANSFER {
        return false;
    }
    if bytes == 0 {
        return request.address == 0;
    }
    match request.address.checked_add(bytes) {
        Some(end) => request.address >= ns_start && end <= ns_end,
        None => false,
    }
}




pub fn dispatch<B: manekey::application::ObjectBackend + manekey::application::ObjectInventory>(
    keys: &mut crate::pskey::Keys<B>,
    request: Request,
    ns_start: u32,
    ns_end: u32,
    input: &[u8],
    output: &mut [u8],
    entries: &mut [u32],
) -> Result<usize, manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    output.fill(0);
    entries.fill(0);
    if !valid_shape(request, ns_start, ns_end) {
        return Err(ObjectError::Denied);
    }
    match request.operation {
        Operation::Read
            if input.is_empty()
                && entries.is_empty()
                && output.len() == request.length as usize =>
        {
            match keys.read(request.key, output) {
                Ok(n) if n == output.len() => Ok(n),
                Ok(_) => {
                    output.fill(0);
                    Err(ObjectError::BufferTooSmall)
                }
                Err(error) => {
                    output.fill(0);
                    Err(error)
                }
            }
        }
        Operation::Write
            if output.is_empty()
                && entries.is_empty()
                && input.len() == request.length as usize =>
        {
            keys.write(request.key, input)?;
            Ok(0)
        }
        Operation::Size if input.is_empty() && output.is_empty() && entries.is_empty() => {
            keys.size(request.key)
        }
        Operation::Remove if input.is_empty() && output.is_empty() && entries.is_empty() => {
            keys.remove(request.key)?;
            Ok(0)
        }
        Operation::Enumerate
            if input.is_empty()
                && output.is_empty()
                && entries.len() == request.length as usize =>
        {
            match keys.enumerate(request.key, request.max_key, entries) {
                Ok(n) => Ok(n),
                Err(error) => {
                    entries.fill(0);
                    Err(error)
                }
            }
        }
        _ => Err(ObjectError::Denied),
    }
}



pub struct Staging {
    bytes: [u8; MAX_TRANSFER as usize],
    entries: [u32; MAX_TRANSFER as usize / 4],
}
impl Staging {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_TRANSFER as usize],
            entries: [0; MAX_TRANSFER as usize / 4],
        }
    }
    fn clear(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
        self.entries.zeroize();
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        self.clear();
    }
}



pub struct EnumerationGate {
    failed: bool,
}
impl EnumerationGate {
    pub const fn new() -> Self {
        Self { failed: false }
    }
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn call<B: manekey::application::ObjectBackend + manekey::application::ObjectInventory>(
        &mut self,
        keys: &mut crate::pskey::Keys<B>,
        staging: &mut Staging,
        request: Request,
        ns_start: u32,
        ns_end: u32,
        input: &[u8],
        output: &mut [u8],
        entries: &mut [u32],
    ) -> Result<usize, manekey::application::ObjectError> {
        if self.failed {
            staging.clear();
            output.fill(0);
            entries.fill(0);
            return Err(manekey::application::ObjectError::Denied);
        }
        let result = staged_dispatch(
            keys, staging, request, ns_start, ns_end, input, output, entries,
        );
        if request.operation == Operation::Enumerate && result.is_err() {
            self.failed = true;
        }
        result
    }
}



pub fn staged_dispatch<
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    keys: &mut crate::pskey::Keys<B>,
    staging: &mut Staging,
    request: Request,
    ns_start: u32,
    ns_end: u32,
    input: &[u8],
    output: &mut [u8],
    entries: &mut [u32],
) -> Result<usize, manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    staging.clear();
    output.fill(0);
    entries.fill(0);
    if !valid_shape(request, ns_start, ns_end) {
        return Err(ObjectError::Denied);
    }
    let n = request.length as usize;
    let result = match request.operation {
        Operation::Write if input.len() == n && output.is_empty() && entries.is_empty() => {
            staging.bytes[..n].copy_from_slice(input);
            dispatch(
                keys,
                request,
                ns_start,
                ns_end,
                &staging.bytes[..n],
                &mut [],
                &mut [],
            )
        }
        Operation::Read if input.is_empty() && output.len() == n && entries.is_empty() => {
            let result = dispatch(
                keys,
                request,
                ns_start,
                ns_end,
                &[],
                &mut staging.bytes[..n],
                &mut [],
            );
            match result {
                Ok(count) if count <= n => {
                    output.copy_from_slice(&staging.bytes[..n]);
                    Ok(count)
                }
                Ok(_) => Err(ObjectError::Io),
                Err(error) => Err(error),
            }
        }
        Operation::Enumerate if input.is_empty() && output.is_empty() && entries.len() == n => {
            let result = dispatch(
                keys,
                request,
                ns_start,
                ns_end,
                &[],
                &mut [],
                &mut staging.entries[..n],
            );
            match result {
                Ok(count) if n == 0 || count <= n => {
                    entries.copy_from_slice(&staging.entries[..n]);
                    Ok(count)
                }
                Ok(_) => Err(ObjectError::Io),
                Err(error) => Err(error),
            }
        }
        Operation::Size | Operation::Remove
            if input.is_empty() && output.is_empty() && entries.is_empty() =>
        {
            dispatch(keys, request, ns_start, ns_end, &[], &mut [], &mut [])
        }
        _ => Err(ObjectError::Denied),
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
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    keys: &mut crate::pskey::Keys<B>,
    staging: &mut Staging,
    gate: &mut EnumerationGate,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> Result<usize, manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    staging.clear();
    if gate.failed {
        return Err(ObjectError::Denied);
    }
    let Some(request) = (unsafe { read_wire_candidate(descriptor, range) }) else {


        gate.failed = true;
        return Err(ObjectError::Denied);
    };
    unsafe { serve_validated_candidate(keys, staging, gate, request, range) }
}

#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
unsafe fn serve_validated_candidate<
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    keys: &mut crate::pskey::Keys<B>,
    staging: &mut Staging,
    gate: &mut EnumerationGate,
    request: Request,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> Result<usize, manekey::application::ObjectError> {
    use manekey::application::ObjectError;
    staging.clear();
    if gate.failed {
        return Err(ObjectError::Denied);
    }
    let n = request.length as usize;
    let result = match request.operation {
        Operation::Write => {
            for (index, byte) in staging.bytes[..n].iter_mut().enumerate() {
                *byte =
                    unsafe { core::ptr::read_volatile((request.address as *const u8).add(index)) };
            }
            dispatch(
                keys,
                request,
                range.start,
                range.end,
                &staging.bytes[..n],
                &mut [],
                &mut [],
            )
        }
        Operation::Read => {
            for index in 0..n {
                unsafe { core::ptr::write_volatile((request.address as *mut u8).add(index), 0) };
            }
            let result = dispatch(
                keys,
                request,
                range.start,
                range.end,
                &[],
                &mut staging.bytes[..n],
                &mut [],
            );
            match result {
                Ok(count) if count <= n => {
                    for (index, byte) in staging.bytes[..n].iter().enumerate() {
                        unsafe {
                            core::ptr::write_volatile(
                                (request.address as *mut u8).add(index),
                                *byte,
                            )
                        };
                    }
                    Ok(count)
                }
                Ok(_) => Err(ObjectError::Io),
                Err(error) => Err(error),
            }
        }
        Operation::Enumerate => {
            for index in 0..n {
                unsafe { core::ptr::write_volatile((request.address as *mut u32).add(index), 0) };
            }
            let result = dispatch(
                keys,
                request,
                range.start,
                range.end,
                &[],
                &mut [],
                &mut staging.entries[..n],
            );
            match result {
                Ok(count) if n == 0 || count <= n => {
                    for (index, entry) in staging.entries[..count.min(n)].iter().enumerate() {
                        unsafe {
                            core::ptr::write_volatile(
                                (request.address as *mut u32).add(index),
                                *entry,
                            )
                        };
                    }
                    Ok(count)
                }
                Ok(_) => Err(ObjectError::Io),
                Err(error) => Err(error),
            }
        }
        Operation::Size | Operation::Remove => {
            dispatch(keys, request, range.start, range.end, &[], &mut [], &mut [])
        }
    };
    if request.operation == Operation::Enumerate && result.is_err() {
        gate.failed = true;
    }
    staging.clear();
    result
}






#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn serve_call_candidate<
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    keys: &mut crate::pskey::Keys<B>,
    staging: &mut Staging,
    gate: &mut EnumerationGate,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> u32 {
    let Some((request, result_address)) = (unsafe { read_call_candidate(descriptor, range) })
    else {
        gate.failed = true;
        staging.clear();
        return wire_result(
            Operation::Read,
            Err(manekey::application::ObjectError::Denied),
        )
        .status;
    };
    if result_address != 0 {
        unsafe { core::ptr::write_volatile(result_address as *mut u32, 0) };
    }
    let result = unsafe { serve_validated_candidate(keys, staging, gate, request, range) };
    let result = wire_result(request.operation, result);
    if result_address != 0 && result.status == 0 {
        unsafe { core::ptr::write_volatile(result_address as *mut u32, result.value) };
    }
    result.status
}








#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe fn serve_bound_call_candidate<
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    binding: &crate::pskey_ffi::Binding<'_, B>,
    staging: &mut Staging,
    gate: &mut EnumerationGate,
    descriptor: u32,
    range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
) -> u32 {
    match binding.with_keys(|keys| {
        Ok(unsafe { serve_call_candidate(keys, staging, gate, descriptor, range) })
    }) {
        Ok(status) => status,
        Err(_) => {
            staging.clear();
            gate.failed = true;
            wire_result(
                Operation::Read,
                Err(manekey::application::ObjectError::Denied),
            )
            .status
        }
    }
}



#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub struct BoundGateway<'a, B> {
    pub binding: &'a crate::pskey_ffi::Binding<'a, B>,
    pub staging: Staging,
    pub gate: EnumerationGate,
    pub range: manekey::boundary::arm_trustzone::NonsecureMemoryRange,
}








#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "composite-tz-owner-offline"
))]
pub unsafe extern "C" fn bound_gateway_entry<
    B: manekey::application::ObjectBackend + manekey::application::ObjectInventory,
>(
    owner: *const core::ffi::c_void,
    descriptor: u32,
) -> u32 {
    let Some(owner) = (unsafe { owner.cast_mut().cast::<BoundGateway<'_, B>>().as_mut() }) else {
        return 2;
    };
    unsafe {
        serve_bound_call_candidate(
            owner.binding,
            &mut owner.staging,
            &mut owner.gate,
            descriptor,
            owner.range,
        )
    }
}
