
use trusted_boundary::{SharedMemoryRegion, TrustedCallDescriptor, operation, status};
use zeroize::Zeroizing;




pub unsafe fn dispatch_from_shared(
    shared: SharedMemoryRegion,
    pointer: u32,
    exchange: impl FnOnce(&[u8], &mut [u8; 2]) -> bool,
) -> u32 {
    if !crate::security::descriptor_pointer_is_in_shared(shared, pointer) {
        return status::INVALID_DESCRIPTOR;
    }
    let descriptor = unsafe { core::ptr::read_volatile(pointer as *const TrustedCallDescriptor) };
    let validated = match trusted_boundary::validate_trusted_call(shared, pointer, descriptor) {
        Ok(value) => value,
        Err(error) => return crate::security::trusted_call_error_status(error),
    };
    let descriptor = validated.descriptor;
    if descriptor.status != operation::COMPOSITE_MANAGEMENT {
        return status::INVALID_OPERATION;
    }
    let mut request = Zeroizing::new([0u8; 259]);
    for (i, byte) in request[..descriptor.request_len as usize]
        .iter_mut()
        .enumerate()
    {
        *byte = unsafe { core::ptr::read_volatile((descriptor.request_ptr as *const u8).add(i)) };
    }
    let mut response = [0u8; 2];
    let accepted = exchange(&request[..descriptor.request_len as usize], &mut response);
    if accepted {
        for (i, byte) in response.iter().enumerate() {
            unsafe {
                core::ptr::write_volatile((descriptor.response_ptr as *mut u8).add(i), *byte)
            };
        }
    }
    let result = if accepted {
        status::OK
    } else {
        status::INVALID_REQUEST
    };
    let output = pointer as *mut TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*output).response_len).write_volatile(if accepted {
            2
        } else {
            0
        });
        core::ptr::addr_of_mut!((*output).status).write_volatile(result);
    }
    result
}
