// SPDX-License-Identifier: Apache-2.0
#![no_std]





#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedCallDescriptor {
    pub request_ptr: u32,
    pub request_len: u32,
    pub response_ptr: u32,
    pub response_capacity: u32,
    pub response_len: u32,
    pub status: u32,
}

pub const TRUSTED_REQUEST_MAX: u32 = 1024;

pub const APDU_REQUEST_MAX: u32 = 4096;
pub const APDU_RESPONSE_MAX: u32 = 4098;

pub const CARD_PIN_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
    0x09, 0x01, 0x81, 0x02, 0x95, 0x40, 0x09, 0x01, 0x91, 0x02, 0xc0,
];
#[cfg(not(feature = "large-response"))]
pub const TRUSTED_RESPONSE_MAX: u32 = 1024;
#[cfg(feature = "large-response")]
pub const TRUSTED_RESPONSE_MAX: u32 = 4096;



pub mod operation {
    // These codes do not authorize a service; each gateway must explicitly permit it.
    // SECURE_ECB framing and exact block sizes are gateway-specific, not checked here.
    pub const SUBMIT_CBOR: u32 = 0;
    pub const POLL: u32 = 1;
    pub const CANCEL: u32 = 2;

    pub const SUBMIT_U2F: u32 = 3;


    pub const SECURE_RANDOM: u32 = 4;




    pub const SECURE_ECB: u32 = 5;

    pub const CARD_PIN_REPORT: u32 = 6;

    pub const CARD_PIN_DISCONNECT: u32 = 7;
    pub const APDU_SUBMIT: u32 = 8;
    pub const APDU_POLL: u32 = 9;
    pub const APDU_CANCEL: u32 = 10;
    pub const APDU_STATE: u32 = 11;
    pub const APDU_DISCONNECT: u32 = 12;

    pub const COMPOSITE_MANAGEMENT: u32 = 13;
}

pub mod status {
    pub const OK: u32 = 0;
    pub const INVALID_DESCRIPTOR: u32 = 1;
    pub const INVALID_REQUEST: u32 = 2;
    pub const INVALID_RESPONSE: u32 = 3;
    pub const OUTPUT_TOO_SMALL: u32 = 4;
    pub const USER_PRESENCE_PENDING: u32 = 5;
    pub const BUSY: u32 = 6;
    pub const INVALID_OPERATION: u32 = 7;

    pub const PROCESSING: u32 = 8;
}

const _: () = assert!(core::mem::size_of::<TrustedCallDescriptor>() == 24);
const _: () = assert!(core::mem::align_of::<TrustedCallDescriptor>() == 4);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedTrustedCall {
    pub descriptor: TrustedCallDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustedCallError {
    InvalidDescriptor,
    InvalidOperation,
    InvalidRequest,
    InvalidResponse,
    OverlappingRanges,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedMemoryRegion {
    pub start: u32,
    pub end: u32,
}

impl SharedMemoryRegion {
    pub const fn new(start: u32, end: u32) -> Option<Self> {
        if start < end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    const fn contains(self, range: AddressRange) -> bool {
        range.start >= self.start && range.end <= self.end
    }
}

#[derive(Clone, Copy)]
struct AddressRange {
    start: u32,
    end: u32,
}

impl AddressRange {
    const fn new(start: u32, len: u32) -> Option<Self> {
        if len == 0 {
            return None;
        }
        match start.checked_add(len) {
            Some(end) => Some(Self { start, end }),
            None => None,
        }
    }

    const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}


// Validates scalar ranges only; no pointer is dereferenced and no hardware isolation is configured.
// The gateway must enforce ownership, stable request data and service-specific formats before use.
pub const fn validate_trusted_call(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    validate_call(shared_memory, descriptor_ptr, descriptor, None)
}


pub const fn validate_apdu_call(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    validate_apdu_call_bounded(
        shared_memory,
        descriptor_ptr,
        descriptor,
        APDU_REQUEST_MAX,
        APDU_RESPONSE_MAX,
    )
}



pub const fn validate_apdu_call_bounded(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
    request_limit: u32,
    response_capacity: u32,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    if request_limit < 4
        || request_limit > APDU_REQUEST_MAX
        || response_capacity < 2
        || response_capacity > APDU_RESPONSE_MAX
    {
        return Err(TrustedCallError::InvalidRequest);
    }
    if !matches!(
        descriptor.status,
        operation::APDU_SUBMIT
            | operation::APDU_POLL
            | operation::APDU_CANCEL
            | operation::APDU_STATE
            | operation::APDU_DISCONNECT
    ) {
        return Err(TrustedCallError::InvalidOperation);
    }
    validate_call(
        shared_memory,
        descriptor_ptr,
        descriptor,
        Some((request_limit, response_capacity)),
    )
}

const fn validate_call(
    shared_memory: SharedMemoryRegion,
    descriptor_ptr: u32,
    descriptor: TrustedCallDescriptor,
    apdu_limits: Option<(u32, u32)>,
) -> Result<ValidatedTrustedCall, TrustedCallError> {
    if descriptor_ptr & 3 != 0 {
        return Err(TrustedCallError::InvalidDescriptor);
    }
    let descriptor_range = match AddressRange::new(
        descriptor_ptr,
        core::mem::size_of::<TrustedCallDescriptor>() as u32,
    ) {
        Some(range) if shared_memory.contains(range) => range,
        _ => return Err(TrustedCallError::InvalidDescriptor),
    };
    let request_range = match descriptor.status {
        operation::COMPOSITE_MANAGEMENT => {
            if descriptor.request_len == 0
                || descriptor.request_len > 259
                || descriptor.response_capacity != 2
            {
                return Err(TrustedCallError::InvalidRequest);
            }
            match AddressRange::new(descriptor.request_ptr, descriptor.request_len) {
                Some(range) if shared_memory.contains(range) => Some(range),
                _ => return Err(TrustedCallError::InvalidRequest),
            }
        }
        operation::APDU_SUBMIT => {
            let (request_limit, response_capacity) = match apdu_limits {
                Some(limits) => limits,
                None => return Err(TrustedCallError::InvalidOperation),
            };
            if descriptor.request_len < 4
                || descriptor.request_len > request_limit
                || descriptor.response_capacity != response_capacity
            {
                return Err(TrustedCallError::InvalidRequest);
            }
            match AddressRange::new(descriptor.request_ptr, descriptor.request_len) {
                Some(range) if shared_memory.contains(range) => Some(range),
                _ => return Err(TrustedCallError::InvalidRequest),
            }
        }
        operation::APDU_POLL => {
            let (_, response_capacity) = match apdu_limits {
                Some(limits) => limits,
                None => return Err(TrustedCallError::InvalidOperation),
            };
            if descriptor.request_len != 0 || descriptor.response_capacity != response_capacity {
                return Err(TrustedCallError::InvalidRequest);
            }
            None
        }
        operation::APDU_CANCEL | operation::APDU_STATE | operation::APDU_DISCONNECT => {
            if apdu_limits.is_none() {
                return Err(TrustedCallError::InvalidOperation);
            }
            if descriptor.request_len != 0 || descriptor.response_capacity != 1 {
                return Err(TrustedCallError::InvalidRequest);
            }
            None
        }
        operation::CARD_PIN_REPORT => {
            if descriptor.request_len != 64 || descriptor.response_capacity != 64 {
                return Err(TrustedCallError::InvalidRequest);
            }
            match AddressRange::new(descriptor.request_ptr, 64) {
                Some(range) if shared_memory.contains(range) => Some(range),
                _ => return Err(TrustedCallError::InvalidRequest),
            }
        }
        operation::CARD_PIN_DISCONNECT => {
            if descriptor.request_len != 0 || descriptor.response_capacity != 1 {
                return Err(TrustedCallError::InvalidRequest);
            }
            None
        }
        operation::SUBMIT_CBOR | operation::SUBMIT_U2F => {
            if descriptor.request_len > TRUSTED_REQUEST_MAX {
                return Err(TrustedCallError::InvalidRequest);
            }
            match AddressRange::new(descriptor.request_ptr, descriptor.request_len) {
                Some(range) if shared_memory.contains(range) => Some(range),
                _ => return Err(TrustedCallError::InvalidRequest),
            }
        }
        operation::POLL | operation::CANCEL | operation::SECURE_RANDOM => {
            if descriptor.request_len != 0 {
                return Err(TrustedCallError::InvalidRequest);
            }
            None
        }
        operation::SECURE_ECB => {
            if descriptor.request_len > TRUSTED_REQUEST_MAX {
                return Err(TrustedCallError::InvalidRequest);
            }
            match AddressRange::new(descriptor.request_ptr, descriptor.request_len) {
                Some(range) if shared_memory.contains(range) => Some(range),
                _ => return Err(TrustedCallError::InvalidRequest),
            }
        }
        _ => return Err(TrustedCallError::InvalidOperation),
    };
    let response_limit = if matches!(
        descriptor.status,
        operation::APDU_SUBMIT | operation::APDU_POLL
    ) {
        APDU_RESPONSE_MAX
    } else {
        TRUSTED_RESPONSE_MAX
    };
    if descriptor.response_capacity > response_limit {
        return Err(TrustedCallError::InvalidResponse);
    }
    let response_range =
        match AddressRange::new(descriptor.response_ptr, descriptor.response_capacity) {
            Some(range) if shared_memory.contains(range) => range,
            _ => return Err(TrustedCallError::InvalidResponse),
        };
    let request_overlaps = match request_range {
        Some(request_range) => {
            descriptor_range.overlaps(request_range) || request_range.overlaps(response_range)
        }
        None => false,
    };
    if request_overlaps || descriptor_range.overlaps(response_range) {
        return Err(TrustedCallError::OverlappingRanges);
    }
    Ok(ValidatedTrustedCall { descriptor })
}
