
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct NormalizedEvent {
    pub id: u32,
    pub attribute: u16,
    pub offset: u16,
    pub reason: u16,
    pub length: u16,
    pub connection: u8,
    pub opcode: u8,
    pub reserved: [u8; 2],
}

pub type DecodeFn = unsafe extern "C" fn(
    *const core::ffi::c_void,
    usize,
    *mut NormalizedEvent,
    *mut u8,
    usize,
) -> core::ffi::c_int;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    InvalidInput,
    Capacity,
    Contract,
}

pub struct EventDecoder(DecodeFn);
impl EventDecoder {







    pub const unsafe fn from_ffi(function: DecodeFn) -> Self {
        Self(function)
    }

    pub fn decode(
        &self,
        message: &[u8],
        payload: &mut [u8],
    ) -> Result<Option<NormalizedEvent>, DecodeError> {
        let mut event = NormalizedEvent::default();

        let status = unsafe {
            (self.0)(
                message.as_ptr().cast(),
                message.len(),
                &mut event,
                payload.as_mut_ptr(),
                payload.len(),
            )
        };
        match status {
            1 if event.length as usize <= payload.len() && event.reserved == [0; 2] => {
                Ok(Some(event))
            }
            0 if event == NormalizedEvent::default() => Ok(None),
            -1 if event == NormalizedEvent::default() => Err(DecodeError::InvalidInput),
            -2 if event == NormalizedEvent::default() => Err(DecodeError::Capacity),
            _ => Err(DecodeError::Contract),
        }
    }
}
