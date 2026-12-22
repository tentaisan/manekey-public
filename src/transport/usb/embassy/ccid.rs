

use crate::frontend::ccid::{
    CCID_FUNCTIONAL_DESCRIPTOR_TYPE, CCID_HEADER_LEN, functional_descriptor,
};
use embassy_usb::Builder;
use embassy_usb::driver::{Driver, Endpoint, EndpointError, EndpointIn, EndpointOut};

use super::ccid_control::CcidControlShared;
pub use super::ccid_control::CcidUsbState;

const USB_CLASS_SMART_CARD: u8 = 0x0b;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CcidUsbError {
    Disabled,
    Endpoint,
    MessageTooShort,
    MessageTooLong,
    LengthMismatch,
}





/// CCID endpoint adapter; message reads reject invalid lengths.
pub struct CcidUsbClass<'d, D: Driver<'d>> {
    read_ep: D::EndpointOut,
    write_ep: D::EndpointIn,
    control: &'d CcidControlShared,
    reset_generation: u32,
    max_message_len: u32,
    max_packet_size: u16,
}



pub struct CcidUsbReader<'a, E> {
    endpoint: &'a mut E,
    max_message_len: u32,
}
pub struct CcidUsbWriter<'a, E> {
    endpoint: &'a mut E,
    max_message_len: u32,
}
#[derive(Clone, Copy)]
pub struct CcidUsbControlHandle<'d> {
    shared: &'d CcidControlShared,
}
impl CcidUsbControlHandle<'_> {
    pub fn reset_generation(&self) -> u32 {
        self.shared.reset_generation()
    }
    pub fn take_abort(&self) -> Option<(u8, u8)> {
        self.shared.take_abort()
    }
}
impl<E: EndpointOut> CcidUsbReader<'_, E> {
    pub async fn wait_enabled(&mut self) {
        self.endpoint.wait_enabled().await;
    }
    pub async fn read_packet(&mut self, buffer: &mut [u8]) -> Result<usize, CcidUsbError> {
        self.endpoint.read(buffer).await.map_err(map_endpoint_error)
    }
    pub async fn read_message(&mut self, buffer: &mut [u8]) -> Result<usize, CcidUsbError> {
        let limit = message_buffer_limit(self.max_message_len, buffer.len());
        read_message(self.endpoint, &mut buffer[..limit]).await
    }
}
impl<E: EndpointIn> CcidUsbWriter<'_, E> {
    pub async fn write_packet(&mut self, packet: &[u8]) -> Result<(), CcidUsbError> {
        self.endpoint
            .write(packet)
            .await
            .map_err(map_endpoint_error)
    }
    pub async fn write_message(&mut self, message: &[u8]) -> Result<(), CcidUsbError> {
        if message.len() > self.max_message_len as usize {
            return Err(CcidUsbError::MessageTooLong);
        }
        self.endpoint
            .write_transfer(message, true)
            .await
            .map_err(map_endpoint_error)
    }
}

impl<'d, D: Driver<'d>> CcidUsbClass<'d, D> {















    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
    pub fn write_endpoint(&self) -> &D::EndpointIn {
        &self.write_ep
    }
    pub fn split(
        &mut self,
    ) -> (
        CcidUsbReader<'_, D::EndpointOut>,
        CcidUsbWriter<'_, D::EndpointIn>,
        CcidUsbControlHandle<'d>,
    ) {
        (
            CcidUsbReader {
                endpoint: &mut self.read_ep,
                max_message_len: self.max_message_len,
            },
            CcidUsbWriter {
                endpoint: &mut self.write_ep,
                max_message_len: self.max_message_len,
            },
            CcidUsbControlHandle {
                shared: self.control,
            },
        )
    }
    /// # Panics
    /// Panics if packet or message limits are smaller than CCID_HEADER_LEN.
    pub fn new(
        builder: &mut Builder<'d, D>,
        state: &'d mut CcidUsbState<'d>,
        max_packet_size: u16,
        max_message_len: u32,
    ) -> Self {
        assert!(max_packet_size >= CCID_HEADER_LEN as u16);
        assert!(max_message_len >= CCID_HEADER_LEN as u32);

        let mut function = builder.function(USB_CLASS_SMART_CARD, 0, 0);
        let mut interface = function.interface();
        let interface_number = interface.interface_number();
        let mut alt = interface.alt_setting(USB_CLASS_SMART_CARD, 0, 0, None);
        alt.descriptor(
            CCID_FUNCTIONAL_DESCRIPTOR_TYPE,
            &functional_descriptor(max_message_len),
        );
        let read_ep = alt.endpoint_bulk_out(None, max_packet_size);
        let write_ep = alt.endpoint_bulk_in(None, max_packet_size);
        drop(function);

        let control = state.register(builder, interface_number);

        Self {
            read_ep,
            write_ep,
            control,
            reset_generation: control.reset_generation(),
            max_message_len,
            max_packet_size,
        }
    }

    pub(crate) fn ingress_capacities_fit(&self, request: usize, response: usize) -> bool {
        ingress_capacities_fit(
            self.max_message_len,
            self.max_packet_size,
            request,
            response,
        )
    }

    pub async fn wait_connection(&mut self) {
        self.read_ep.wait_enabled().await;
    }

    pub fn take_control_abort(&self) -> Option<(u8, u8)> {
        self.control.take_abort()
    }

    pub fn take_bus_reset(&mut self) -> bool {
        let generation = self.control.reset_generation();
        if generation == self.reset_generation {
            false
        } else {
            self.reset_generation = generation;
            true
        }
    }



    pub async fn read_message(&mut self, buffer: &mut [u8]) -> Result<usize, CcidUsbError> {
        let limit = message_buffer_limit(self.max_message_len, buffer.len());
        read_message(&mut self.read_ep, &mut buffer[..limit]).await
    }

    pub(crate) async fn read_progress(
        &mut self,
        buffer: &mut [u8],
        state: &mut CcidReadState,
    ) -> Result<Option<usize>, CcidUsbError> {
        state
            .read_progress_limited(&mut self.read_ep, buffer, self.max_message_len)
            .await
    }

    pub async fn write_message(&mut self, message: &[u8]) -> Result<(), CcidUsbError> {
        if message.len() > self.max_message_len as usize {
            return Err(CcidUsbError::MessageTooLong);
        }
        self.write_ep
            .write_transfer(message, true)
            .await
            .map_err(map_endpoint_error)
    }
}

fn message_buffer_limit(max_message_len: u32, buffer_len: usize) -> usize {
    buffer_len.min(max_message_len as usize)
}

#[derive(Default)]
pub(crate) struct CcidReadState {
    used: usize,
    expected: usize,
}

impl CcidReadState {
    pub(crate) fn clear(&mut self) {
        self.used = 0;
        self.expected = 0;
    }

    pub(crate) fn discard_aborted(&mut self, buffer: &[u8], slot: u8, sequence: u8) -> bool {
        if self.used >= CCID_HEADER_LEN
            && buffer.first() == Some(&0x6f)
            && buffer.get(5) == Some(&slot)
            && buffer.get(6) == Some(&sequence)
        {
            self.clear();
            true
        } else {
            false
        }
    }

    pub(crate) fn recover_abort_frame(
        &mut self,
        buffer: &mut [u8],
        slot: u8,
        sequence: u8,
    ) -> bool {
        if self.used < CCID_HEADER_LEN * 2
            || buffer.first() != Some(&0x6f)
            || buffer.get(5) != Some(&slot)
            || buffer.get(6) != Some(&sequence)
        {
            return false;
        }
        let start = self.used - CCID_HEADER_LEN;
        let frame = [0x72, 0, 0, 0, 0, slot, sequence, 0, 0, 0];
        if buffer.get(start..self.used) != Some(frame.as_slice()) {
            return false;
        }
        buffer.fill(0);
        buffer[..CCID_HEADER_LEN].copy_from_slice(&frame);
        self.clear();
        true
    }










    async fn read_progress_limited<E: EndpointOut>(
        &mut self,
        endpoint: &mut E,
        buffer: &mut [u8],
        max_message_len: u32,
    ) -> Result<Option<usize>, CcidUsbError> {
        let limit = message_buffer_limit(max_message_len, buffer.len());
        if limit < CCID_HEADER_LEN {
            return Err(CcidUsbError::MessageTooLong);
        }


        let end = if self.used == 0 {
            limit.max(usize::from(endpoint.info().max_packet_size).min(buffer.len()))
        } else {
            self.expected
        };
        let read = endpoint
            .read(&mut buffer[self.used..end])
            .await
            .map_err(map_endpoint_error)?;
        if self.used == 0 {
            if read < CCID_HEADER_LEN {
                return Err(CcidUsbError::MessageTooShort);
            }
            let payload = u32::from_le_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
            self.expected = CCID_HEADER_LEN
                .checked_add(payload)
                .ok_or(CcidUsbError::MessageTooLong)?;
            if self.expected > limit {
                return Err(CcidUsbError::MessageTooLong);
            }
        } else if read == 0 {
            return Err(CcidUsbError::LengthMismatch);
        }
        self.used += read;
        if self.used > self.expected {
            return Err(CcidUsbError::LengthMismatch);
        }
        if self.used == self.expected {
            let len = self.used;
            self.clear();
            Ok(Some(len))
        } else {
            Ok(None)
        }
    }
}

fn ingress_capacities_fit(
    max_message_len: u32,
    max_packet_size: u16,
    request: usize,
    response: usize,
) -> bool {
    let message = max_message_len as usize;
    request >= message && response >= message && request >= usize::from(max_packet_size)
}

async fn read_message<E: EndpointOut>(
    endpoint: &mut E,
    buffer: &mut [u8],
) -> Result<usize, CcidUsbError> {
    if buffer.len() < CCID_HEADER_LEN {
        return Err(CcidUsbError::MessageTooLong);
    }

    let mut used = endpoint.read(buffer).await.map_err(map_endpoint_error)?;
    if used < CCID_HEADER_LEN {
        return Err(CcidUsbError::MessageTooShort);
    }
    let payload_len = u32::from_le_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    let expected = CCID_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(CcidUsbError::MessageTooLong)?;
    if expected > buffer.len() {
        return Err(CcidUsbError::MessageTooLong);
    }
    if used > expected {
        return Err(CcidUsbError::LengthMismatch);
    }

    while used < expected {
        let read = endpoint
            .read(&mut buffer[used..expected])
            .await
            .map_err(map_endpoint_error)?;
        if read == 0 {
            return Err(CcidUsbError::LengthMismatch);
        }
        used += read;
    }
    Ok(used)
}

fn map_endpoint_error(error: EndpointError) -> CcidUsbError {
    match error {
        EndpointError::Disabled => CcidUsbError::Disabled,
        EndpointError::BufferOverflow => CcidUsbError::Endpoint,
    }
}
