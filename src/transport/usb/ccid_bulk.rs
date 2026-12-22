

use crate::frontend::ccid::CCID_HEADER_LEN;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CcidBulkError {
    EmptyPacket,
    MessageTooLong,
    LengthMismatch,
    ResponsePending,
}




pub struct CcidBulkResponseCursor<const PACKET: usize> {
    length: usize,
    offset: usize,
}

impl<const PACKET: usize> CcidBulkResponseCursor<PACKET> {
    pub const fn new() -> Self {
        assert!(PACKET != 0);
        Self {
            length: 0,
            offset: 0,
        }
    }

    pub fn reset(&mut self) {
        self.length = 0;
        self.offset = 0;
    }


    pub fn reset_and_clear(&mut self, response: &mut [u8]) {
        self.reset();
        response.zeroize();
    }


    pub fn start(&mut self, length: usize, capacity: usize) -> Result<(), CcidBulkError> {
        if self.is_pending() {
            return Err(CcidBulkError::ResponsePending);
        }
        if length > capacity {
            return Err(CcidBulkError::MessageTooLong);
        }
        self.length = length;
        Ok(())
    }

    pub fn is_pending(&self) -> bool {
        self.length != 0
    }


    pub fn next(&self) -> Option<core::ops::Range<usize>> {
        self.is_pending()
            .then(|| self.offset..self.offset.saturating_add(PACKET).min(self.length))
    }

    pub fn accepted(&mut self) {
        if let Some(range) = self.next() {
            self.offset = range.end;
            if range.len() < PACKET {
                self.reset();
            }
        }
    }


    pub fn accepted_and_clear(&mut self, response: &mut [u8]) {
        self.accepted();
        if !self.is_pending() {
            response.zeroize();
        }
    }
}

impl<const PACKET: usize> Default for CcidBulkResponseCursor<PACKET> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded CCID message assembly; reset does not erase payload bytes.
pub struct CcidBulkAssembler<const N: usize> {
    buffer: [u8; N],
    used: usize,
    expected: usize,
}

impl<const N: usize> Default for CcidBulkAssembler<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CcidBulkAssembler<N> {
    pub const fn new() -> Self {
        Self {
            buffer: [0; N],
            used: 0,
            expected: 0,
        }
    }


    pub(crate) fn initialize_in_place(destination: &mut core::mem::MaybeUninit<Self>) {
        let ptr = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*ptr).buffer).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*ptr).used).write(0);
            core::ptr::addr_of_mut!((*ptr).expected).write(0);
        }
    }

    pub fn reset(&mut self) {
        self.buffer.zeroize();
        self.used = 0;
        self.expected = 0;
    }






    pub fn read_capacity(&self) -> usize {
        self.expected
            .max(CCID_HEADER_LEN)
            .min(N)
            .saturating_sub(self.used)
    }


    pub fn discard_incomplete_for_abort(&mut self, slot: u8, sequence: u8) -> bool {
        if self.used >= CCID_HEADER_LEN
            && self.expected > self.used
            && self.buffer[5] == slot
            && self.buffer[6] == sequence
        {
            self.reset();
            true
        } else {
            false
        }
    }


    pub fn is_abort_packet(packet: &[u8], slot: u8, sequence: u8) -> bool {
        packet.len() == CCID_HEADER_LEN
            && packet[0] == 0x72
            && packet[1..5] == [0; 4]
            && packet[5] == slot
            && packet[6] == sequence
            && packet[7..10] == [0; 3]
    }

    /// Returns a complete message; reset before starting the next message.
    pub fn push(&mut self, packet: &[u8]) -> Result<Option<&[u8]>, CcidBulkError> {
        if packet.is_empty() {
            self.reset();
            return Err(CcidBulkError::EmptyPacket);
        }
        let next = self.used.saturating_add(packet.len());
        if next > N {
            self.reset();
            return Err(CcidBulkError::MessageTooLong);
        }
        self.buffer[self.used..next].copy_from_slice(packet);
        self.used = next;
        if self.expected == 0 && self.used >= CCID_HEADER_LEN {
            let payload = u32::from_le_bytes([
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
                self.buffer[4],
            ]) as usize;
            self.expected = CCID_HEADER_LEN.saturating_add(payload);
        }
        if self.expected > N {
            self.reset();
            return Err(CcidBulkError::MessageTooLong);
        }
        if self.expected != 0 && self.used > self.expected {
            self.reset();
            return Err(CcidBulkError::LengthMismatch);
        }
        if self.expected != 0 && self.used == self.expected {
            return Ok(Some(&self.buffer[..self.used]));
        }
        Ok(None)
    }
}

impl<const N: usize> Drop for CcidBulkAssembler<N> {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}
