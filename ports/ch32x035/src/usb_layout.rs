

pub const PACKET_SIZE: usize = 64;
pub const SRAM_START: usize = 0x2000_0000;
pub const SRAM_END: usize = SRAM_START + 20 * 1024;


#[repr(C, align(4))]
pub struct PacketMemory {
    pub control: [u8; PACKET_SIZE],
    pub hid_out: [u8; PACKET_SIZE],
    pub hid_in: [u8; PACKET_SIZE],
}

impl PacketMemory {
    pub const fn new() -> Self {
        Self {
            control: [0; PACKET_SIZE],
            hid_out: [0; PACKET_SIZE],
            hid_in: [0; PACKET_SIZE],
        }
    }
}


pub fn valid_dma_region(address: usize, length: usize) -> bool {
    address.is_multiple_of(4)
        && address >= SRAM_START
        && length != 0
        && address
            .checked_add(length)
            .is_some_and(|end| end <= SRAM_END)
}



































pub fn dma_offset(address: usize, length: usize) -> Option<u16> {
    valid_dma_region(address, length).then(|| (address - SRAM_START) as u16)
}
