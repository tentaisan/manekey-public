
#![no_std]

mod driver;
pub use driver::{Driver, DriverError, Link, Provisioned};


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Crc,
    Status(u8),
    Parameter,
    NotProvisioned,
    UnsupportedPolicy,
    PermanentSlot,
}

pub const WAKE: [u8; 4] = [4, 0x11, 0x33, 0x43];
pub const CONFIG_LEN: usize = 128;


pub fn crc(data: &[u8]) -> u16 {
    let mut state = 0u16;
    for byte in data {
        for shift in 0..8 {
            let change = ((state >> 15) ^ u16::from((byte >> shift) & 1)) != 0;
            state <<= 1;
            if change {
                state ^= 0x8005;
            }
        }
    }
    state
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOnlyCommand {
    Revision,
    ConfigBlock(u8),
}

fn packet(
    opcode: u8,
    mode: u8,
    address: u16,
    data: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    let count = 7usize.checked_add(data.len()).ok_or(Error::Length)?;
    if count > u8::MAX as usize || output.len() < count + 1 {
        return Err(Error::Length);
    }
    output[..6].copy_from_slice(&[
        3,
        count as u8,
        opcode,
        mode,
        address as u8,
        (address >> 8) as u8,
    ]);
    output[6..6 + data.len()].copy_from_slice(data);
    let check = crc(&output[1..count - 1]).to_le_bytes();
    output[count - 1..count + 1].copy_from_slice(&check);
    Ok(count + 1)
}

impl ReadOnlyCommand {
    pub fn encode(self) -> Result<[u8; 8], Error> {
        let mut output = [0; 8];
        match self {
            Self::Revision => {
                packet(0x30, 0, 0, &[], &mut output)?;
            }
            Self::ConfigBlock(block) if block < 4 => {
                packet(2, 0x80, u16::from(block) * 8, &[], &mut output)?;
            }
            _ => return Err(Error::Parameter),
        }
        Ok(output)
    }
    pub const fn response_data_len(self) -> usize {
        match self {
            Self::Revision => 4,
            Self::ConfigBlock(_) => 32,
        }
    }
}

pub fn response(packet: &[u8], expected_data: usize) -> Result<&[u8], Error> {
    if packet.len() < 4 || packet.len() > 255 || packet[0] as usize != packet.len() {
        return Err(Error::Length);
    }
    let end = packet.len() - 2;
    if crc(&packet[..end]).to_le_bytes() != packet[end..] {
        return Err(Error::Crc);
    }
    if packet.len() == 4 {
        if packet[1] != 0 {
            return Err(Error::Status(packet[1]));
        }
        if expected_data == 0 {
            return Ok(&packet[1..1]);
        }
        return Err(Error::Length);
    }
    if expected_data.checked_add(3) != Some(packet.len()) {
        return Err(Error::Length);
    }
    Ok(&packet[1..end])
}


#[derive(Clone, Eq, PartialEq)]
pub struct Config([u8; CONFIG_LEN]);

impl Config {
    pub const fn new(bytes: [u8; CONFIG_LEN]) -> Self {
        Self(bytes)
    }
    pub fn bytes(&self) -> &[u8; CONFIG_LEN] {
        &self.0
    }
    pub fn revision(&self) -> [u8; 4] {
        self.0[4..8].try_into().unwrap()
    }
    pub fn serial(&self) -> [u8; 9] {
        let mut serial = [0; 9];
        serial[..4].copy_from_slice(&self.0[..4]);
        serial[4..].copy_from_slice(&self.0[8..13]);
        serial
    }
    pub fn zone_locks(&self) -> Result<(bool, bool), Error> {
        fn locked(value: u8) -> Result<bool, Error> {
            match value {
                0 => Ok(true),
                0x55 => Ok(false),
                _ => Err(Error::UnsupportedPolicy),
            }
        }
        Ok((locked(self.0[87])?, locked(self.0[86])?))
    }
    pub fn all_slots_unlocked(&self) -> bool {
        self.0[88..90] == [0xff, 0xff]
    }
    pub fn slot_words(&self, slot: u8) -> Result<(u16, u16), Error> {
        if slot >= 16 {
            return Err(Error::Parameter);
        }
        let offset = usize::from(slot) * 2;
        Ok((
            u16::from_le_bytes(self.0[20 + offset..22 + offset].try_into().unwrap()),
            u16::from_le_bytes(self.0[96 + offset..98 + offset].try_into().unwrap()),
        ))
    }

    pub fn updatable_p256_slot(&self, slot: u8) -> Result<(), Error> {
        let (slot_word, key_word) = self.slot_words(slot)?;
        if slot >= 8 {
            return Err(Error::UnsupportedPolicy);
        }
        if u16::from_le_bytes(self.0[88..90].try_into().unwrap()) & (1 << slot) == 0 {
            return Err(Error::PermanentSlot);
        }
        if (key_word & 0x1f) != 0x13
            || key_word & 0x10c0 != 0
            || slot_word & 0x81 != 0x81
            || slot_word & 0x20 != 0
            || slot_word >> 12 != 2
        {
            return Err(Error::UnsupportedPolicy);
        }
        Ok(())
    }
    pub fn admit_runtime(&self, slot: u8) -> Result<(), Error> {
        if self.zone_locks()? != (true, true) {
            return Err(Error::NotProvisioned);
        }
        if !self.all_slots_unlocked() {
            return Err(Error::PermanentSlot);
        }
        // Other authorization/transport/security modes need a separate reviewed adapter.
        if self.0[14] & 1 == 0
            || self.0[19] != 0
            || self.0[68..84].iter().any(|v| *v != 0)
            || self.0[90..92] != [0, 0]
        {
            return Err(Error::UnsupportedPolicy);
        }
        self.updatable_p256_slot(slot)
    }
}


pub struct RuntimeCommand<'a> {
    config: &'a Config,
    slot: u8,
    operation: Operation<'a>,
}
enum Operation<'a> {
    Generate,
    Public,
    Digest(&'a [u8; 32]),
    Sign,
}

impl<'a> RuntimeCommand<'a> {
    pub fn generate(config: &'a Config, slot: u8) -> Result<Self, Error> {
        Self::new(config, slot, Operation::Generate)
    }
    pub fn public_key(config: &'a Config, slot: u8) -> Result<Self, Error> {
        Self::new(config, slot, Operation::Public)
    }
    pub fn load_digest(config: &'a Config, slot: u8, digest: &'a [u8; 32]) -> Result<Self, Error> {
        Self::new(config, slot, Operation::Digest(digest))
    }
    pub fn sign(config: &'a Config, slot: u8) -> Result<Self, Error> {
        Self::new(config, slot, Operation::Sign)
    }
    fn new(config: &'a Config, slot: u8, operation: Operation<'a>) -> Result<Self, Error> {
        config.admit_runtime(slot)?;
        Ok(Self {
            config,
            slot,
            operation,
        })
    }
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        self.config.admit_runtime(self.slot)?;
        let slot = u16::from(self.slot);
        match self.operation {
            Operation::Generate => packet(0x40, 4, slot, &[], output),
            Operation::Public => packet(0x40, 0, slot, &[], output),
            Operation::Digest(digest) => packet(0x16, 3, 0, digest, output),
            Operation::Sign => packet(0x41, 0x80, slot, &[], output),
        }
    }
    pub const fn response_data_len(&self) -> usize {
        match self.operation {
            Operation::Digest(_) => 0,
            _ => 64,
        }
    }
}
