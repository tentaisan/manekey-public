

mod application;
pub mod data;
pub mod pin;
#[cfg(feature = "openpgp-software")]
pub mod software;
pub use application::{
    Backend, KeyGeneration, OpenPgpApplication, Operation, OperationResult, RID,
};


pub const RSA2048_ATTRIBUTES: [u8; 6] = [1, 8, 0, 0, 32, 0];


pub fn is_key_generation_apdu(raw: &[u8]) -> bool {
    let Ok(command) = crate::frontend::apdu::parse_apdu(raw) else {
        return false;
    };
    command.cla == 0
        && command.ins == 0x47
        && command.p1 == 0x80
        && command.p2 == 0
        && matches!(command.data, [0xb6 | 0xb8 | 0xa4, 0])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Signature,
    Decryption,
    Authentication,
}

impl Slot {
    pub const fn control_reference(self) -> u8 {
        match self {
            Self::Signature => 0xb6,
            Self::Decryption => 0xb8,
            Self::Authentication => 0xa4,
        }
    }

    pub const fn from_control_reference(reference: u8) -> Option<Self> {
        match reference {
            0xb6 => Some(Self::Signature),
            0xb8 => Some(Self::Decryption),
            0xa4 => Some(Self::Authentication),
            _ => None,
        }
    }
}
