

use super::{Interface, KeyBackend, PivApplication};
use crate::{
    crypto_service::key_establishment::KemAlgorithm,
    frontend::{
        apdu::{ApduOutcome, CommandApdu},
        tlv,
    },
};
use zeroize::Zeroizing;

pub const AID: &[u8] = &[0xf0, b'M', b'K', b'P', b'Q', b'C', 1];
pub const KEY_REFERENCE: u8 = 0xd0;
const APT: &[u8] = &[
    0x61, 12, 0x4f, 7, 0xf0, b'M', b'K', b'P', b'Q', b'C', 1, 0x80, 1, 1,
];

pub const fn algorithm(reference: u8) -> Option<KemAlgorithm> {
    match reference {
        0xe1 => Some(KemAlgorithm::MlKem512),
        0xe2 => Some(KemAlgorithm::MlKem768),
        0xe3 => Some(KemAlgorithm::MlKem1024),
        _ => None,
    }
}

impl<const N: usize> PivApplication<N> {
    pub(super) fn select_experimental(&mut self, command: CommandApdu<'_>) -> ApduOutcome<'_> {
        if (command.p1, command.p2) != (4, 0) {
            return self.empty(0x6a86);
        }
        if self.interface != Interface::Contact {
            return self.empty(0x6a81);
        }
        if N < APT.len() {
            return self.empty(0x6a84);
        }
        self.selected = true;
        self.experimental = true;
        self.response[..APT.len()].copy_from_slice(APT);
        self.response_len = APT.len();
        self.drain(command.le.unwrap_or(256))
    }
    pub(super) fn experimental_command<B: KeyBackend>(
        &mut self,
        backend: &mut B,
        command: CommandApdu<'_>,
    ) -> Result<usize, u16> {
        if self.interface != Interface::Contact {
            return Err(0x6a81);
        }
        if command.p2 != KEY_REFERENCE {
            return Err(0x6a86);
        }
        match command.ins {
            0x47 => {
                if !self.admin.authenticated() {
                    return Err(0x6982);
                }
                if command.p1 != 0 {
                    return Err(0x6a86);
                }
                let (template, rest) = tlv::take(command.data).map_err(|_| 0x6a80u16)?;
                if template.tag != 0xac || !rest.is_empty() {
                    return Err(0x6a80);
                }
                let (field, rest) = tlv::take(template.value).map_err(|_| 0x6a80u16)?;
                if field.tag != 0x80 || field.value.len() != 1 || !rest.is_empty() {
                    return Err(0x6a80);
                }
                let a = algorithm(field.value[0]).ok_or(0x6a80u16)?;
                if N < 16 + a.public_key_len() {
                    return Err(0x6a84);
                }
                let len = backend
                    .experimental_generate_kem(a, &mut self.response[16..])
                    .map_err(super::key::status)?;
                if len != a.public_key_len() {
                    return Err(0x6581);
                }
                let mut inner = [0; 6];
                let inner_len = tlv::write_header(0x86, len, &mut inner).map_err(|_| 0x6581u16)?;
                let mut outer = [0; 6];
                let outer_len = tlv::write_header(0x7f49, inner_len + len, &mut outer)
                    .map_err(|_| 0x6581u16)?;
                self.response
                    .copy_within(16..16 + len, outer_len + inner_len);
                self.response[..outer_len].copy_from_slice(&outer[..outer_len]);
                self.response[outer_len..outer_len + inner_len]
                    .copy_from_slice(&inner[..inner_len]);
                Ok(outer_len + inner_len + len)
            }
            0x87 => {
                if !self.pin.verified() {
                    return Err(0x6982);
                }
                let a = algorithm(command.p1).ok_or(0x6a86u16)?;
                let (template, rest) = tlv::take(command.data).map_err(|_| 0x6a80u16)?;
                if template.tag != 0x7c || !rest.is_empty() {
                    return Err(0x6a80);
                }
                let ciphertext = tlv::unique(template.value, 0x81)
                    .map_err(|_| 0x6a80u16)?
                    .ok_or(0x6a80u16)?;
                if ciphertext.len() != a.ciphertext_len()
                    || tlv::unique(template.value, 0x82).map_err(|_| 0x6a80u16)? != Some(&[][..])
                {
                    return Err(0x6a80);
                }
                let mut fields = template.value;
                while !fields.is_empty() {
                    let (field, rest) = tlv::take(fields).map_err(|_| 0x6a80u16)?;
                    if !matches!(field.tag, 0x81 | 0x82) {
                        return Err(0x6a80);
                    }
                    fields = rest;
                }
                if N < 36 {
                    return Err(0x6a84);
                }
                let mut shared = Zeroizing::new([0; 32]);
                backend
                    .experimental_decapsulate(a, ciphertext, &mut shared)
                    .map_err(|e| match e {
                        crate::crypto_service::CryptoError::InvalidKey => 0x6a86u16,
                        crate::crypto_service::CryptoError::Unsupported => 0x6a81,
                        _ => 0x6581,
                    })?;
                self.response[..4].copy_from_slice(&[0x7c, 34, 0x82, 32]);
                self.response[4..36].copy_from_slice(shared.as_ref());
                Ok(36)
            }
            _ => Err(0x6d00),
        }
    }
}
