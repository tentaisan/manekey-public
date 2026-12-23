use super::{AdminBackend, Interface, PivApplication, Slot};
use crate::{
    application::ObjectError,
    crypto_service::CryptoError,
    frontend::{apdu::CommandApdu, tlv},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyAlgorithm {
    Rsa3072 = 0x05,
    Rsa2048 = 0x07,
    P256 = 0x11,
    P384 = 0x14,
}
impl KeyAlgorithm {
    pub const fn from_reference(reference: u8) -> Option<Self> {
        match reference {
            5 => Some(Self::Rsa3072),
            7 => Some(Self::Rsa2048),
            0x11 => Some(Self::P256),
            0x14 => Some(Self::P384),
            _ => None,
        }
    }
    pub const fn public_len(self) -> usize {
        match self {
            Self::Rsa2048 => 256,
            Self::Rsa3072 => 384,
            Self::P256 => 65,
            Self::P384 => 97,
        }
    }
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072)
    }
    pub const fn digest_len(self) -> usize {
        if matches!(self, Self::P384) { 48 } else { 32 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyOperation {
    SignPaddedRsa,
    DecryptPaddedRsa,
    SignPrehash,
    Ecdh,
}


pub enum PrivateOperationResult {
    Ready(usize),
    Pending,
}


#[cfg(feature = "piv-p384-experimental")]
pub trait P384Operations: Sync {
    fn generate(
        &self,
        entropy: &mut dyn crate::ctaphid::entropy::EntropySource,
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn public_key(&self, secret: &[u8], output: &mut [u8]) -> Result<usize, CryptoError>;
    fn sign_prehash(
        &self,
        secret: &[u8],
        digest: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn ecdh(&self, secret: &[u8], peer: &[u8], output: &mut [u8]) -> Result<usize, CryptoError>;
}


pub enum KeyGeneration {
    Ready(usize),
    Pending,
}


pub trait KeyBackend: AdminBackend {
    #[cfg(feature = "experimental-piv-pqc")]
    fn experimental_generate_kem(
        &mut self,
        _algorithm: crate::crypto_service::key_establishment::KemAlgorithm,
        _output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        Err(ObjectError::Unsupported)
    }
    #[cfg(feature = "experimental-piv-pqc")]
    fn experimental_decapsulate(
        &mut self,
        _algorithm: crate::crypto_service::key_establishment::KemAlgorithm,
        _ciphertext: &[u8],
        _output: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn supports_key(&self, _slot: Slot, _algorithm: KeyAlgorithm) -> bool {
        false
    }





    fn generate_key(
        &mut self,
        _slot: Slot,
        _algorithm: KeyAlgorithm,
        _output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        Err(ObjectError::Unsupported)
    }



    fn begin_key_generation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        output: &mut [u8],
    ) -> Result<KeyGeneration, ObjectError> {
        self.generate_key(slot, algorithm, output)
            .map(KeyGeneration::Ready)
    }

    fn poll_key_generation(&mut self, _output: &mut [u8]) -> Option<Result<usize, ObjectError>> {
        None
    }

    fn cancel_key_generation(&mut self) -> bool {
        false
    }
    fn poll_key_generation_cancel(&mut self) -> bool {
        false
    }
    fn key_algorithm(&mut self, _slot: Slot) -> Result<KeyAlgorithm, ObjectError> {
        Err(ObjectError::Unsupported)
    }
    fn public_key(
        &mut self,
        _slot: Slot,
        _output: &mut [u8],
    ) -> Result<(KeyAlgorithm, usize), ObjectError> {
        Err(ObjectError::Unsupported)
    }

    fn private_operation(
        &mut self,
        _slot: Slot,
        _algorithm: KeyAlgorithm,
        _operation: KeyOperation,
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        Err(CryptoError::Unsupported)
    }


    fn begin_private_operation(
        &mut self,
        slot: Slot,
        algorithm: KeyAlgorithm,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<PrivateOperationResult, CryptoError> {
        self.private_operation(slot, algorithm, operation, input, output)
            .map(PrivateOperationResult::Ready)
    }

    fn poll_private_operation(&mut self, _output: &mut [u8]) -> Option<Result<usize, CryptoError>> {
        None
    }

    fn cancel_private_operation(&mut self) -> bool {
        false
    }
    fn poll_private_operation_cancel(&mut self) -> bool {
        false
    }

    fn delete_slot(&mut self, _slot: Slot) -> Result<(), ObjectError> {
        Err(ObjectError::Unsupported)
    }
}

impl<const N: usize> PivApplication<N> {

    pub fn public_key<B: KeyBackend>(
        &self,
        backend: &mut B,
        slot: Slot,
        output: &mut [u8],
    ) -> Result<(KeyAlgorithm, usize), ObjectError> {
        if self.interface == Interface::Contactless && slot != Slot::CardAuthentication {
            return Err(ObjectError::Denied);
        }
        backend.public_key(slot, output)
    }
    pub fn delete_slot<B: KeyBackend>(
        &mut self,
        backend: &mut B,
        slot: Slot,
    ) -> Result<(), ObjectError> {
        if self.pending_operation.is_some()
            || !self.selected
            || self.interface != Interface::Contact
            || !self.admin.authenticated()
        {
            return Err(ObjectError::Denied);
        }
        backend.delete_slot(slot)?;
        self.clear_response();
        Ok(())
    }

    #[inline(never)]
    pub(super) fn generate<B: KeyBackend>(
        &mut self,
        backend: &mut B,
        command: CommandApdu<'_>,
    ) -> Result<Option<usize>, u16> {
        if self.interface != Interface::Contact {
            return Err(0x6a81);
        }
        if !self.admin.authenticated() {
            return Err(0x6982);
        }
        if command.p1 != 0 {
            return Err(0x6a86);
        }
        let slot = Slot::from_reference(command.p2).ok_or(0x6a86u16)?;
        let (template, rest) = tlv::take(command.data).map_err(|_| 0x6a80u16)?;
        if template.tag != 0xac || !rest.is_empty() {
            return Err(0x6a80);
        }
        let (mechanism, rest) = tlv::take(template.value).map_err(|_| 0x6a80u16)?;
        if mechanism.tag != 0x80 || mechanism.value.len() != 1 || !rest.is_empty() {
            return Err(0x6a80);
        }
        let algorithm = KeyAlgorithm::from_reference(mechanism.value[0]).ok_or(0x6a80u16)?;
        if !backend.supports_key(slot, algorithm) {
            return Err(0x6a81);
        }
        if N < 16 + algorithm.public_len() {
            return Err(0x6a84);
        }
        let result = backend
            .begin_key_generation(slot, algorithm, &mut self.response[16..])
            .map_err(status)?;
        let length = match result {
            KeyGeneration::Ready(length) => length,
            KeyGeneration::Pending => {
                self.clear_response();
                self.pending_operation = Some(super::PendingOperation::Generation(
                    algorithm,
                    command.le.unwrap_or(256),
                ));
                return Ok(None);
            }
        };
        self.finish_key_generation(algorithm, length).map(Some)
    }

    pub(super) fn finish_key_generation(
        &mut self,
        algorithm: KeyAlgorithm,
        length: usize,
    ) -> Result<usize, u16> {
        if length != algorithm.public_len() {
            return Err(0x6581);
        }
        if !algorithm.is_rsa() && self.response[16] != 4 {
            return Err(0x6581);
        }
        let mut inner = [0; 6];
        let inner_len = tlv::write_header(
            if algorithm.is_rsa() { 0x81 } else { 0x86 },
            length,
            &mut inner,
        )
        .map_err(|_| 0x6581u16)?;
        let tail: &[u8] = if algorithm.is_rsa() {
            &[0x82, 3, 1, 0, 1]
        } else {
            &[]
        };
        let mut outer = [0; 6];
        let outer_len = tlv::write_header(0x7f49, inner_len + length + tail.len(), &mut outer)
            .map_err(|_| 0x6581u16)?;
        let offset = outer_len + inner_len;
        self.response.copy_within(16..16 + length, offset);
        self.response[..outer_len].copy_from_slice(&outer[..outer_len]);
        self.response[outer_len..offset].copy_from_slice(&inner[..inner_len]);
        self.response[offset + length..offset + length + tail.len()].copy_from_slice(tail);
        Ok(offset + length + tail.len())
    }

    pub(super) fn key_authenticate<B: KeyBackend>(
        &mut self,
        backend: &mut B,
        command: CommandApdu<'_>,
    ) -> Result<Option<usize>, u16> {
        let slot = Slot::from_reference(command.p2).ok_or(0x6a88u16)?;
        if self.interface == Interface::Contactless && slot != Slot::CardAuthentication {
            return Err(0x6a81);
        }
        if slot != Slot::CardAuthentication && !self.pin.verified() {
            return Err(0x6982);
        }
        let algorithm = KeyAlgorithm::from_reference(command.p1).ok_or(0x6a86u16)?;
        if backend.key_algorithm(slot).map_err(status)? != algorithm {
            return Err(0x6a86);
        }
        let (template, rest) = tlv::take(command.data).map_err(|_| 0x6a80u16)?;
        if template.tag != 0x7c || !rest.is_empty() {
            return Err(0x6a80);
        }
        let mut fields = template.value;
        while !fields.is_empty() {
            let (field, rest) = tlv::take(fields).map_err(|_| 0x6a80u16)?;
            if ![0x81, 0x82, 0x85].contains(&field.tag) {
                return Err(0x6a80);
            }
            fields = rest;
        }
        let challenge = tlv::unique(template.value, 0x81).map_err(|_| 0x6a80u16)?;
        let exponentiation = tlv::unique(template.value, 0x85).map_err(|_| 0x6a80u16)?;
        if tlv::unique(template.value, 0x82).map_err(|_| 0x6a80u16)? != Some(&[][..]) {
            return Err(0x6a80);
        }
        let (operation, input) = match (challenge, exponentiation) {
            (Some(data), None) if algorithm.is_rsa() && data.len() == algorithm.public_len() => (
                if slot == Slot::KeyManagement {
                    KeyOperation::DecryptPaddedRsa
                } else {
                    KeyOperation::SignPaddedRsa
                },
                data,
            ),
            (Some(data), None)
                if !algorithm.is_rsa()
                    && slot != Slot::KeyManagement
                    && data.len() == algorithm.digest_len() =>
            {
                (KeyOperation::SignPrehash, data)
            }
            (None, Some(data))
                if !algorithm.is_rsa()
                    && slot == Slot::KeyManagement
                    && data.len() == algorithm.public_len()
                    && data[0] == 4 =>
            {
                (KeyOperation::Ecdh, data)
            }
            _ => return Err(0x6a80),
        };
        let output_bound = match operation {
            KeyOperation::SignPaddedRsa | KeyOperation::DecryptPaddedRsa => algorithm.public_len(),
            KeyOperation::SignPrehash => {
                if algorithm == KeyAlgorithm::P384 {
                    104
                } else {
                    72
                }
            }
            KeyOperation::Ecdh => algorithm.digest_len(),
        };
        if N < 16 + output_bound {
            return Err(0x6a84);
        }
        if slot == Slot::Signature {
            self.pin.disconnect();
        }
        let result = backend
            .begin_private_operation(slot, algorithm, operation, input, &mut self.response[16..])
            .map_err(private_status)?;
        let length = match result {
            PrivateOperationResult::Ready(length) => length,
            PrivateOperationResult::Pending => {
                self.clear_response();
                self.pending_operation = Some(super::PendingOperation::Private(
                    operation,
                    output_bound,
                    command.le.unwrap_or(256),
                ));
                return Ok(None);
            }
        };
        self.finish_private_operation(operation, output_bound, length)
            .map(Some)
    }

    pub(super) fn finish_private_operation(
        &mut self,
        operation: KeyOperation,
        output_bound: usize,
        length: usize,
    ) -> Result<usize, u16> {
        if length == 0
            || length > output_bound
            || (operation != KeyOperation::SignPrehash && length != output_bound)
        {
            return Err(0x6581);
        }
        let mut inner = [0; 6];
        let inner_len = tlv::write_header(0x82, length, &mut inner).map_err(|_| 0x6581u16)?;
        let mut outer = [0; 6];
        let outer_len =
            tlv::write_header(0x7c, inner_len + length, &mut outer).map_err(|_| 0x6581u16)?;
        let offset = outer_len + inner_len;
        self.response.copy_within(16..16 + length, offset);
        self.response[..outer_len].copy_from_slice(&outer[..outer_len]);
        self.response[outer_len..offset].copy_from_slice(&inner[..inner_len]);
        Ok(offset + length)
    }
}

pub(super) fn status(error: ObjectError) -> u16 {
    match error {
        ObjectError::Missing => 0x6a88,
        ObjectError::Denied => 0x6982,
        ObjectError::Unsupported => 0x6a81,
        ObjectError::Expired => 0x6985,
        ObjectError::BufferTooSmall | ObjectError::Full => 0x6a84,
        _ => 0x6581,
    }
}

pub(super) fn private_status(error: CryptoError) -> u16 {
    match error {
        CryptoError::InvalidSignature => 0x6a80,
        CryptoError::Denied => 0x6982,
        CryptoError::Missing => 0x6a88,
        CryptoError::Unsupported => 0x6a81,
        CryptoError::BufferTooSmall | CryptoError::Full => 0x6a84,
        CryptoError::Expired | CryptoError::Busy => 0x6985,
        _ => 0x6581,
    }
}
