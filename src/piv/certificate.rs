use super::{AdminBackend, Interface, PivApplication};
use crate::{
    application::{
        ApplicationId, ApplicationObjects, ObjectBackend, ObjectError, ObjectId, ObjectKind,
    },
    frontend::{apdu::CommandApdu, tlv},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Slot {
    Authentication = 0x9a,
    Signature = 0x9c,
    KeyManagement = 0x9d,
    CardAuthentication = 0x9e,
}
impl Slot {
    pub const ALL: [Self; 4] = [
        Self::Authentication,
        Self::Signature,
        Self::KeyManagement,
        Self::CardAuthentication,
    ];
    pub const fn from_reference(reference: u8) -> Option<Self> {
        match reference {
            0x9a => Some(Self::Authentication),
            0x9c => Some(Self::Signature),
            0x9d => Some(Self::KeyManagement),
            0x9e => Some(Self::CardAuthentication),
            _ => None,
        }
    }
    pub const fn certificate_tag(self) -> u32 {
        match self {
            Self::Authentication => 0x5fc105,
            Self::Signature => 0x5fc10a,
            Self::KeyManagement => 0x5fc10b,
            Self::CardAuthentication => 0x5fc101,
        }
    }
    pub const fn certificate_object(self) -> ObjectId {
        ObjectId(match self {
            Self::Authentication => 0x0101,
            Self::Signature => 0x0100,
            Self::KeyManagement => 0x0102,
            Self::CardAuthentication => 0x0500,
        })
    }
    pub const fn from_certificate_tag(tag: u32) -> Option<Self> {
        match tag {
            0x5fc105 => Some(Self::Authentication),
            0x5fc10a => Some(Self::Signature),
            0x5fc10b => Some(Self::KeyManagement),
            0x5fc101 => Some(Self::CardAuthentication),
            _ => None,
        }
    }
}


fn certificate(container: &[u8]) -> Result<&[u8], u16> {
    let mut input = container;
    while !input.is_empty() {
        let (field, rest) = tlv::take(input).map_err(|_| 0x6a80u16)?;
        if ![0x70, 0x71, 0xfe].contains(&field.tag) {
            return Err(0x6a80);
        }
        input = rest;
    }
    let der = tlv::unique(container, 0x70)
        .map_err(|_| 0x6a80u16)?
        .filter(|value| !value.is_empty())
        .ok_or(0x6a80u16)?;
    if tlv::unique(container, 0x71).map_err(|_| 0x6a80u16)? != Some(&[0][..])
        || tlv::unique(container, 0xfe).map_err(|_| 0x6a80u16)? != Some(&[][..])
    {
        return Err(0x6a80);
    }
    Ok(der)
}

impl<const N: usize> PivApplication<N> {

    pub fn certificate_slots<B: ObjectBackend>(
        &self,
        backend: &mut B,
        output: &mut [Slot],
    ) -> Result<usize, ObjectError> {
        if self.interface != Interface::Contact {
            return Err(ObjectError::Denied);
        }
        let mut slots = [Slot::Authentication; 4];
        let mut count = 0;
        for slot in Slot::ALL {
            match backend.kind(ApplicationId::Piv, slot.certificate_object()) {
                Ok(ObjectKind::PublicData) => {
                    slots[count] = slot;
                    count += 1;
                }
                Err(ObjectError::Missing) => {}
                Ok(_) => return Err(ObjectError::Denied),
                Err(error) => return Err(error),
            }
        }
        output
            .get_mut(..count)
            .ok_or(ObjectError::BufferTooSmall)?
            .copy_from_slice(&slots[..count]);
        Ok(count)
    }


    pub fn delete_certificate<B: ObjectBackend>(
        &mut self,
        backend: &mut B,
        slot: Slot,
    ) -> Result<(), ObjectError> {
        if !self.selected || self.interface != Interface::Contact || !self.admin.authenticated() {
            return Err(ObjectError::Denied);
        }
        if backend.kind(ApplicationId::Piv, slot.certificate_object())? != ObjectKind::PublicData {
            return Err(ObjectError::Denied);
        }
        ApplicationObjects::new(backend, ApplicationId::Piv).remove(slot.certificate_object())?;
        self.clear_response();
        Ok(())
    }

    #[inline(never)]
    pub(super) fn put_data<B: AdminBackend>(
        &mut self,
        backend: &mut B,
        command: CommandApdu<'_>,
    ) -> u16 {
        if self.interface != Interface::Contact {
            return 0x6a81;
        }
        if !self.admin.authenticated() {
            return 0x6982;
        }
        if (command.p1, command.p2) != (0x3f, 0xff) {
            return 0x6a86;
        }
        if command.le.is_some() {
            return 0x6700;
        }
        let (selector, rest) = match tlv::take(command.data) {
            Ok(value) => value,
            Err(_) => return 0x6a80,
        };
        if selector.tag != 0x5c || selector.value.len() != 3 {
            return 0x6a80;
        }
        let tag = selector
            .value
            .iter()
            .fold(0u32, |tag, byte| (tag << 8) | *byte as u32);
        let Some(slot) = Slot::from_certificate_tag(tag) else {
            return 0x6a81;
        };
        let (data, rest) = match tlv::take(rest) {
            Ok(value) => value,
            Err(_) => return 0x6a80,
        };
        if data.tag != 0x53 || !rest.is_empty() {
            return 0x6a80;
        }
        let der = match certificate(data.value) {
            Ok(der) => der,
            Err(status) => return status,
        };
        if let Err(error) = backend.validate_certificate(slot, der) {
            return match error {
                ObjectError::Unsupported => 0x6a81,
                ObjectError::Missing => 0x6a88,
                ObjectError::Io => 0x6581,
                _ => 0x6a80,
            };
        }
        match ApplicationObjects::new(backend, ApplicationId::Piv).write(
            slot.certificate_object(),
            ObjectKind::PublicData,
            data.value,
        ) {
            Ok(()) => 0x9000,
            Err(ObjectError::Full | ObjectError::BufferTooSmall) => 0x6a84,
            Err(ObjectError::Denied) => 0x6982,
            Err(_) => 0x6581,
        }
    }
}
