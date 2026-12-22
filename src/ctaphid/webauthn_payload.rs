

use super::cbor;
use crate::{
    application::ApplicationId,
    authorization::{
        Operation, RequestScope,
        purpose::{PurposePolicy, SignaturePurpose},
    },
};

pub struct WebAuthnPayload<'a> {
    authenticator_data: &'a [u8],
    client_data_hash: &'a [u8; 32],
}

fn map_length(bytes: &[u8]) -> Option<usize> {
    let mut reader = cbor::Reader::new(bytes);
    reader.read_map_len()?;
    let mut complete = cbor::Reader::new(bytes);
    complete.skip_value()?;
    Some(bytes.len() - complete.remaining().len())
}

impl<'a> WebAuthnPayload<'a> {

    pub fn new(authenticator_data: &'a [u8], client_data_hash: &'a [u8; 32]) -> Option<Self> {
        if authenticator_data.len() < 37 {
            return None;
        }
        let flags = authenticator_data[32];
        if flags & 1 == 0 || flags & 0x22 != 0 || (flags & 0x10 != 0 && flags & 0x08 == 0) {
            return None;
        }
        let mut offset = 37;
        if flags & 0x40 != 0 {
            let header = authenticator_data.get(offset..offset + 18)?;
            let id_length = u16::from_be_bytes([header[16], header[17]]) as usize;
            if id_length == 0 {
                return None;
            }
            offset = offset.checked_add(18)?.checked_add(id_length)?;
            let key = authenticator_data.get(offset..)?;
            offset = offset.checked_add(map_length(key)?)?;
        }
        if flags & 0x80 != 0 {
            offset = offset.checked_add(map_length(authenticator_data.get(offset..)?)?)?;
        }
        if offset != authenticator_data.len() {
            return None;
        }
        Some(Self {
            authenticator_data,
            client_data_hash,
        })
    }

    pub fn parts(&self) -> (&'a [u8], &'a [u8; 32]) {
        (self.authenticator_data, self.client_data_hash)
    }


    pub fn permitted_by(&self, policy: &PurposePolicy, scope: RequestScope) -> bool {
        scope.application == ApplicationId::Fido
            && scope.operation == Operation::Sign
            && policy.matches(scope, SignaturePurpose::WebAuthn)
    }
}
