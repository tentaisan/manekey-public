

use crate::object_store::HostObjectStore;
use manekey::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind},
    openpgp::{Slot, pin},
};
use openssl::{
    pkey::{PKey, Private},
    rsa::Padding,
};
use std::path::Path;
use zeroize::Zeroizing;

const OWNER: ApplicationId = ApplicationId::OpenPgp;
const PIN: ObjectId = ObjectId(0xf000);
const PIN_LEN: usize = 72;

impl HostObjectStore {
    pub(crate) fn open_openpgp(path: &Path) -> Result<Self, ObjectError> {
        Self::open_owned(
            path,
            OWNER,
            b"MKPGP001",
            b"ManeKey host OpenPGP snapshot key v1",
        )
    }

    pub(crate) fn openpgp_pin_digest(
        &self,
        admin: bool,
        input: &[u8],
    ) -> Result<[u8; 32], ObjectError> {
        self.ensure_owner(OWNER)?;
        pin::digest(&self.root, admin, input)
    }
}

pub struct HostOpenPgpBackend {
    store: HostObjectStore,
    aid: [u8; 16],
    apdu_transaction: bool,
    update_failed: bool,
}

fn key_id(slot: Slot) -> ObjectId {
    ObjectId(0xf100 | slot.control_reference() as u16)
}
fn crypto<T>(result: Result<T, openssl::error::ErrorStack>) -> Result<T, ObjectError> {
    result.map_err(|_| ObjectError::Io)
}

impl HostOpenPgpBackend {
    pub fn open(path: &Path) -> Result<Self, ObjectError> {
        let mut store = HostObjectStore::open_openpgp(path)?;
        let mut aid = [0; 16];
        match store.kind(OWNER, ObjectId(0x4f)) {
            Err(ObjectError::Missing) => {
                aid[..10].copy_from_slice(&[0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0xff]);
                crypto(openssl::rand::rand_bytes(&mut aid[10..14]))?;
                store.write(OWNER, ObjectId(0x4f), ObjectKind::PublicData, &aid)?;
            }
            Ok(ObjectKind::PublicData) => {
                if store.read(OWNER, ObjectId(0x4f), &mut aid)? != 16 {
                    return Err(ObjectError::Corrupt);
                }
            }
            Ok(_) => return Err(ObjectError::Corrupt),
            Err(e) => return Err(e),
        }
        if aid[..10] != [0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0xff] || aid[14..] != [0, 0] {
            return Err(ObjectError::Corrupt);
        }
        Ok(Self {
            store,
            aid,
            apdu_transaction: false,
            update_failed: false,
        })
    }


    pub fn provision(&mut self, pw1: &[u8], pw3: &[u8]) -> Result<(), ObjectError> {
        if !(6..=127).contains(&pw1.len()) || !(8..=127).contains(&pw3.len()) {
            return Err(ObjectError::Denied);
        }
        match self.store.kind(OWNER, PIN) {
            Err(ObjectError::Missing) => {}
            Ok(_) => return Err(ObjectError::Denied),
            Err(e) => return Err(e),
        }
        let record = pin::initial_record(
            &self.store.openpgp_pin_digest(false, pw1)?,
            &self.store.openpgp_pin_digest(true, pw3)?,
        );
        self.begin_update()?;
        let result = (|| {
            self.store
                .write(OWNER, PIN, ObjectKind::PrivateState, &record[..])?;
            self.store.write(
                OWNER,
                ObjectId(0xf001),
                ObjectKind::PrivateState,
                &[pw1.len() as u8, pw3.len() as u8],
            )
        })();
        self.finish_update(result.is_ok())?;
        result
    }

    fn pin_record(&mut self) -> Result<Zeroizing<[u8; PIN_LEN]>, ObjectError> {
        if self.store.kind(OWNER, PIN)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut record = Zeroizing::new([0; PIN_LEN]);
        if self.store.read(OWNER, PIN, &mut record[..])? != PIN_LEN {
            return Err(ObjectError::Corrupt);
        }
        pin::validate_record(&record[..])?;
        Ok(record)
    }

    fn key(&mut self, slot: Slot) -> Result<PKey<Private>, ObjectError> {
        if self.store.kind(OWNER, key_id(slot))? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut bytes = Zeroizing::new([0; 8192]);
        let length = self.store.read(OWNER, key_id(slot), &mut bytes[..])?;
        crate::rsa_material::private(2048, &bytes[..length]).map_err(|_| ObjectError::Corrupt)
    }


    pub fn generate(&mut self, slot: Slot, output: &mut [u8; 256]) -> Result<(), ObjectError> {
        let result = (|| {
            let key = crate::rsa_material::generate(2048).map_err(|_| ObjectError::Io)?;
            let bytes = Zeroizing::new(crypto(key.private_key_to_pkcs8())?);
            let rsa = crypto(key.rsa())?;
            let modulus = rsa.n().to_vec();
            if modulus.len() != 256 {
                return Err(ObjectError::Corrupt);
            }
            self.begin_update()?;
            let updated = (|| {
                self.store
                    .write(OWNER, key_id(slot), ObjectKind::PrivateState, &bytes)?;
                let index = match slot {
                    Slot::Signature => 0,
                    Slot::Decryption => 1,
                    Slot::Authentication => 2,
                };
                for (tag, size) in [(0xc7 + index, 20), (0xce + index, 4)] {
                    self.store.write(
                        OWNER,
                        ObjectId(tag),
                        ObjectKind::PublicData,
                        &vec![0; size],
                    )?;
                }
                if slot == Slot::Signature {
                    self.store
                        .write(OWNER, ObjectId(0x93), ObjectKind::PublicData, &[0; 3])?;
                }
                Ok(())
            })();
            self.finish_update(updated.is_ok())?;
            updated?;
            output.copy_from_slice(&modulus);
            Ok(())
        })();
        if result.is_err() {
            use zeroize::Zeroize;
            output.zeroize();
        }
        result
    }

    pub fn public_modulus(
        &mut self,
        slot: Slot,
        output: &mut [u8; 256],
    ) -> Result<(), ObjectError> {
        use zeroize::Zeroize;
        output.zeroize();
        let key = self.key(slot)?;
        let rsa = crypto(key.rsa())?;
        output.copy_from_slice(&rsa.n().to_vec());
        Ok(())
    }


    pub fn private_operation(
        &mut self,
        slot: Slot,
        decrypt: bool,
        input: &[u8],
        output: &mut [u8; 256],
    ) -> Result<usize, ObjectError> {
        use zeroize::Zeroize;
        output.zeroize();
        if decrypt != (slot == Slot::Decryption)
            || (decrypt && input.len() != 256)
            || (!decrypt && input.len() > 245)
        {
            return Err(ObjectError::Denied);
        }
        let result = (|| {
            let rsa = crypto(self.key(slot)?.rsa())?;
            if decrypt {
                crypto(rsa.private_decrypt(input, output, Padding::PKCS1))
            } else {
                crypto(rsa.private_encrypt(input, output, Padding::PKCS1))
            }
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }

    fn begin_update(&mut self) -> Result<(), ObjectError> {
        if self.apdu_transaction {
            Ok(())
        } else {
            self.store.begin_transaction()
        }
    }
    fn finish_update(&mut self, success: bool) -> Result<(), ObjectError> {
        if self.apdu_transaction {
            self.update_failed |= !success;
            Ok(())
        } else {
            self.store.finish_transaction(success)
        }
    }
}

impl manekey::boundary::host_apdu_worker::ApduWorkerContext for HostOpenPgpBackend {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16> {
        let command = manekey::frontend::apdu::parse_apdu(command)?;
        if self.apdu_transaction {
            return Err(0x6985);
        }
        // A cancelled PIN operation must not restore consumed retries or the old PIN.
        if !matches!(command.ins, 0x20 | 0x24 | 0x2c) {
            self.store.begin_transaction().map_err(|_| 0x6581u16)?;
            self.apdu_transaction = true;
            self.update_failed = false;
        }
        Ok(())
    }
    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16> {
        if !self.apdu_transaction {
            return Ok(());
        }
        self.apdu_transaction = false;
        let accepted = accepted && !std::mem::take(&mut self.update_failed);
        self.store
            .finish_transaction(accepted)
            .map_err(|_| 0x6581u16)
    }
}

#[path = "openpgp/card.rs"]
mod card;




impl pin::Backend for HostOpenPgpBackend {
    type Error = ObjectError;
    fn remaining(&mut self, admin: bool) -> Result<u8, ObjectError> {
        Ok(self.pin_record()?[if admin { 7 } else { 5 }])
    }
    fn matches(&mut self, admin: bool, input: &[u8]) -> Result<bool, ObjectError> {
        let record = self.pin_record()?;
        let digest = Zeroizing::new(self.store.openpgp_pin_digest(admin, input)?);
        let offset = if admin { 40 } else { 8 };
        Ok(manekey::authorization::pin::verifier_matches(
            &record[offset..offset + 32],
            &digest[..],
        ))
    }
    fn retry_limit(&mut self, admin: bool) -> Result<u8, ObjectError> {
        Ok(self.pin_record()?[if admin { 6 } else { 4 }])
    }
    fn commit_remaining(&mut self, admin: bool, remaining: u8) -> Result<(), ObjectError> {
        let mut record = self.pin_record()?;
        if remaining > 3 {
            return Err(ObjectError::Corrupt);
        }
        record[if admin { 7 } else { 5 }] = remaining;
        self.store
            .write(OWNER, PIN, ObjectKind::PrivateState, &record[..])
    }
}
