use super::*;
use manekey::openpgp::{Backend, Operation};

fn status(error: ObjectError) -> u16 {
    match error {
        ObjectError::Missing => 0x6a88,
        ObjectError::Denied => 0x6982,
        ObjectError::BufferTooSmall | ObjectError::Full => 0x6700,
        ObjectError::Unsupported => 0x6a81,
        _ => 0x6581,
    }
}

impl HostOpenPgpBackend {
    fn data_or_zero(&mut self, tag: u16, output: &mut [u8], length: usize) -> Result<usize, u16> {
        match self.store.kind(OWNER, ObjectId(tag)) {
            Err(ObjectError::Missing) => {
                output.get_mut(..length).ok_or(0x6700u16)?.fill(0);
                Ok(length)
            }
            Ok(ObjectKind::PublicData) => self
                .store
                .read(OWNER, ObjectId(tag), output)
                .map_err(status),
            Ok(_) => Err(0x6581),
            Err(e) => Err(status(e)),
        }
    }
}

impl manekey::openpgp::data::DataBackend for HostOpenPgpBackend {
    fn aid(&self) -> &[u8; 16] {
        &self.aid
    }
    fn pw_status(&mut self) -> Result<[u8; 7], u16> {
        let record = self.pin_record().map_err(status)?;
        Ok([
            u8::from(self.multiple_signatures()?),
            127,
            0,
            127,
            record[5],
            0,
            record[7],
        ])
    }
    fn read_public(
        &mut self,
        tag: u16,
        output: &mut [u8],
        default_length: usize,
    ) -> Result<usize, u16> {
        self.data_or_zero(tag, output, default_length)
    }
    fn write_public(&mut self, tag: u16, data: &[u8]) -> Result<(), u16> {
        self.store
            .write(OWNER, ObjectId(tag), ObjectKind::PublicData, data)
            .map_err(status)
    }
}

impl Backend for HostOpenPgpBackend {
    fn reset_pw1(&mut self, new_pin: &[u8]) -> Result<(), u16> {
        if !(6..=127).contains(&new_pin.len()) {
            return Err(0x6700);
        }
        let mut record = self.pin_record().map_err(status)?;
        let mut lengths = [0; 2];
        if self.store.kind(OWNER, ObjectId(0xf001)).map_err(status)? != ObjectKind::PrivateState
            || self
                .store
                .read(OWNER, ObjectId(0xf001), &mut lengths)
                .map_err(status)?
                != 2
        {
            return Err(0x6581);
        }
        record[8..40].copy_from_slice(
            &self
                .store
                .openpgp_pin_digest(false, new_pin)
                .map_err(status)?,
        );
        record[5] = record[4];
        lengths[0] = new_pin.len() as u8;
        self.begin_update().map_err(status)?;
        let result = (|| {
            self.store
                .write(OWNER, PIN, ObjectKind::PrivateState, &record[..])?;
            self.store
                .write(OWNER, ObjectId(0xf001), ObjectKind::PrivateState, &lengths)
        })();
        self.finish_update(result.is_ok()).map_err(status)?;
        result.map_err(status)
    }
    fn terminated(&mut self) -> Result<bool, u16> {
        match self.store.kind(OWNER, ObjectId(0xf002)) {
            Err(ObjectError::Missing) => Ok(false),
            Ok(ObjectKind::PrivateState) => {
                let mut value = [0];
                if self
                    .store
                    .read(OWNER, ObjectId(0xf002), &mut value)
                    .map_err(status)?
                    != 1
                    || value[0] > 1
                {
                    return Err(0x6581);
                }
                Ok(value[0] == 1)
            }
            Ok(_) => Err(0x6581),
            Err(error) => Err(status(error)),
        }
    }
    fn terminate(&mut self) -> Result<(), u16> {
        self.store
            .write(OWNER, ObjectId(0xf002), ObjectKind::PrivateState, &[1])
            .map_err(status)
    }
    fn activate(&mut self) -> Result<(), u16> {
        if !self.terminated()? {
            return Ok(());
        }
        self.begin_update().map_err(status)?;
        let result = (|| {
            self.store.reset(OWNER)?;
            self.store
                .write(OWNER, ObjectId(0x4f), ObjectKind::PublicData, &self.aid)
        })();
        self.finish_update(result.is_ok()).map_err(status)?;
        result.map_err(status)
    }
    fn aid(&self) -> &[u8; 16] {
        &self.aid
    }
    fn read_data(&mut self, tag: u16, output: &mut [u8]) -> Result<usize, u16> {
        manekey::openpgp::data::read(self, tag, output)
    }
    fn write_data(&mut self, tag: u16, data: &[u8]) -> Result<(), u16> {
        manekey::openpgp::data::write(self, tag, data)
    }
    fn public_key(&mut self, slot: Slot, generate: bool, output: &mut [u8]) -> Result<usize, u16> {
        if output.len() < 270 {
            return Err(0x6700);
        }
        let mut modulus = [0; 256];
        if generate {
            self.generate(slot, &mut modulus)
        } else {
            self.public_modulus(slot, &mut modulus)
        }
        .map_err(status)?;
        manekey::openpgp::data::rsa_public(&modulus, output)
    }
    fn operate(
        &mut self,
        operation: Operation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, u16> {
        use zeroize::Zeroize;
        output.zeroize();
        if output.len() < 256 {
            return Err(0x6700);
        }
        if operation != Operation::Decipher && (input.is_empty() || input.len() > 102) {
            return Err(0x6a80);
        }
        let slot = match operation {
            Operation::Sign => Slot::Signature,
            Operation::Decipher => Slot::Decryption,
            Operation::Authenticate => Slot::Authentication,
        };
        let input = if operation == Operation::Decipher {
            if input.len() != 257 || input[0] != 0 {
                return Err(0x6a80);
            }
            &input[1..]
        } else {
            input
        };
        let mut result = Zeroizing::new([0; 256]);
        let length = self
            .private_operation(slot, operation == Operation::Decipher, input, &mut result)
            .map_err(status)?;
        if operation == Operation::Sign {
            let mut count = [0; 3];
            if self.data_or_zero(0x93, &mut count, 3)? != 3 {
                return Err(0x6581);
            }
            let next = u32::from_be_bytes([0, count[0], count[1], count[2]])
                .checked_add(1)
                .filter(|n| *n <= 0xffffff)
                .ok_or(0x6985u16)?;
            self.store
                .write(
                    OWNER,
                    ObjectId(0x93),
                    ObjectKind::PublicData,
                    &next.to_be_bytes()[1..],
                )
                .map_err(status)?;
        }
        output[..length].copy_from_slice(&result[..length]);
        Ok(length)
    }
    fn multiple_signatures(&mut self) -> Result<bool, u16> {
        let mut value = [0];
        if self.data_or_zero(0xc4, &mut value, 1)? != 1 || value[0] > 1 {
            return Err(0x6581);
        }
        Ok(value[0] == 1)
    }
    fn change_pin(&mut self, reference: pin::Reference, data: &[u8]) -> Result<(), u16> {
        let admin = reference.is_admin();
        let index = usize::from(admin);
        let mut lengths = [0; 2];
        if self.store.kind(OWNER, ObjectId(0xf001)).map_err(status)? != ObjectKind::PrivateState
            || self
                .store
                .read(OWNER, ObjectId(0xf001), &mut lengths)
                .map_err(status)?
                != 2
            || !(6..=127).contains(&lengths[0])
            || !(8..=127).contains(&lengths[1])
        {
            return Err(0x6581);
        }
        let split = lengths[index] as usize;
        let minimum = if admin { 8 } else { 6 };
        if data.len() < split + minimum || data.len() > split + 127 {
            return Err(0x6700);
        }
        let (old, new) = data.split_at(split);
        let mut session = pin::Session::new();
        match session
            .verify(self, reference, old)
            .map_err(|_| 0x6581u16)?
        {
            manekey::authorization::pin::PinAttempt::Matched => {}
            manekey::authorization::pin::PinAttempt::Blocked => return Err(0x6983),
            manekey::authorization::pin::PinAttempt::Mismatched { remaining } => {
                return Err(0x63c0 | u16::from(remaining));
            }
        }
        let mut record = self.pin_record().map_err(status)?;
        let offset = if admin { 40 } else { 8 };
        record[offset..offset + 32]
            .copy_from_slice(&self.store.openpgp_pin_digest(admin, new).map_err(status)?);
        lengths[index] = new.len() as u8;
        self.begin_update().map_err(status)?;
        let result = (|| {
            self.store
                .write(OWNER, PIN, ObjectKind::PrivateState, &record[..])?;
            self.store
                .write(OWNER, ObjectId(0xf001), ObjectKind::PrivateState, &lengths)
        })();
        self.finish_update(result.is_ok()).map_err(status)?;
        result.map_err(status)
    }
}
