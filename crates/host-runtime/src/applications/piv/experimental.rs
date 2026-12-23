use super::*;
use manekey::crypto_service::key_establishment::{KemAlgorithm, KeyEstablishmentBackend};
const OBJECT: ObjectId = ObjectId(0xf220);

fn tag(algorithm: KemAlgorithm) -> u8 {
    match algorithm {
        KemAlgorithm::MlKem512 => 1,
        KemAlgorithm::MlKem768 => 2,
        KemAlgorithm::MlKem1024 => 3,
    }
}
fn decode(tag: u8) -> Result<KemAlgorithm, ObjectError> {
    match tag {
        1 => Ok(KemAlgorithm::MlKem512),
        2 => Ok(KemAlgorithm::MlKem768),
        3 => Ok(KemAlgorithm::MlKem1024),
        _ => Err(ObjectError::Corrupt),
    }
}
impl HostPivBackend {
    fn experimental_seed(&mut self) -> Result<(KemAlgorithm, Zeroizing<[u8; 64]>), ObjectError> {
        if self.kind(ApplicationId::Piv, OBJECT)? != ObjectKind::PrivateState {
            return Err(ObjectError::Corrupt);
        }
        let mut record = Zeroizing::new([0; 69]);
        if self.read(ApplicationId::Piv, OBJECT, record.as_mut())? != 69 || &record[..4] != b"PQK1"
        {
            return Err(ObjectError::Corrupt);
        }
        Ok((
            decode(record[4])?,
            Zeroizing::new(record[5..].try_into().unwrap()),
        ))
    }
    pub(super) fn generate_experimental(
        &mut self,
        algorithm: KemAlgorithm,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        output.zeroize();
        self.ensure()?;
        if output.len() < algorithm.public_key_len() {
            return Err(ObjectError::BufferTooSmall);
        }
        match self.kind(ApplicationId::Piv, OBJECT) {
            Err(ObjectError::Missing) => {}
            Ok(_) => {
                self.experimental_seed()?;
            }
            Err(error) => return Err(error),
        }
        let mut record = Zeroizing::new([0; 69]);
        record[..4].copy_from_slice(b"PQK1");
        record[4] = tag(algorithm);
        crypto(rand_bytes(&mut record[5..]))?;
        let length = crate::HostKeyEstablishment
            .kem_public(algorithm, record[5..].try_into().unwrap(), output)
            .map_err(|_| ObjectError::Corrupt)?;
        if let Err(error) = self.write(
            ApplicationId::Piv,
            OBJECT,
            ObjectKind::PrivateState,
            record.as_ref(),
        ) {
            output.zeroize();
            return Err(error);
        }
        Ok(length)
    }
    pub(super) fn decapsulate_experimental(
        &mut self,
        algorithm: KemAlgorithm,
        ciphertext: &[u8],
        output: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        output.zeroize();
        let (stored, seed) = self.experimental_seed().map_err(|_| CryptoError::Corrupt)?;
        if stored != algorithm {
            return Err(CryptoError::InvalidKey);
        }
        *output = crate::HostKeyEstablishment.kem_decapsulate(algorithm, &seed, ciphertext)?;
        Ok(())
    }
}
