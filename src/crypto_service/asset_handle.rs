

use super::{CryptoError, SignatureAlgorithm};
use crate::{
    application::{ApplicationId, ObjectId},
    crypto_service::{hash::Sha256Backend, hmac::hmac_sha256_with_hash},
};

pub const fn owner_tag(owner: ApplicationId) -> u8 {
    owner.storage_code()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetHeader {
    pub object: ObjectId,
    pub algorithm_tag: u8,
    pub generation: u64,
}

impl AssetHeader {
    pub fn decode(handle: &[u8; 32]) -> Result<Self, CryptoError> {
        if &handle[..4] != b"MKK2" || handle[4] != 1 || !(3..=7).contains(&handle[5]) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self {
            object: ObjectId(u16::from_le_bytes(handle[6..8].try_into().unwrap())),
            algorithm_tag: handle[5],
            generation: u64::from_le_bytes(handle[8..16].try_into().unwrap()),
        })
    }
}

pub fn bind<H: Sha256Backend>(
    hash: &mut H,
    root: &[u8; 32],
    owner: ApplicationId,
    object: ObjectId,
    algorithm: SignatureAlgorithm,
    usage: u8,
    nonce: &[u8; 16],
) -> Result<[u8; 32], CryptoError> {
    let mut result = [0; 32];
    result[..4].copy_from_slice(b"MKK2");
    result[4] = 1;
    result[5] = algorithm.storage_tag();
    result[6..8].copy_from_slice(&object.0.to_le_bytes());
    result[8..16].copy_from_slice(&nonce[..8]);
    let parameter = algorithm.parameter().to_le_bytes();
    let metadata = [owner_tag(owner), usage, parameter[0], parameter[1]];
    let tag = hmac_sha256_with_hash(
        hash,
        root,
        &[b"manekey-asset-v1", &metadata, &result[..16], nonce],
    )
    .ok_or(CryptoError::Backend)?;
    result[16..].copy_from_slice(&tag[..16]);
    Ok(result)
}

pub fn authenticate<H: Sha256Backend>(
    hash: &mut H,
    root: &[u8; 32],
    owner: ApplicationId,
    algorithm: SignatureAlgorithm,
    usage: u8,
    nonce: &[u8; 16],
    handle: &[u8; 32],
) -> Result<ObjectId, CryptoError> {
    let header = AssetHeader::decode(handle)?;
    let expected = bind(hash, root, owner, header.object, algorithm, usage, nonce)?;
    let difference = expected
        .iter()
        .zip(handle)
        .fold(0u8, |d, (a, b)| d | (a ^ b));
    if difference != 0 {
        return Err(CryptoError::Denied);
    }
    Ok(header.object)
}
