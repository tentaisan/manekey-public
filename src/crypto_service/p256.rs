
#[cfg(feature = "p256-external-sign")]
pub use p256::ecdsa::Signature as P256Signature;
use subtle::{ConstantTimeEq, ConstantTimeLess};



pub fn verify_raw_prehash(
    public: &[u8; 64],
    digest: &[u8; 32],
    raw: &[u8; 64],
) -> Result<p256::ecdsa::Signature, super::CryptoError> {
    use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

    let mut point = [4; 65];
    point[1..].copy_from_slice(public);
    let key = VerifyingKey::from_sec1_bytes(&point).map_err(|_| super::CryptoError::InvalidKey)?;
    let signature = Signature::from_slice(raw).map_err(|_| super::CryptoError::InvalidSignature)?;
    key.verify_prehash(digest, &signature)
        .map_err(|_| super::CryptoError::InvalidSignature)?;
    Ok(signature)
}


#[cfg(feature = "p256-scalar-signing")]
#[inline(never)]
pub(crate) fn sign_prehash(
    key: &[u8; 32],
    digest: &[u8],
) -> Result<p256::ecdsa::Signature, super::CryptoError> {
    use p256::{NistP256, SecretKey};
    use sha2::Sha256;

    let key = SecretKey::from_slice(key).map_err(|_| super::CryptoError::InvalidKey)?;
    Ok(ecdsa::hazmat::sign_prehashed_rfc6979::<NistP256, Sha256>(
        &key.to_nonzero_scalar(),
        digest,
        &[],
    )
    .0)
}























#[cfg(feature = "p256-external-point")]
pub trait P256PointOperations: Sync {
    fn public_key(&self, scalar: &[u8; 32], out: &mut [u8; 65]) -> Result<(), ()>;
    fn ecdh(&self, scalar: &[u8; 32], peer: &[u8; 65], out: &mut [u8; 32]) -> Result<(), ()>;
}



#[cfg(feature = "p256-external-sign")]
pub trait P256PrehashSigner: Sync {
    fn sign(&self, scalar: &[u8; 32], digest: &[u8]) -> Result<P256Signature, super::CryptoError>;
}




#[cfg(feature = "p256-compact-card-provider")]
pub(crate) mod compact_card {
    use super::super::CryptoError;
    use p256::ecdsa::Signature;
    use zeroize::Zeroizing;

    unsafe extern "C" {
        fn manekey_compact_p256_public(key: *const u8, out: *mut u8) -> i32;
        fn manekey_compact_p256_ecdh(key: *const u8, point: *const u8, out: *mut u8) -> i32;
        fn manekey_compact_p256_sign(
            key: *const u8,
            digest: *const u8,
            digest_len: usize,
            out: *mut u8,
        ) -> i32;
    }

    pub fn public_key(key: &[u8; 32], out: &mut [u8; 65]) -> Result<(), CryptoError> {
        // The provider receives separate fixed-size input and output arrays.
        match unsafe { manekey_compact_p256_public(key.as_ptr(), out.as_mut_ptr()) } {
            0 => Ok(()),
            _ => Err(CryptoError::InvalidKey),
        }
    }

    pub fn ecdh(key: &[u8; 32], peer: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let Ok(peer) = <&[u8; 65]>::try_from(peer) else {
            return Err(CryptoError::InvalidSignature);
        };
        // The provider validates the uncompressed point before scalar multiplication.
        match unsafe { manekey_compact_p256_ecdh(key.as_ptr(), peer.as_ptr(), out.as_mut_ptr()) } {
            0 => Ok(()),
            -2 => Err(CryptoError::InvalidSignature),
            _ => Err(CryptoError::InvalidKey),
        }
    }

    pub fn sign_der<'a>(
        key: &[u8; 32],
        digest: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], CryptoError> {
        let mut raw = Zeroizing::new([0; 64]);
        sign_raw(key, digest, &mut raw)?;
        let signature = Signature::from_slice(&raw[..]).map_err(|_| CryptoError::Backend)?;
        crate::ctaphid::crypto::encode_es256_der(&signature, out)
            .map_err(|_| CryptoError::BufferTooSmall)
    }

    pub fn sign_raw(key: &[u8; 32], digest: &[u8], raw: &mut [u8; 64]) -> Result<(), CryptoError> {
        // Both card callers restrict accepted digest lengths before entering here.
        match unsafe {
            manekey_compact_p256_sign(
                key.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                raw.as_mut_ptr(),
            )
        } {
            0 => Ok(()),
            -3 => Err(CryptoError::InvalidKey),
            _ => Err(CryptoError::Entropy),
        }
    }
}


#[cfg(feature = "p256-external-point")]
pub fn p256_public_point_is_valid(point: &[u8; 65]) -> bool {
    point[0] == 4 && p256::PublicKey::from_sec1_bytes(point).is_ok()
}





















pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

pub fn p256_private_scalar_is_valid(private_key: &[u8; 32]) -> bool {
    let mut nonzero = 0u8;
    let mut less = subtle::Choice::from(0);
    let mut greater = subtle::Choice::from(0);
    for (candidate, order) in private_key.iter().zip(P256_ORDER) {
        nonzero |= *candidate;
        let undecided = !(less | greater);
        less |= undecided & candidate.ct_lt(&order);
        greater |= undecided & order.ct_lt(candidate);
    }

    bool::from(!nonzero.ct_eq(&0) & less)
}
