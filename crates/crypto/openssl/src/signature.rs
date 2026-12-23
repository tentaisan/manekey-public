use manekey::{
    crypto_service::entropy::EntropySource,
    crypto_service::{CryptoError, SignatureAlgorithm, SignatureBackend},
    encoding::cbor,
};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    rsa::Padding,
    sign::{Signer, Verifier},
};
use zeroize::{Zeroize, Zeroizing};





#[derive(Default)]
pub struct OpenSslRsa;

pub(super) fn bits(a: SignatureAlgorithm) -> Result<u32, CryptoError> {
    match a {
        SignatureAlgorithm::Rs2562048 => Ok(2048),
        SignatureAlgorithm::Rs2563072 => Ok(3072),
        _ => Err(CryptoError::Unsupported),
    }
}
pub fn private(a: SignatureAlgorithm, bytes: &[u8]) -> Result<PKey<Private>, CryptoError> {
    crate::rsa_material::private(bits(a)?, bytes)
}
pub(super) fn public(a: SignatureAlgorithm, bytes: &[u8]) -> Result<PKey<Public>, CryptoError> {
    if bytes.len() > 512 {
        return Err(CryptoError::InvalidKey);
    }
    let key = PKey::public_key_from_der(bytes).map_err(|_| CryptoError::InvalidKey)?;
    let rsa = key.rsa().map_err(|_| CryptoError::InvalidKey)?;
    if rsa.n().num_bits() != bits(a)? as i32 || rsa.e().to_vec() != [1, 0, 1] {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}
fn copy(bytes: &[u8], output: &mut [u8]) -> Result<usize, CryptoError> {
    output
        .get_mut(..bytes.len())
        .ok_or(CryptoError::BufferTooSmall)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}

impl SignatureBackend for OpenSslRsa {
    fn capabilities(
        &self,
        a: SignatureAlgorithm,
    ) -> Option<manekey::crypto_service::SignatureCapabilities> {
        self.supports(a)
            .then_some(manekey::crypto_service::SignatureCapabilities::software_message(a))
    }
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        bits(a).is_ok()
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        secret: &mut [u8],
    ) -> Result<usize, CryptoError> {
        secret.zeroize();
        if let Ok(bits) = bits(a) {
            let mut probe = Zeroizing::new([0; 32]);
            entropy
                .fill_entropy(&mut probe[..])
                .map_err(|_| CryptoError::Entropy)?;
            probe.zeroize();
            let key = crate::rsa_material::generate(bits)?;
            let der = Zeroizing::new(
                key.private_key_to_pkcs8()
                    .map_err(|_| CryptoError::Backend)?,
            );
            copy(&der, secret)
        } else {
            Err(CryptoError::Unsupported)
        }
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if bits(a).is_ok() {
            copy(
                &private(a, secret)?
                    .public_key_to_der()
                    .map_err(|_| CryptoError::Backend)?,
                output,
            )
        } else {
            Err(CryptoError::Unsupported)
        }
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if bits(a).is_ok() {
            if output.len() < a.signature_len() {
                return Err(CryptoError::BufferTooSmall);
            }
            let key = private(a, secret)?;
            let mut signer =
                Signer::new(MessageDigest::sha256(), &key).map_err(|_| CryptoError::Backend)?;
            signer
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CryptoError::Backend)?;
            signer.update(message).map_err(|_| CryptoError::Backend)?;
            let result = signer.sign(output).map_err(|_| CryptoError::Backend);
            if result.is_err() {
                output.zeroize();
            }
            result
        } else {
            Err(CryptoError::Unsupported)
        }
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), CryptoError> {
        if bits(a).is_ok() {
            if sig.len() != a.signature_len() {
                return Err(CryptoError::InvalidSignature);
            }
            let key = public(a, key)?;
            let mut verifier =
                Verifier::new(MessageDigest::sha256(), &key).map_err(|_| CryptoError::Backend)?;
            verifier
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CryptoError::Backend)?;
            verifier.update(message).map_err(|_| CryptoError::Backend)?;
            if verifier
                .verify(sig)
                .map_err(|_| CryptoError::InvalidSignature)?
            {
                Ok(())
            } else {
                Err(CryptoError::InvalidSignature)
            }
        } else {
            Err(CryptoError::Unsupported)
        }
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.zeroize();
        if bits(a).is_ok() {
            let key = public(a, key)?;
            let rsa = key.rsa().map_err(|_| CryptoError::InvalidKey)?;
            let n = rsa.n().to_vec();
            let e = rsa.e().to_vec();
            let mut w = cbor::Writer::new(output);
            let result = (|| {
                w.write_map_len(4)?;
                w.write_uint(1)?;
                w.write_uint(3)?;
                w.write_uint(3)?;
                w.write_negint(-257)?;
                w.write_negint(-1)?;
                w.write_bytes(&n)?;
                w.write_negint(-2)?;
                w.write_bytes(&e)
            })();
            if result.is_none() {
                drop(w);
                output.zeroize();
                return Err(CryptoError::BufferTooSmall);
            }
            Ok(w.finish().len())
        } else {
            Err(CryptoError::Unsupported)
        }
    }
}
