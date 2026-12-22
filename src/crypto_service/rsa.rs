
use super::{CryptoError, SignatureAlgorithm, SignatureBackend};
use core::cell::RefCell;
use zeroize::Zeroize;

// Keeps public-fixture APDU scheduling visibly incompatible with product images.










#[cfg(feature = "restartable-rsa-private")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartablePrivateOperation {
    PrivateBlock,
    SignDigestInfo,
    DecryptPkcs1v15,
    SignPss256,
}


#[cfg(feature = "restartable-rsa-private")]
pub const RESTARTABLE_PRIVATE_APDU_BUDGET: usize = 8;


#[cfg(feature = "restartable-rsa-keygen")]
pub const RESTARTABLE_GENERATION_APDU_BUDGET: usize = 8;





pub struct CheckedRsa<R, P> {
    inner: R,
    checkpoint: RefCell<P>,
}

impl<R, P> CheckedRsa<R, P> {
    pub const fn new(inner: R, checkpoint: P) -> Self {
        Self {
            inner,
            checkpoint: RefCell::new(checkpoint),
        }
    }
}




#[cfg(all(
    feature = "restartable-rsa-keygen",
    feature = "restartable-rsa-private"
))]
pub struct RestartableOnlyRsa<R>(R);

#[cfg(all(
    feature = "restartable-rsa-keygen",
    feature = "restartable-rsa-private"
))]
impl<R> RestartableOnlyRsa<R> {
    pub const fn new(inner: R) -> Self {
        Self(inner)
    }
}

#[cfg(all(
    feature = "restartable-rsa-keygen",
    feature = "restartable-rsa-private"
))]
impl<R: RsaPrivateOperations> SignatureBackend for RestartableOnlyRsa<R> {
    fn supports(&self, algorithm: SignatureAlgorithm) -> bool {
        self.0.supports(algorithm)
            && self.0.supports_restartable_generation(algorithm)
            && [
                RestartablePrivateOperation::PrivateBlock,
                RestartablePrivateOperation::SignDigestInfo,
                RestartablePrivateOperation::DecryptPkcs1v15,
            ]
            .iter()
            .all(|&op| self.0.supports_restartable_private(algorithm, op))
    }
    fn capabilities(&self, algorithm: SignatureAlgorithm) -> Option<super::SignatureCapabilities> {
        if !self.supports(algorithm) {
            return None;
        }
        self.0.capabilities(algorithm).map(|mut caps| {
            // SignatureBackend exposes synchronous methods, which this adapter denies.
            caps.generate = false;
            caps.sign_message = false;
            caps.sign_prehash = false;
            caps
        })
    }
    fn generate_key(
        &mut self,
        _: SignatureAlgorithm,
        _: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn public_key(
        &mut self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.0.public_key(algorithm, key, out)
    }
    fn sign(
        &mut self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn verify(
        &mut self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.0.verify(algorithm, key, input, signature)
    }
    fn public_key_cose(
        &mut self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.0.public_key_cose(algorithm, key, out)
    }
}

#[cfg(all(
    feature = "restartable-rsa-keygen",
    feature = "restartable-rsa-private"
))]
impl<R: RsaPrivateOperations> RsaPrivateOperations for RestartableOnlyRsa<R> {
    fn supports_restartable_generation(&self, algorithm: SignatureAlgorithm) -> bool {
        self.0.supports_restartable_generation(algorithm)
    }
    fn supports_restartable_private(
        &self,
        algorithm: SignatureAlgorithm,
        operation: RestartablePrivateOperation,
    ) -> bool {
        self.0.supports_restartable_private(algorithm, operation)
    }
    fn begin_restartable_generation(
        &mut self,
        algorithm: SignatureAlgorithm,
    ) -> Result<bool, CryptoError> {
        match self.0.begin_restartable_generation(algorithm) {
            Ok(true) => Ok(true),
            Ok(false) => Err(CryptoError::Unsupported),
            Err(CryptoError::Busy) => Err(CryptoError::Busy),
            Err(error) => {
                self.0.cancel_restartable_generation();
                Err(error)
            }
        }
    }
    fn poll_restartable_generation(
        &mut self,
        entropy: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        out.zeroize();
        let result = self.0.poll_restartable_generation(entropy, out, budget);
        if !matches!(result, Ok(Some(n)) if n <= out.len()) {
            out.zeroize();
        }
        if let Ok(Some(n)) = result {
            if n > out.len() {
                self.0.cancel_restartable_generation();
                return Err(CryptoError::BufferTooSmall);
            }
        }
        if let Ok(Some(n)) = result {
            out[n..].zeroize();
        }
        if result.is_err() {
            self.0.cancel_restartable_generation();
        }
        result
    }
    fn cancel_restartable_generation(&mut self) {
        self.0.cancel_restartable_generation();
    }
    fn begin_restartable_private(
        &mut self,
        algorithm: SignatureAlgorithm,
        operation: RestartablePrivateOperation,
        key: &[u8],
        input: &[u8],
    ) -> Result<bool, CryptoError> {
        match self
            .0
            .begin_restartable_private(algorithm, operation, key, input)
        {
            Ok(true) => Ok(true),
            Ok(false) => Err(CryptoError::Unsupported),
            Err(CryptoError::Busy) => Err(CryptoError::Busy),
            Err(error) => {
                self.0.cancel_restartable_private();
                Err(error)
            }
        }
    }
    fn poll_restartable_private(
        &mut self,
        entropy: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        out.zeroize();
        let result = self.0.poll_restartable_private(entropy, out, budget);
        if !matches!(result, Ok(Some(n)) if n <= out.len()) {
            out.zeroize();
        }
        if let Ok(Some(n)) = result {
            if n > out.len() {
                self.0.cancel_restartable_private();
                return Err(CryptoError::BufferTooSmall);
            }
        }
        if let Ok(Some(n)) = result {
            out[n..].zeroize();
        }
        if result.is_err() {
            self.0.cancel_restartable_private();
        }
        result
    }
    fn cancel_restartable_private(&mut self) {
        self.0.cancel_restartable_private();
    }
    fn private_block(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn sign_digest_info(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn decrypt_pkcs1v15(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn sign_pss256(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        Err(CryptoError::Unsupported)
    }
    fn public_modulus(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.0.public_modulus(algorithm, key, out)
    }
}

fn checked<T>(
    checkpoint: &RefCell<impl FnMut() -> bool>,
    output: &mut [u8],
    f: impl FnOnce(&mut [u8]) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    output.zeroize();
    let mut checkpoint = checkpoint.try_borrow_mut().map_err(|_| CryptoError::Busy)?;
    if !checkpoint() {
        return Err(CryptoError::Denied);
    }
    let result = f(output);
    if !checkpoint() {
        output.zeroize();
        return Err(CryptoError::Denied);
    }
    if result.is_err() {
        output.zeroize();
    }
    result
}

#[cfg(any(
    feature = "restartable-rsa-keygen",
    feature = "restartable-rsa-private"
))]
fn checked_pending(
    checkpoint: &RefCell<impl FnMut() -> bool>,
    output: &mut [u8],
    f: impl FnOnce(&mut [u8]) -> Result<Option<usize>, CryptoError>,
) -> Result<Option<usize>, CryptoError> {
    let result = checked(checkpoint, output, f);
    if matches!(result, Ok(Some(n)) if n > output.len()) {
        output.zeroize();
        return Err(CryptoError::BufferTooSmall);
    }
    if !matches!(result, Ok(Some(_))) {
        output.zeroize();
    }
    result
}

impl<R: RsaPrivateOperations, P: FnMut() -> bool> SignatureBackend for CheckedRsa<R, P> {
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        self.inner.supports(a)
    }
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<super::SignatureCapabilities> {
        self.inner.capabilities(a)
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        e: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        checked(&self.checkpoint, out, |out| {
            self.inner.generate_key(a, e, out)
        })
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        checked(&self.checkpoint, out, |out| {
            self.inner.public_key(a, key, out)
        })
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        checked(&self.checkpoint, out, |out| {
            self.inner.sign(a, key, input, out)
        })
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        checked(&self.checkpoint, &mut [], |_| {
            self.inner.verify(a, key, input, signature)
        })
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        checked(&self.checkpoint, out, |out| {
            self.inner.public_key_cose(a, key, out)
        })
    }
}

macro_rules! checked_private {
    ($name:ident) => {
        fn $name(
            &self,
            a: SignatureAlgorithm,
            key: &[u8],
            input: &[u8],
            out: &mut [u8],
        ) -> Result<usize, CryptoError> {
            checked(&self.checkpoint, out, |out| {
                self.inner.$name(a, key, input, out)
            })
        }
    };
}
impl<R: RsaPrivateOperations, P: FnMut() -> bool> RsaPrivateOperations for CheckedRsa<R, P> {
    #[cfg(feature = "restartable-rsa-keygen")]
    fn supports_restartable_generation(&self, algorithm: SignatureAlgorithm) -> bool {
        self.inner.supports_restartable_generation(algorithm)
    }
    #[cfg(feature = "restartable-rsa-private")]
    fn supports_restartable_private(
        &self,
        algorithm: SignatureAlgorithm,
        operation: RestartablePrivateOperation,
    ) -> bool {
        self.inner
            .supports_restartable_private(algorithm, operation)
    }
    #[cfg(feature = "restartable-rsa-keygen")]
    fn begin_restartable_generation(
        &mut self,
        algorithm: SignatureAlgorithm,
    ) -> Result<bool, CryptoError> {
        let mut checkpoint = self
            .checkpoint
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        if !checkpoint() {
            return Err(CryptoError::Denied);
        }
        let result = self.inner.begin_restartable_generation(algorithm);
        // Busy belongs to an existing owner, not the request just attempted.
        if result == Err(CryptoError::Busy) {
            return result;
        }
        if !checkpoint() {
            self.inner.cancel_restartable_generation();
            return Err(CryptoError::Denied);
        }
        if result.is_err() {
            self.inner.cancel_restartable_generation();
        }
        result
    }


    #[cfg(feature = "restartable-rsa-keygen")]
    fn poll_restartable_generation(
        &mut self,
        entropy: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        let result = checked_pending(&self.checkpoint, out, |out| {
            self.inner.poll_restartable_generation(entropy, out, budget)
        });
        if result.is_err() {
            self.inner.cancel_restartable_generation();
        }
        result
    }
    #[cfg(feature = "restartable-rsa-keygen")]
    fn cancel_restartable_generation(&mut self) {
        self.inner.cancel_restartable_generation();
    }
    #[cfg(feature = "restartable-rsa-private")]
    fn begin_restartable_private(
        &mut self,
        algorithm: SignatureAlgorithm,
        operation: RestartablePrivateOperation,
        key: &[u8],
        input: &[u8],
    ) -> Result<bool, CryptoError> {
        let mut checkpoint = self
            .checkpoint
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        if !checkpoint() {
            return Err(CryptoError::Denied);
        }
        let result = self
            .inner
            .begin_restartable_private(algorithm, operation, key, input);
        if result == Err(CryptoError::Busy) {
            return result;
        }
        if !checkpoint() {
            self.inner.cancel_restartable_private();
            return Err(CryptoError::Denied);
        }
        if result.is_err() {
            self.inner.cancel_restartable_private();
        }
        result
    }
    #[cfg(feature = "restartable-rsa-private")]
    fn poll_restartable_private(
        &mut self,
        entropy: &mut dyn super::entropy::EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        let result = checked_pending(&self.checkpoint, out, |out| {
            self.inner.poll_restartable_private(entropy, out, budget)
        });
        if result.is_err() {
            self.inner.cancel_restartable_private();
        }
        result
    }
    #[cfg(feature = "restartable-rsa-private")]
    fn cancel_restartable_private(&mut self) {
        self.inner.cancel_restartable_private();
    }
    checked_private!(private_block);
    checked_private!(sign_digest_info);
    checked_private!(decrypt_pkcs1v15);
    checked_private!(sign_pss256);
    fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        checked(&self.checkpoint, out, |out| {
            self.inner.public_modulus(a, key, out)
        })
    }
}

pub trait RsaPrivateOperations: SignatureBackend {


    #[cfg(feature = "restartable-rsa-keygen")]
    fn supports_restartable_generation(&self, _: SignatureAlgorithm) -> bool {
        false
    }

    #[cfg(feature = "restartable-rsa-private")]
    fn supports_restartable_private(
        &self,
        _: SignatureAlgorithm,
        _: RestartablePrivateOperation,
    ) -> bool {
        false
    }


    #[cfg(feature = "restartable-rsa-keygen")]
    fn begin_restartable_generation(&mut self, _: SignatureAlgorithm) -> Result<bool, CryptoError> {
        Ok(false)
    }
    #[cfg(feature = "restartable-rsa-keygen")]
    fn poll_restartable_generation(
        &mut self,
        _: &mut dyn super::entropy::EntropySource,
        _: &mut [u8],
        _: usize,
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    #[cfg(feature = "restartable-rsa-keygen")]
    fn cancel_restartable_generation(&mut self) {}


    #[cfg(feature = "restartable-rsa-private")]
    fn begin_restartable_private(
        &mut self,
        _: SignatureAlgorithm,
        _: RestartablePrivateOperation,
        _: &[u8],
        _: &[u8],
    ) -> Result<bool, CryptoError> {
        Ok(false)
    }





    #[cfg(feature = "restartable-rsa-private")]
    fn poll_restartable_private(
        &mut self,
        _: &mut dyn super::entropy::EntropySource,
        _: &mut [u8],
        _: usize,
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    #[cfg(feature = "restartable-rsa-private")]
    fn cancel_restartable_private(&mut self) {}
    fn private_block(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn sign_digest_info(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn decrypt_pkcs1v15(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn sign_pss256(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn public_modulus(
        &self,
        algorithm: SignatureAlgorithm,
        key: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
}

pub struct NoRsa;
impl SignatureBackend for NoRsa {
    fn supports(&self, _: SignatureAlgorithm) -> bool {
        false
    }
    fn generate_key(
        &mut self,
        _: SignatureAlgorithm,
        _: &mut dyn crate::crypto_service::entropy::EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn public_key(
        &mut self,
        _: SignatureAlgorithm,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn sign(
        &mut self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn verify(
        &mut self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}
impl RsaPrivateOperations for NoRsa {
    fn private_block(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn sign_digest_info(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn decrypt_pkcs1v15(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn sign_pss256(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn public_modulus(
        &self,
        _: SignatureAlgorithm,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.fill(0);
        Err(CryptoError::Unsupported)
    }
}
