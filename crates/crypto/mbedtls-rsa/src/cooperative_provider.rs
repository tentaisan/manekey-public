use core::cell::RefCell;
use manekey::crypto_service::{
    CryptoError, SignatureAlgorithm, SignatureBackend, SignatureCapabilities,
    entropy::EntropySource, rsa::RsaPrivateOperations,
};
use zeroize::Zeroize;

use crate::{MbedRsa, generate_key_cooperatively};











pub struct DeadlineProvider<E, C> {
    inner: MbedRsa<E>,
    clock_ms: C,
    timeout_ms: u64,
}

impl<E, C> DeadlineProvider<E, C> {
    pub const fn new(entropy: E, clock_ms: C, timeout_ms: u64) -> Self {
        Self {
            inner: MbedRsa::new(entropy),
            clock_ms,
            timeout_ms,
        }
    }
}

impl<E: EntropySource, C: Fn() -> u64> SignatureBackend for DeadlineProvider<E, C> {
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        self.inner.supports(a)
    }
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        self.inner.capabilities(a)
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {


        let start = (self.clock_ms)();
        let mut expired = false;
        let result = generate_key_cooperatively(a, entropy, out, &mut || {
            let within_deadline = (self.clock_ms)().wrapping_sub(start) < self.timeout_ms;
            if !within_deadline {
                expired = true;
            }
            within_deadline
        });
        let result = match result {
            Err(CryptoError::Denied) if expired => Err(CryptoError::Expired),
            other => other,
        };











        result
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.public_key(a, key, out)
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.sign(a, key, msg, out)
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), CryptoError> {
        self.inner.verify(a, public, msg, sig)
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        public: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.public_key_cose(a, public, out)
    }
}

impl<E: EntropySource, C: Fn() -> u64> RsaPrivateOperations for DeadlineProvider<E, C> {
    fn private_block(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.private_block(a, key, input, out)
    }
    fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.sign_digest_info(a, key, input, out)
    }
    fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.decrypt_pkcs1v15(a, key, input, out)
    }
    fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.sign_pss256(a, key, input, out)
    }
    fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.inner.public_modulus(a, key, out)
    }
}






pub struct CooperativeProvider<E, P> {
    inner: MbedRsa<E>,
    progress: RefCell<P>,
}

impl<E, P> CooperativeProvider<E, P> {
    pub const fn new(entropy: E, progress: P) -> Self {
        Self {
            inner: MbedRsa::new(entropy),
            progress: RefCell::new(progress),
        }
    }
}

impl<E: EntropySource, P: FnMut() -> bool> CooperativeProvider<E, P> {
    #[cfg(feature = "experimental-exp-mod-core")]
    fn run_v15(
        &self,
        op: u32,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let mut progress = self
            .progress
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        if !progress() {
            return Err(CryptoError::Denied);
        }
        let result = self
            .inner
            .call_v15_progress(op, a, key, input, out, &mut *progress);
        if matches!(result, Err(CryptoError::Denied)) {
            return result;
        }
        if !progress() {
            out.zeroize();
            return Err(CryptoError::Denied);
        }
        if result.is_err() {
            out.zeroize();
        }
        result
    }
    fn run<T>(
        &self,
        output: &mut [u8],
        f: impl FnOnce(&MbedRsa<E>, &mut [u8]) -> Result<T, CryptoError>,
    ) -> Result<T, CryptoError> {
        output.zeroize();
        let mut progress = self
            .progress
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        if !progress() {
            return Err(CryptoError::Denied);
        }
        let result = f(&self.inner, output);
        if !progress() {
            output.zeroize();
            return Err(CryptoError::Denied);
        }
        if result.is_err() {
            output.zeroize();
        }
        result
    }
}

impl<E: EntropySource, P: FnMut() -> bool> SignatureBackend for CooperativeProvider<E, P> {
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        self.inner.supports(a)
    }
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        self.inner.capabilities(a)
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let mut progress = self
            .progress
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        generate_key_cooperatively(a, entropy, out, &mut *progress)
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.run(out, |inner, out| inner.call(1, a, key, &[], &[], out))
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        #[cfg(feature = "experimental-exp-mod-core")]
        {
            self.run_v15(2, a, key, message, out)
        }
        #[cfg(not(feature = "experimental-exp-mod-core"))]
        {
            self.run(out, |inner, out| inner.call(2, a, key, message, &[], out))
        }
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.run(&mut [], |inner, out| {
            inner.call(3, a, key, message, signature, out).map(|_| ())
        })
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        // The existing COSE encoder needs mutable access to the provider.
        out.zeroize();
        let mut progress = self
            .progress
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        if !progress() {
            return Err(CryptoError::Denied);
        }
        let result = self.inner.public_key_cose(a, key, out);
        if !progress() {
            out.zeroize();
            return Err(CryptoError::Denied);
        }
        if result.is_err() {
            out.zeroize();
        }
        result
    }
}

#[cfg(not(feature = "experimental-exp-mod-core"))]
macro_rules! private_operation {
    ($name:ident) => {
        fn $name(
            &self,
            a: SignatureAlgorithm,
            key: &[u8],
            input: &[u8],
            out: &mut [u8],
        ) -> Result<usize, CryptoError> {
            self.run(out, |inner, out| inner.$name(a, key, input, out))
        }
    };
}

impl<E: EntropySource, P: FnMut() -> bool> RsaPrivateOperations for CooperativeProvider<E, P> {
    #[cfg(not(feature = "experimental-exp-mod-core"))]
    private_operation!(private_block);
    #[cfg(not(feature = "experimental-exp-mod-core"))]
    private_operation!(sign_digest_info);
    #[cfg(feature = "experimental-exp-mod-core")]
    fn private_block(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.run_v15(5, a, key, input, out)
    }
    #[cfg(feature = "experimental-exp-mod-core")]
    fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {


        let result = self.run_v15(6, a, key, input, out);











        result
    }
    #[cfg(not(feature = "experimental-exp-mod-core"))]
    private_operation!(decrypt_pkcs1v15);
    #[cfg(feature = "experimental-exp-mod-core")]
    fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.run_v15(7, a, key, input, out)
    }
    #[cfg(not(feature = "experimental-exp-mod-core"))]
    private_operation!(sign_pss256);
    #[cfg(feature = "experimental-exp-mod-core")]
    fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.run_v15(4, a, key, input, out)
    }
    fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.run(out, |inner, out| inner.public_modulus(a, key, out))
    }
}
