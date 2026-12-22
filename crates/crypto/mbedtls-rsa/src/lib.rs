
#![no_std]
extern crate alloc;

#[cfg(all(feature = "experimental-cortex-m33-dsp", target_arch = "arm"))]
core::arch::global_asm!(".global __ManeKeyRsaM33DspUnqualified", ".equ __ManeKeyRsaM33DspUnqualified, 1");

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::{
    cell::RefCell,
    ffi::{c_int, c_void},
};
use manekey::{
    crypto_service::entropy::EntropySource,
    crypto_service::{CryptoError, SignatureAlgorithm, SignatureBackend, SignatureCapabilities},
    encoding::cbor,
};
use zeroize::Zeroize;

#[cfg(feature = "cooperative-provider")]
mod cooperative_provider;
#[cfg(feature = "cooperative-provider")]
pub use cooperative_provider::{CooperativeProvider, DeadlineProvider};

const HEADER: usize = 16;

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_mbed_calloc(count: usize, size: usize) -> *mut c_void {




    let Some(length) = count.checked_mul(size).and_then(|n| n.checked_add(HEADER)) else {
        return core::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(length, HEADER) else {
        return core::ptr::null_mut();
    };
    // C allocations have a private aligned length prefix, owned until the matching free.
    let pointer = unsafe { alloc_zeroed(layout) };
    if pointer.is_null() {
        return core::ptr::null_mut();
    }


    unsafe {
        pointer.cast::<usize>().write(length);
        pointer.add(HEADER).cast()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_mbed_free(pointer: *mut c_void) {
    if pointer.is_null() {
        return;
    }
    // Only this adapter's calloc pointers are passed by the pinned C configuration.
    let base = unsafe { pointer.cast::<u8>().sub(HEADER) };
    let length = unsafe { base.cast::<usize>().read() };


    unsafe { core::slice::from_raw_parts_mut(base, length) }.zeroize();


    unsafe {
        dealloc(base, Layout::from_size_align_unchecked(length, HEADER));
    }
}

struct Random<'a> {
    entropy: &'a mut dyn EntropySource,
    failed: bool,
}































unsafe extern "C" fn random(context: *mut c_void, output: *mut u8, length: usize) -> c_int {
    // The stack-owned context and library output are valid for this synchronous callback.
    let state = unsafe { &mut *context.cast::<Random<'_>>() };
    let output = unsafe { core::slice::from_raw_parts_mut(output, length) };
    if state.entropy.fill_entropy(output).is_err() {
        output.zeroize();
        state.failed = true;
        -1
    } else {
        0
    }
}

unsafe extern "C" {
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn manekey_host_rsa_private_new(
        bits: u32,
        operation: u32,
        key: *const u8,
        key_len: usize,
        input: *const u8,
        input_len: usize,
    ) -> *mut c_void;
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn manekey_host_rsa_private_step(
        state: *mut c_void,
        out: *mut u8,
        capacity: usize,
        budget: usize,
        out_len: *mut usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        context: *mut c_void,
    ) -> c_int;
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn manekey_host_rsa_private_free(state: *mut c_void);
    #[cfg(feature = "experimental-restartable-exp")]
    fn manekey_restartable_keygen_new(bits: u32) -> *mut c_void;
    #[cfg(feature = "experimental-restartable-exp")]
    fn manekey_restartable_keygen_free(state: *mut c_void);
    #[cfg(feature = "experimental-restartable-exp")]
    fn manekey_restartable_keygen_step(
        state: *mut c_void,
        output: *mut u8,
        capacity: usize,
        budget: usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        context: *mut c_void,
    ) -> c_int;
    #[cfg(all(
        feature = "cooperative-provider",
        feature = "experimental-exp-mod-core"
    ))]
    fn manekey_mbed_rsa_v15_progress(
        op: u32,
        bits: u32,
        key: *const u8,
        key_len: usize,
        input: *const u8,
        input_len: usize,
        out: *mut u8,
        capacity: usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        rng_ctx: *mut c_void,
        progress: unsafe extern "C" fn(*mut c_void) -> c_int,
        progress_ctx: *mut c_void,
    ) -> c_int;
    #[cfg(feature = "cooperative-keygen")]
    fn manekey_mbed_rsa_generation_new(bits: u32) -> *mut c_void;
    #[cfg(feature = "cooperative-keygen")]
    fn manekey_mbed_rsa_generation_free(state: *mut c_void);
    #[cfg(feature = "cooperative-keygen")]
    fn manekey_mbed_rsa_generation_step(
        state: *mut c_void,
        output: *mut u8,
        capacity: usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        context: *mut c_void,
        progress: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
        progress_context: *mut c_void,
    ) -> c_int;
    fn manekey_mbed_rsa(
        op: u32,
        bits: u32,
        key: *const u8,
        key_length: usize,
        input: *const u8,
        input_length: usize,
        signature: *const u8,
        signature_length: usize,
        output: *mut u8,
        capacity: usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        context: *mut c_void,
    ) -> c_int;
    fn manekey_mbed_rsa_public(
        op: u32,
        bits: u32,
        key: *const u8,
        key_length: usize,
        input: *const u8,
        input_length: usize,
        signature: *const u8,
        signature_length: usize,
        output: *mut u8,
        capacity: usize,
        rng: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        context: *mut c_void,
    ) -> c_int;
}








#[cfg(feature = "experimental-restartable-exp")]
pub struct RestartableRsaGeneration {
    state: *mut c_void,
}

#[cfg(feature = "experimental-restartable-exp")]
impl RestartableRsaGeneration {
    pub fn new(algorithm: SignatureAlgorithm) -> Result<Self, CryptoError> {
        let state = unsafe { manekey_restartable_keygen_new(bits(algorithm)?) };
        if state.is_null() {
            Err(CryptoError::Busy)
        } else {
            Ok(Self { state })
        }
    }

    pub fn step(
        &mut self,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        out.zeroize();
        if self.state.is_null() {
            return Err(CryptoError::InvalidKey);
        }
        if out.len() < 2048 || budget == 0 {
            self.clear();
            return Err(if budget == 0 {
                CryptoError::Denied
            } else {
                CryptoError::BufferTooSmall
            });
        }
        let mut random_state = Random {
            entropy,
            failed: false,
        };
        let result = unsafe {
            manekey_restartable_keygen_step(
                self.state,
                out.as_mut_ptr(),
                out.len(),
                budget,
                random,
                (&mut random_state as *mut Random<'_>).cast(),
            )
        };
        if result < 0 || random_state.failed || result as usize > out.len() {
            out.zeroize();
            self.clear();
            return Err(if random_state.failed {
                CryptoError::Entropy
            } else {
                CryptoError::InvalidKey
            });
        }
        if result == 0 {
            return Ok(None);
        }
        out[result as usize..].zeroize();
        self.clear();
        Ok(Some(result as usize))
    }

    fn clear(&mut self) {
        unsafe { manekey_restartable_keygen_free(self.state) };
        self.state = core::ptr::null_mut();
    }
}

#[cfg(feature = "experimental-restartable-exp")]
impl Drop for RestartableRsaGeneration {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(all(feature = "cooperative-keygen", feature = "experimental-exp-mod-core"))]
struct GenerationProgress<'a> {
    callback: &'a mut dyn FnMut() -> bool,
    cancelled: bool,
}

#[cfg(all(feature = "cooperative-keygen", feature = "experimental-exp-mod-core"))]
unsafe extern "C" fn generation_progress(context: *mut c_void) -> c_int {







    // The synchronous C call owns this exclusive stack context until it returns.
    let progress = unsafe { &mut *context.cast::<GenerationProgress<'_>>() };
    if progress.cancelled || !(progress.callback)() {
        progress.cancelled = true;
        -1
    } else {
        0
    }
}




#[cfg(feature = "cooperative-keygen")]
pub struct CooperativeRsaGeneration {
    state: *mut c_void,
}

#[cfg(feature = "cooperative-keygen")]
impl CooperativeRsaGeneration {
    pub fn new(algorithm: SignatureAlgorithm) -> Result<Self, CryptoError> {
        let bits = bits(algorithm)?;







        let state = unsafe { manekey_mbed_rsa_generation_new(bits) };
        if state.is_null() {
            return Err(CryptoError::Busy);
        }
        Ok(Self { state })
    }



    pub fn step(
        &mut self,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<Option<usize>, CryptoError> {
        self.step_inner(entropy, out, None)
    }

    fn step_inner(
        &mut self,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
        progress: Option<&mut dyn FnMut() -> bool>,
    ) -> Result<Option<usize>, CryptoError> {
        out.zeroize();
        if self.state.is_null() {
            return Err(CryptoError::InvalidKey);
        }
        if out.len() < 2048 {
            self.clear();
            return Err(CryptoError::BufferTooSmall);
        }











        let mut random_state = Random {
            entropy,
            failed: false,
        };
        #[cfg(feature = "experimental-exp-mod-core")]
        let mut progress_state = progress.map(|callback| GenerationProgress {
            callback,
            cancelled: false,
        });
        #[cfg(feature = "experimental-exp-mod-core")]
        let (progress_fn, progress_context) = match progress_state.as_mut() {
            Some(state) => (
                Some(generation_progress as unsafe extern "C" fn(*mut c_void) -> c_int),
                (state as *mut GenerationProgress<'_>).cast(),
            ),
            None => (None, core::ptr::null_mut()),
        };
        #[cfg(not(feature = "experimental-exp-mod-core"))]
        let (progress_fn, progress_context) = {
            let _ = progress;
            (None, core::ptr::null_mut())
        };
        let result = unsafe {
            manekey_mbed_rsa_generation_step(
                self.state,
                out.as_mut_ptr(),
                out.len(),
                random,
                (&mut random_state as *mut Random<'_>).cast(),
                progress_fn,
                progress_context,
            )
        };
        #[cfg(feature = "experimental-exp-mod-core")]
        let cancelled = progress_state.as_ref().is_some_and(|state| state.cancelled);
        #[cfg(not(feature = "experimental-exp-mod-core"))]
        let cancelled = false;
        if result < 0 || random_state.failed || result as usize > out.len() {
            out.zeroize();
            self.clear();
            return Err(if cancelled {
                CryptoError::Denied
            } else if random_state.failed {
                CryptoError::Entropy
            } else {
                CryptoError::InvalidKey
            });
        }
        if result == 0 {
            return Ok(None);
        }
        out[result as usize..].zeroize();
        self.clear();
        Ok(Some(result as usize))
    }

    fn clear(&mut self) {
        unsafe { manekey_mbed_rsa_generation_free(self.state) };
        self.state = core::ptr::null_mut();
    }
}

#[cfg(feature = "cooperative-keygen")]
impl Drop for CooperativeRsaGeneration {
    fn drop(&mut self) {
        self.clear();
    }
}










#[cfg(feature = "cooperative-keygen")]
pub fn generate_key_cooperatively(
    algorithm: SignatureAlgorithm,
    entropy: &mut dyn EntropySource,
    out: &mut [u8],
    progress: &mut dyn FnMut() -> bool,
) -> Result<usize, CryptoError> {
    out.zeroize();
    if out.len() < 2048 {
        return Err(CryptoError::BufferTooSmall);
    }
    let mut generation = CooperativeRsaGeneration::new(algorithm)?;
    loop {
        if !progress() {
            out.zeroize();
            return Err(CryptoError::Denied);
        }
        if let Some(len) = generation.step_inner(entropy, out, Some(progress))? {
            if !progress() {
                out.zeroize();
                return Err(CryptoError::Denied);
            }
            return Ok(len);
        }
    }
}

fn bits(algorithm: SignatureAlgorithm) -> Result<u32, CryptoError> {
    match algorithm {
        SignatureAlgorithm::Rs2562048 => Ok(2048),
        #[cfg(not(feature = "limit-rsa-2048"))]
        SignatureAlgorithm::Rs2563072 => Ok(3072),
        _ => Err(CryptoError::Unsupported),
    }
}

fn invoke<const PUBLIC_ONLY: bool>(
    op: u32,
    algorithm: SignatureAlgorithm,
    key: &[u8],
    input: &[u8],
    signature: &[u8],
    output: &mut [u8],
    entropy: &mut dyn EntropySource,
) -> Result<usize, CryptoError> {
    output.zeroize();
    let bits = bits(algorithm)?;
    if key.len() > 8192 {
        return Err(CryptoError::InvalidKey);
    }
    if op == 0 && output.len() < 2048 {
        return Err(CryptoError::BufferTooSmall);
    }
    if op == 1 && output.len() < bits as usize / 8 + 38 {
        return Err(CryptoError::BufferTooSmall);
    }
    if matches!(op, 2 | 4 | 5 | 6 | 7 | 8 | 9) && output.len() < bits as usize / 8 {
        return Err(CryptoError::BufferTooSmall);
    }
    let mut state = Random {
        entropy,
        failed: false,
    };
    // All slices/context remain exclusively borrowed until the pinned synchronous C call returns.
    let result = unsafe {
        let operation = if PUBLIC_ONLY {
            manekey_mbed_rsa_public
        } else {
            manekey_mbed_rsa
        };
        operation(
            op,
            bits,
            key.as_ptr(),
            key.len(),
            input.as_ptr(),
            input.len(),
            signature.as_ptr(),
            signature.len(),
            output.as_mut_ptr(),
            output.len(),
            random,
            (&mut state as *mut Random<'_>).cast(),
        )
    };
    if result < 0 || state.failed || result as usize > output.len() {
        output.zeroize();
        return Err(if state.failed {
            CryptoError::Entropy
        } else if result == -1 {
            CryptoError::InvalidKey
        } else if result == -2 {
            CryptoError::BufferTooSmall
        } else {
            CryptoError::InvalidSignature
        });
    }
    output[result as usize..].zeroize();
    Ok(result as usize)
}

#[cfg(any(
    any()                                ,
    any()                                ,
    feature = "experimental-private-embedded"
))]
struct ExperimentalPrivate(*mut c_void);

#[cfg(any(
    any()                                ,
    any()                                ,
    feature = "experimental-private-embedded"
))]
impl Drop for ExperimentalPrivate {
    fn drop(&mut self) {
        unsafe { manekey_host_rsa_private_free(self.0) };
    }
}

pub struct MbedRsa<E> {
    entropy: RefCell<E>,
    #[cfg(feature = "experimental-restartable-exp")]
    generation: Option<RestartableRsaGeneration>,
    #[cfg(feature = "experimental-restartable-exp")]
    restartable_enabled: bool,
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    private: Option<ExperimentalPrivate>,
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    private_enabled: bool,
}
impl<E> MbedRsa<E> {
    pub const fn new(entropy: E) -> Self {
        Self {
            entropy: RefCell::new(entropy),
            #[cfg(feature = "experimental-restartable-exp")]
            generation: None,
            #[cfg(feature = "experimental-restartable-exp")]
            restartable_enabled: false,
            #[cfg(any(
                any()                                ,
                any()                                ,
                feature = "experimental-private-embedded"
            ))]
            private: None,
            #[cfg(any(
                any()                                ,
                any()                                ,
                feature = "experimental-private-embedded"
            ))]
            private_enabled: false,
        }
    }

    #[cfg(feature = "experimental-restartable-exp")]
    pub const fn with_restartable_keygen(mut self) -> Self {
        self.restartable_enabled = true;
        self
    }

    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    pub const fn with_restartable_private(mut self) -> Self {
        self.private_enabled = true;
        self
    }
}
impl<E: EntropySource> MbedRsa<E> {
    #[cfg(all(
        feature = "cooperative-provider",
        feature = "experimental-exp-mod-core"
    ))]
    fn call_v15_progress(
        &self,
        op: u32,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
        callback: &mut dyn FnMut() -> bool,
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let bits = bits(a)?;
        if key.len() > 8192 {
            return Err(CryptoError::InvalidKey);
        }
        if out.len() < bits as usize / 8 {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut entropy = self
            .entropy
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        let mut random_state = Random {
            entropy: &mut *entropy,
            failed: false,
        };
        let mut state = GenerationProgress {
            callback,
            cancelled: false,
        };
        let result = unsafe {
            manekey_mbed_rsa_v15_progress(
                op,
                bits,
                key.as_ptr(),
                key.len(),
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                out.len(),
                random,
                (&mut random_state as *mut Random<'_>).cast(),
                generation_progress,
                (&mut state as *mut GenerationProgress<'_>).cast(),
            )
        };
        if state.cancelled || random_state.failed || result < 0 || result as usize > out.len() {
            out.zeroize();
            return Err(if state.cancelled {
                CryptoError::Denied
            } else if random_state.failed {
                CryptoError::Entropy
            } else if result == -1 {
                CryptoError::InvalidKey
            } else {
                CryptoError::InvalidSignature
            });
        }
        out[result as usize..].zeroize();
        Ok(result as usize)
    }
    fn call(
        &self,
        op: u32,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        signature: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let mut entropy = self
            .entropy
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        invoke::<false>(op, a, key, input, signature, out, &mut *entropy)
    }
    fn call_public(
        &self,
        op: u32,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        signature: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let mut entropy = self
            .entropy
            .try_borrow_mut()
            .map_err(|_| CryptoError::Busy)?;
        invoke::<true>(op, a, key, input, signature, out, &mut *entropy)
    }
    pub fn private_block(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call(5, a, key, input, &[], out)
    }
    pub fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call(6, a, key, input, &[], out)
    }
    pub fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call(7, a, key, input, &[], out)
    }
    pub fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call(4, a, key, input, &[], out)
    }
    pub fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call_public(8, a, key, &[], &[], out)
    }
}
impl<E: EntropySource> SignatureBackend for MbedRsa<E> {
    fn supports(&self, a: SignatureAlgorithm) -> bool {
        bits(a).is_ok()
    }
    fn capabilities(&self, a: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        self.supports(a)
            .then_some(SignatureCapabilities::software_message(a))
    }
    fn generate_key(
        &mut self,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        invoke::<false>(0, a, &[], &[], &[], out, entropy)
    }
    fn public_key(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call_public(1, a, key, &[], &[], out)
    }
    fn sign(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.call(2, a, key, message, &[], out)
    }
    fn verify(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.call_public(3, a, key, message, signature, &mut [])
            .map(|_| ())
    }
    fn public_key_cose(
        &mut self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        out.zeroize();
        let mut modulus = [0; 384];
        let n = self.call_public(9, a, key, &[], &[], &mut modulus)?;
        let mut writer = cbor::Writer::new(out);
        let result = (|| {
            writer.write_map_len(4)?;
            writer.write_uint(1)?;
            writer.write_uint(3)?;
            writer.write_uint(3)?;
            writer.write_negint(-257)?;
            writer.write_negint(-1)?;
            writer.write_bytes(&modulus[..n])?;
            writer.write_negint(-2)?;
            writer.write_bytes(&[1, 0, 1])
        })();
        if result.is_none() {
            drop(writer);
            out.zeroize();
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(writer.finish().len())
    }
}

impl<E: EntropySource> manekey::crypto_service::rsa::RsaPrivateOperations for MbedRsa<E> {
    #[cfg(feature = "experimental-restartable-exp")]
    fn supports_restartable_generation(&self, algorithm: SignatureAlgorithm) -> bool {
        self.restartable_enabled && self.supports(algorithm)
    }
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn supports_restartable_private(
        &self,
        algorithm: SignatureAlgorithm,
        operation: manekey::crypto_service::rsa::RestartablePrivateOperation,
    ) -> bool {
        use manekey::crypto_service::rsa::RestartablePrivateOperation;
        self.private_enabled
            && self.supports(algorithm)
            && matches!(
                operation,
                RestartablePrivateOperation::PrivateBlock
                    | RestartablePrivateOperation::SignDigestInfo
                    | RestartablePrivateOperation::DecryptPkcs1v15
            )
    }
    #[cfg(feature = "experimental-restartable-exp")]
    fn begin_restartable_generation(
        &mut self,
        algorithm: SignatureAlgorithm,
    ) -> Result<bool, CryptoError> {
        #[cfg(any(
            any()                                ,
            any()                                ,
            feature = "experimental-private-embedded"
        ))]
        if self.private.is_some() {
            return Err(CryptoError::Busy);
        }
        if self.generation.is_some() {
            return Err(CryptoError::Busy);
        }
        if !self.restartable_enabled {
            return Ok(false);
        }
        self.generation = Some(RestartableRsaGeneration::new(algorithm)?);
        Ok(true)
    }
    #[cfg(feature = "experimental-restartable-exp")]
    fn poll_restartable_generation(
        &mut self,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        let result = self
            .generation
            .as_mut()
            .ok_or(CryptoError::InvalidKey)?
            .step(entropy, out, budget);
        if !matches!(result, Ok(None)) {
            self.generation = None;
        }
        result
    }
    #[cfg(feature = "experimental-restartable-exp")]
    fn cancel_restartable_generation(&mut self) {
        self.generation = None;
    }
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn begin_restartable_private(
        &mut self,
        algorithm: SignatureAlgorithm,
        operation: manekey::crypto_service::rsa::RestartablePrivateOperation,
        key: &[u8],
        input: &[u8],
    ) -> Result<bool, CryptoError> {
        use manekey::crypto_service::rsa::RestartablePrivateOperation;
        if self.private.is_some() || self.generation.is_some() {
            return Err(CryptoError::Busy);
        }
        if !self.private_enabled {
            return Ok(false);
        }
        let op = match operation {
            RestartablePrivateOperation::PrivateBlock => 5,
            RestartablePrivateOperation::SignDigestInfo => 6,
            RestartablePrivateOperation::DecryptPkcs1v15 => 7,
            _ => return Ok(false),
        };
        if key.len() > 8192 {
            return Err(CryptoError::InvalidKey);
        }
        let ptr = unsafe {
            manekey_host_rsa_private_new(
                bits(algorithm)?,
                op,
                key.as_ptr(),
                key.len(),
                input.as_ptr(),
                input.len(),
            )
        };
        if ptr.is_null() {
            return Err(CryptoError::Backend);
        }
        self.private = Some(ExperimentalPrivate(ptr));
        Ok(true)
    }
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn poll_restartable_private(
        &mut self,
        entropy: &mut dyn EntropySource,
        out: &mut [u8],
        budget: usize,
    ) -> Result<Option<usize>, CryptoError> {
        out.zeroize();
        let Some(state) = self.private.as_mut() else {
            return Err(CryptoError::InvalidKey);
        };
        let mut length = 0usize;
        let mut random_state = Random {
            entropy,
            failed: false,
        };
        let rc = unsafe {
            manekey_host_rsa_private_step(
                state.0,
                out.as_mut_ptr(),
                out.len(),
                budget,
                &mut length,
                random,
                (&mut random_state as *mut Random<'_>).cast(),
            )
        };
        if random_state.failed {
            out.zeroize();
            self.private = None;
            return Err(CryptoError::Entropy);
        }
        match rc {
            0 => {
                out.zeroize();
                Ok(None)
            }
            1 if length <= out.len() => {
                out[length..].zeroize();
                self.private = None;
                Ok(Some(length))
            }
            _ => {
                out.zeroize();
                self.private = None;
                Err(CryptoError::Backend)
            }
        }
    }
    #[cfg(any(
        any()                                ,
        any()                                ,
        feature = "experimental-private-embedded"
    ))]
    fn cancel_restartable_private(&mut self) {
        self.private = None;
    }
    fn private_block(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.private_block(a, key, input, out)
    }
    fn sign_digest_info(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.sign_digest_info(a, key, input, out)
    }
    fn decrypt_pkcs1v15(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.decrypt_pkcs1v15(a, key, input, out)
    }
    fn sign_pss256(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.sign_pss256(a, key, input, out)
    }
    fn public_modulus(
        &self,
        a: SignatureAlgorithm,
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.public_modulus(a, key, out)
    }
}
