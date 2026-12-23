
#[cfg(all(feature = "hse-es256-candidate", target_arch = "arm", not(feature = "hse-es256-offline-arm")))]
compile_error!("HSE ES256 candidate is host-only");
#[cfg(all(feature = "hse-es256-offline-arm", not(target_arch = "arm")))]
compile_error!("offline Arm HSE backend requires an Arm target");

#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm", not(any()                                          )))]
core::arch::global_asm!(".global __ManeKeyHseBackendUnqualified", ".equ __ManeKeyHseBackendUnqualified, 1");



use manekey::{
    crypto_service::p256::verify_raw_prehash,
    ctaphid::{
        crypto::{Es256Backend, Es256Error, encode_es256_der},
        hash::sha256_digest_parts,
    },
};
use p256::ecdsa::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;








pub unsafe trait RawP256 {
    fn public_key(&mut self, private: &[u8; 32]) -> Result<[u8; 64], ()>;
    fn sign_digest(&mut self, private: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64], ()>;
}



#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]
pub struct OfflineRaw;

#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]
unsafe extern "C" {
    fn manekey_mg24_plain_sign_candidate(private: *const u8, digest: *const u8, out: *mut u8) -> i32;
}

#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]


unsafe impl RawP256 for OfflineRaw {
    fn public_key(&mut self, private: &[u8; 32]) -> Result<[u8; 64], ()> {
        let key = SigningKey::from_slice(private).map_err(|_| ())?;
        key.verifying_key().to_sec1_point(false).as_bytes()[1..].try_into().map_err(|_| ())
    }
    fn sign_digest(&mut self, private: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64], ()> {
        let mut out = [0u8; 64];
        if unsafe { manekey_mg24_plain_sign_candidate(private.as_ptr(), digest.as_ptr(), out.as_mut_ptr()) } == 1 {
            Ok(out)
        } else {
            Err(())
        }
    }
}



#[cfg(all(feature = "hse-es256-offline-arm", target_arch = "arm"))]
pub fn offline_public_self_test() -> bool {
    let mut key = [0u8; 32];
    key[31] = 1;
    let mut signature = [0u8; 72];
    let mut candidate = Candidate::new(OfflineRaw);
    candidate.sign_webauthn_der(&key, b"MG24 HSE public self-test", &[0x42; 32], &mut signature).is_ok()
}

pub struct Candidate<S> {
    backend: S,
    stopped: bool,
}

impl<S> Candidate<S> {
    pub fn new(backend: S) -> Self {
        Self {
            backend,
            stopped: false,
        }
    }
}

impl<S: RawP256> Candidate<S> {
    fn public(&mut self, private: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Es256Error> {
        if self.stopped {
            return Err(Es256Error::HardwareUnavailable);
        }
        if !manekey::crypto_service::p256::p256_private_scalar_is_valid(private) {
            return Err(Es256Error::InvalidPrivateKey);
        }
        let public = match self.backend.public_key(private) {
            Ok(value) => value,
            Err(()) => {
                self.stopped = true;
                return Err(Es256Error::HardwareUnavailable);
            }
        };
        let mut point = [4; 65];
        point[1..].copy_from_slice(&public);
        let expected =
            SigningKey::from_slice(private).map_err(|_| Es256Error::InvalidPrivateKey)?;
        if VerifyingKey::from_sec1_bytes(&point).is_err()
            || expected.verifying_key().to_sec1_point(false).as_bytes() != point
        {
            self.stopped = true;
            return Err(Es256Error::HardwareUnavailable);
        }
        Ok((
            public[..32].try_into().unwrap(),
            public[32..].try_into().unwrap(),
        ))
    }

    fn sign_hash<'a>(
        &mut self,
        private: &[u8; 32],
        digest: &[u8; 32],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        out.fill(0);
        let (x, y) = self.public(private)?;
        let raw = match self.backend.sign_digest(private, digest) {
            Ok(raw) => Zeroizing::new(raw),
            Err(()) => {
                self.stopped = true;
                return Err(Es256Error::HardwareUnavailable);
            }
        };
        let mut public = [0; 64];
        public[..32].copy_from_slice(&x);
        public[32..].copy_from_slice(&y);
        let Ok(signature) = verify_raw_prehash(&public, digest, &raw) else {
            self.stopped = true;
            return Err(Es256Error::HardwareUnavailable);
        };
        encode_es256_der(&signature, out)
    }
}

impl<S: RawP256> Es256Backend for Candidate<S> {
    fn public_key_xy(&mut self, private: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Es256Error> {
        self.public(private)
    }
    fn sign_der<'a>(
        &mut self,
        private: &[u8; 32],
        message: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        self.sign_hash(private, &sha256_digest_parts(&[message]), out)
    }
    fn sign_webauthn_der<'a>(
        &mut self,
        private: &[u8; 32],
        auth: &[u8],
        client: &[u8; 32],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        self.sign_hash(private, &sha256_digest_parts(&[auth, client]), out)
    }
}
