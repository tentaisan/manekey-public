

use self::entropy::EntropySource;
use crate::encoding::cbor;
pub mod aes;
pub mod entropy;
pub mod hash;
pub mod hmac;
#[cfg(feature = "key-wrap")]
pub mod key_wrap;
pub mod p256;

pub mod asset_handle;
pub mod capabilities;




pub mod exchange_assets;


pub mod kdf;
pub mod key_establishment;
pub mod key_provider;
pub mod nonce;
pub mod pending;
pub mod rsa;


pub mod ssh_signature;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyStorageCapabilities {
    pub private_asset_max: usize,
    pub public_object_max: usize,
    pub persistent: bool,
    pub secret_cpu_visible: bool,
    pub hardware_wrap: bool,
    pub export_secret: bool,
}


pub trait SignatureAssets {
    fn supports_algorithm(&self, _algorithm: SignatureAlgorithm) -> bool {
        false
    }
    fn algorithm_for(
        &self,
        _owner: crate::application::ApplicationId,
        _handle: &[u8; 32],
    ) -> Result<SignatureAlgorithm, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn public_key_cose(
        &mut self,
        _owner: crate::application::ApplicationId,
        _algorithm: SignatureAlgorithm,
        _handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        output.fill(0);
        Err(CryptoError::Unsupported)
    }
    fn storage_capabilities(&self) -> KeyStorageCapabilities;


    fn protection_for(
        &self,
        owner: crate::application::ApplicationId,
        handle: &[u8; 32],
    ) -> Result<capabilities::StorageProtection, CryptoError> {
        self.algorithm_for(owner, handle)?;
        Ok(capabilities::StorageProtection::default())
    }
    fn create(
        &mut self,
        owner: crate::application::ApplicationId,
        object: crate::application::ObjectId,
        algorithm: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
    ) -> Result<[u8; 32], CryptoError>;
    fn public_key(
        &mut self,
        owner: crate::application::ApplicationId,
        algorithm: SignatureAlgorithm,
        handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn sign_request(
        &mut self,
        session: &crate::authorization::AuthorizationSession,
        grant: crate::authorization::AuthorizationGrant,
        now_ms: u64,
        request: &SigningRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn release(
        &mut self,
        owner: crate::application::ApplicationId,
        algorithm: SignatureAlgorithm,
        handle: &[u8; 32],
    ) -> Result<(), CryptoError>;
    fn reset(&mut self, owner: crate::application::ApplicationId) -> Result<(), CryptoError>;
    fn collect(
        &mut self,
        owner: crate::application::ApplicationId,
        checked_references: &[(SignatureAlgorithm, [u8; 32])],
    ) -> Result<(), CryptoError>;
    fn prf(
        &self,
        owner: crate::application::ApplicationId,
        algorithm: SignatureAlgorithm,
        handle: &[u8; 32],
        verified: bool,
        input: &[u8],
    ) -> Result<[u8; 32], CryptoError>;
}


pub struct SigningRequest<'a> {
    scope: crate::authorization::RequestScope,
    algorithm: SignatureAlgorithm,
    handle: [u8; 32],
    message: &'a [u8],
}
impl<'a> SigningRequest<'a> {
    pub fn new(
        session: &crate::authorization::AuthorizationSession,
        algorithm: SignatureAlgorithm,
        handle: [u8; 32],
        message: &'a [u8],
    ) -> Result<Self, CryptoError> {
        let scope = session.current().ok_or(CryptoError::Denied)?;
        if scope.operation != crate::authorization::Operation::Sign
            || scope.object != Some(asset_handle::AssetHeader::decode(&handle)?.object)
        {
            return Err(CryptoError::Denied);
        }
        Ok(Self {
            scope,
            algorithm,
            handle,
            message,
        })
    }
    pub fn scope(&self) -> crate::authorization::RequestScope {
        self.scope
    }
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
    pub fn handle(&self) -> &[u8; 32] {
        &self.handle
    }
    pub fn message(&self) -> &[u8] {
        self.message
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureCapabilities {
    pub algorithm: SignatureAlgorithm,
    pub public_key_max: usize,
    pub signature_len: usize,
    pub generate: bool,
    pub sign_message: bool,
    pub sign_prehash: bool,
    pub export_secret: bool,
}
impl SignatureCapabilities {
    pub const fn software_message(algorithm: SignatureAlgorithm) -> Self {
        Self {
            algorithm,
            public_key_max: algorithm.public_key_max(),
            signature_len: algorithm.signature_len(),
            generate: true,
            sign_message: true,
            sign_prehash: false,
            export_secret: false,
        }
    }
}

#[cfg(feature = "portable-signatures")]
mod portable;
#[cfg(feature = "portable-signatures")]
pub use portable::PortableSignatures;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {

    Es256,
    Ed25519,
    Rs2562048,
    Rs2563072,
    MlDsa65,
    MlDsa87,
}

impl SignatureAlgorithm {
    pub const fn cose(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::Ed25519 => -8,
            Self::Rs2562048 | Self::Rs2563072 => -257,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }
    pub const fn storage_tag(self) -> u8 {
        match self {
            Self::Es256 => 7,
            Self::Ed25519 => 3,
            Self::Rs2562048 | Self::Rs2563072 => 4,
            Self::MlDsa65 => 5,
            Self::MlDsa87 => 6,
        }
    }
    pub const fn parameter(self) -> u16 {
        match self {
            Self::Rs2562048 => 2048,
            Self::Rs2563072 => 3072,
            _ => 0,
        }
    }
    pub fn from_storage(tag: u8, parameter: u16) -> Option<Self> {
        match (tag, parameter) {
            (7, 0) => Some(Self::Es256),
            (3, 0) => Some(Self::Ed25519),
            (4, 2048) => Some(Self::Rs2562048),
            (4, 3072) => Some(Self::Rs2563072),
            (5, 0) => Some(Self::MlDsa65),
            (6, 0) => Some(Self::MlDsa87),
            _ => None,
        }
    }
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Ed25519 => 64,
            Self::Rs2562048 => 256,
            Self::Rs2563072 => 384,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    pub const fn public_key_max(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Ed25519 => 32,
            Self::Rs2562048 | Self::Rs2563072 => 512,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    Unsupported,
    InvalidKey,
    InvalidSignature,
    BufferTooSmall,
    Entropy,
    Backend,
    Denied,
    Expired,
    Busy,
    Corrupt,
    Io,
    Full,
    Missing,
}


pub trait SignatureBackend {
    fn capabilities(&self, _algorithm: SignatureAlgorithm) -> Option<SignatureCapabilities> {
        None
    }
    fn supports(&self, algorithm: SignatureAlgorithm) -> bool;
    fn generate_key(
        &mut self,
        algorithm: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
        secret: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn public_key(
        &mut self,
        algorithm: SignatureAlgorithm,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        secret: &[u8],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError>;
    fn verify(
        &mut self,
        algorithm: SignatureAlgorithm,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;
    fn public_key_cose(
        &mut self,
        algorithm: SignatureAlgorithm,
        public: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        write_portable_public_key_cose(algorithm, public, output)
    }
}

pub fn write_portable_public_key_cose(
    algorithm: SignatureAlgorithm,
    public: &[u8],
    output: &mut [u8],
) -> Result<usize, CryptoError> {
    use zeroize::Zeroize;
    output.zeroize();
    if algorithm == SignatureAlgorithm::Es256 {
        if public.len() != 64 {
            return Err(CryptoError::InvalidKey);
        }
        let x: &[u8; 32] = public[..32]
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let y: &[u8; 32] = public[32..]
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        return match crate::ctaphid::auth_data::write_cose_key(output, x, y) {
            Some(key) => Ok(key.len()),
            None => {
                output.zeroize();
                Err(CryptoError::BufferTooSmall)
            }
        };
    }
    if matches!(
        algorithm,
        SignatureAlgorithm::Rs2562048 | SignatureAlgorithm::Rs2563072
    ) {
        return Err(CryptoError::Unsupported);
    }
    if public.len() != algorithm.public_key_max() {
        return Err(CryptoError::InvalidKey);
    }
    let mut w = cbor::Writer::new(output);
    let ed = algorithm == SignatureAlgorithm::Ed25519;
    let result = (|| {
        w.write_map_len(if ed { 4 } else { 3 })?;
        w.write_uint(1)?;
        w.write_uint(if ed { 1 } else { 7 })?;
        w.write_uint(3)?;
        w.write_negint(algorithm.cose())?;
        w.write_negint(-1)?;
        if ed {
            w.write_uint(6)?;
            w.write_negint(-2)?;
        }
        w.write_bytes(public)
    })();
    if result.is_none() {
        drop(w);
        output.zeroize();
        return Err(CryptoError::BufferTooSmall);
    }
    Ok(w.finish().len())
}
