

use super::{CryptoError, KeyStorageCapabilities, SignatureAlgorithm, SignatureBackend};
use crate::application::{ApplicationId, ObjectId};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Support {
    #[default]
    Unknown,
    Unsupported,
    Supported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationObservation {
    Succeeded,
    Unsupported,
    Denied,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityAlignment {
    Confirmed,
    Unverified,
    Mismatch,
}


pub const fn compare_support(
    declared: Support,
    observed: OperationObservation,
) -> CapabilityAlignment {
    use CapabilityAlignment::*;
    use OperationObservation::*;
    match (declared, observed) {
        (Support::Supported, Succeeded) | (Support::Unsupported, Unsupported) => Confirmed,
        (Support::Supported, Unsupported) | (Support::Unsupported, Succeeded) => Mismatch,
        _ => Unverified,
    }
}
impl Support {
    pub const fn known(value: bool) -> Self {
        if value {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VerificationRequirement {
    #[default]
    Unknown,
    None,
    PerSession,
    PerOperation,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlgorithmCapabilities<A> {
    pub algorithm: A,
    pub generate: Support,
    pub bind_existing: Support,
    pub public_key: Support,
    pub sign_message: Support,
    pub sign_prehash: Support,
    pub agree: Support,
    pub derive: Support,
    pub encapsulate: Support,
    pub decapsulate: Support,
    pub seal: Support,
    pub open: Support,
    pub export_secret: Support,
}
impl<A> AlgorithmCapabilities<A> {
    pub const fn unknown(algorithm: A) -> Self {
        Self {
            algorithm,
            generate: Support::Unknown,
            bind_existing: Support::Unknown,
            public_key: Support::Unknown,
            sign_message: Support::Unknown,
            sign_prehash: Support::Unknown,
            agree: Support::Unknown,
            derive: Support::Unknown,
            encapsulate: Support::Unknown,
            decapsulate: Support::Unknown,
            seal: Support::Unknown,
            open: Support::Unknown,
            export_secret: Support::Unknown,
        }
    }
}


#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StorageProtection {
    pub persistent: Support,
    pub secret_cpu_visible: Support,
    pub hardware_wrap: Support,
    pub export_secret: Support,
}
impl From<KeyStorageCapabilities> for StorageProtection {
    fn from(value: KeyStorageCapabilities) -> Self {
        Self {
            persistent: Support::known(value.persistent),
            secret_cpu_visible: Support::known(value.secret_cpu_visible),
            hardware_wrap: Support::known(value.hardware_wrap),
            export_secret: Support::known(value.export_secret),
        }
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyPolicy {
    pub owner: ApplicationId,
    pub object: ObjectId,
    pub pin: VerificationRequirement,
    pub touch: VerificationRequirement,
    pub update: Support,
    pub delete: Support,
    pub reversible_configuration: Support,
    pub protection: StorageProtection,
}
impl KeyPolicy {
    pub const fn unknown(owner: ApplicationId, object: ObjectId) -> Self {
        Self {
            owner,
            object,
            pin: VerificationRequirement::Unknown,
            touch: VerificationRequirement::Unknown,
            update: Support::Unknown,
            delete: Support::Unknown,
            reversible_configuration: Support::Unknown,
            protection: StorageProtection {
                persistent: Support::Unknown,
                secret_cpu_visible: Support::Unknown,
                hardware_wrap: Support::Unknown,
                export_secret: Support::Unknown,
            },
        }
    }
}


pub fn describe_signature<B: SignatureBackend>(
    backend: &B,
    algorithm: SignatureAlgorithm,
) -> Result<Option<AlgorithmCapabilities<SignatureAlgorithm>>, CryptoError> {
    let Some(value) = backend.capabilities(algorithm) else {
        return Ok(None);
    };
    if value.algorithm != algorithm {
        return Err(CryptoError::Corrupt);
    }
    let mut descriptor = AlgorithmCapabilities::unknown(algorithm);
    descriptor.generate = Support::known(value.generate);
    descriptor.sign_message = Support::known(value.sign_message);
    descriptor.sign_prehash = Support::known(value.sign_prehash);
    descriptor.export_secret = Support::known(value.export_secret);
    Ok(Some(descriptor))
}
