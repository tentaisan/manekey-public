use super::*;
use manekey::crypto_service::capabilities::{
    AlgorithmCapabilities, KeyPolicy, StorageProtection, Support, VerificationRequirement,
};
use manekey::frontend::tlv;


pub struct PivKeyInspection {
    pub slot: Slot,
    pub capabilities: AlgorithmCapabilities<KeyAlgorithm>,
    pub policy: KeyPolicy,
    pub spki_der: Vec<u8>,
    pub spki_sha256: [u8; 32],
    pub jwk_thumbprint_sha256: String,
    pub certificate_sha256: Option<[u8; 32]>,
    pub pkcs11: PivPkcs11Attributes,
}

fn base64url(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn jwk_thumbprint(key: &PKey<Private>, algorithm: KeyAlgorithm) -> Result<String, ObjectError> {
    // Fixed RFC 7638 member order; values are constants or base64url, requiring no JSON escaping.
    let canonical = if algorithm.is_rsa() {
        let rsa = crypto(key.rsa())?;
        format!(
            "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
            base64url(&rsa.e().to_vec()),
            base64url(&rsa.n().to_vec())
        )
    } else {
        let point = public(key, algorithm)?;
        let width = if algorithm == KeyAlgorithm::P384 {
            48
        } else {
            32
        };
        if point.len() != 1 + 2 * width || point[0] != 4 {
            return Err(ObjectError::Corrupt);
        }
        format!(
            "{{\"crv\":\"{}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            if width == 48 { "P-384" } else { "P-256" },
            base64url(&point[1..1 + width]),
            base64url(&point[1 + width..])
        )
    };
    Ok(base64url(&openssl::sha::sha256(canonical.as_bytes())))
}


#[derive(Debug)]
pub struct PivPkcs11Attributes {
    pub sign: bool,
    pub derive: bool,
    pub decrypt: bool,
    pub extractable: bool,
    pub always_authenticate: bool,
    pub allowed_mechanism: u64,
    pub hardware: bool,
}

impl HostPivBackend {
    pub fn key_binding(
        &mut self,
        slot: Slot,
    ) -> Result<manekey::application::key_binding::KeyBinding, ObjectError> {
        let report = self.inspect_key(slot)?;
        Ok(manekey::application::key_binding::KeyBinding {
            owner: ApplicationId::Piv,
            object: key_id(slot),
            spki_sha256: report.spki_sha256,
        })
    }

    pub fn verify_key_binding(
        &mut self,
        slot: Slot,
        expected: &manekey::application::key_binding::KeyBinding,
    ) -> Result<(), ObjectError> {
        if expected.owner != ApplicationId::Piv || expected.object != key_id(slot) {
            return Err(ObjectError::Denied);
        }
        if expected.matches(&self.key_binding(slot)?) {
            Ok(())
        } else {
            Err(ObjectError::Denied)
        }
    }

    pub fn inspect_key(&mut self, slot: Slot) -> Result<PivKeyInspection, ObjectError> {
        if self.store.faulted {
            return Err(ObjectError::Corrupt);
        }
        let (algorithm, key) = self.key(slot)?;
        let spki_der = crypto(key.public_key_to_der())?;
        let certificate_sha256 = match self.store.objects.get(&slot.certificate_object().0) {
            None => None,
            Some((kind, container)) => {
                if *kind != ObjectKind::PublicData {
                    return Err(ObjectError::Corrupt);
                }
                let der = tlv::unique(container, 0x70)
                    .map_err(|_| ObjectError::Corrupt)?
                    .ok_or(ObjectError::Corrupt)?;
                let cert = X509::from_der(der).map_err(|_| ObjectError::Corrupt)?;
                let public = cert.public_key().map_err(|_| ObjectError::Corrupt)?;
                if cert.to_der().map_err(|_| ObjectError::Corrupt)? != der
                    || !key.public_eq(&public)
                {
                    return Err(ObjectError::Corrupt);
                }
                Some(openssl::sha::sha256(der))
            }
        };
        let mut capabilities = AlgorithmCapabilities::unknown(algorithm);
        capabilities.generate = Support::Supported;
        capabilities.bind_existing = Support::Unsupported;
        capabilities.public_key = Support::Supported;
        capabilities.sign_message = Support::Unsupported;
        capabilities.sign_prehash =
            Support::known(!algorithm.is_rsa() && slot != Slot::KeyManagement);
        capabilities.agree = Support::known(!algorithm.is_rsa() && slot == Slot::KeyManagement);
        capabilities.export_secret = Support::Unsupported;
        let policy = KeyPolicy {
            owner: ApplicationId::Piv,
            object: key_id(slot),
            pin: match slot {
                Slot::CardAuthentication => VerificationRequirement::None,
                Slot::Signature => VerificationRequirement::PerOperation,
                _ => VerificationRequirement::PerSession,
            },
            touch: VerificationRequirement::None,
            update: Support::Supported,
            delete: Support::Supported,
            reversible_configuration: Support::Supported,
            protection: StorageProtection {
                persistent: Support::Supported,
                secret_cpu_visible: Support::Supported,
                hardware_wrap: Support::Unsupported,
                export_secret: Support::Unsupported,
            },
        };
        Ok(PivKeyInspection {
            slot,
            capabilities,
            policy,
            spki_sha256: openssl::sha::sha256(&spki_der),
            jwk_thumbprint_sha256: jwk_thumbprint(&key, algorithm)?,
            spki_der,
            certificate_sha256,
            pkcs11: PivPkcs11Attributes {
                sign: slot != Slot::KeyManagement,
                derive: !algorithm.is_rsa() && slot == Slot::KeyManagement,
                decrypt: algorithm.is_rsa() && slot == Slot::KeyManagement,
                extractable: false,
                always_authenticate: policy.pin == VerificationRequirement::PerOperation,
                allowed_mechanism: if algorithm.is_rsa() {
                    0x0003
                } else if slot == Slot::KeyManagement {
                    0x1050
                } else {
                    0x1041
                },
                hardware: false,
            },
        })
    }
}
