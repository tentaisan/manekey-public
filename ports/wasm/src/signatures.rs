// SPDX-License-Identifier: AGPL-3.0-only

use manekey::{
    crypto_service::{PortableSignatures, SignatureAlgorithm, SignatureBackend},
    ctaphid::{
        credential::CredentialAlgorithm,
        credential_signature::{
            CredentialSignatureBackend, CredentialSignatureError, SeedPrfSignature,
        },
        entropy::EntropySource,
        key_store::{AdditionalSignaturePrivateKeyStore, FlashPrivateKeyStore},
        pqc_signature::SoftwareMlDsa44,
    },
};
use zeroize::Zeroizing;

const COSE_EDDSA: i32 = -8;
const COSE_ML_DSA_65: i32 = -49;
const COSE_ML_DSA_87: i32 = -50;

type Extra<K, const ALG: i32> =
    AdditionalSignaturePrivateKeyStore<K, SeedPrfSignature<Portable<ALG>>>;
pub type Keys = Extra<
    Extra<
        Extra<
            AdditionalSignaturePrivateKeyStore<
                FlashPrivateKeyStore,
                SeedPrfSignature<SoftwareMlDsa44>,
            >,
            COSE_EDDSA,
        >,
        COSE_ML_DSA_65,
    >,
    COSE_ML_DSA_87,
>;

pub fn keys() -> Keys {
    let keys = AdditionalSignaturePrivateKeyStore::new(
        FlashPrivateKeyStore,
        SeedPrfSignature(SoftwareMlDsa44),
    );
    let keys =
        AdditionalSignaturePrivateKeyStore::new(keys, SeedPrfSignature(Portable::<COSE_EDDSA>));
    let keys =
        AdditionalSignaturePrivateKeyStore::new(keys, SeedPrfSignature(Portable::<COSE_ML_DSA_65>));
    AdditionalSignaturePrivateKeyStore::new(keys, SeedPrfSignature(Portable::<COSE_ML_DSA_87>))
}

pub struct Portable<const ALG: i32>;

impl<const ALG: i32> Portable<ALG> {
    const ALGORITHM: SignatureAlgorithm = match ALG {
        COSE_EDDSA => SignatureAlgorithm::Ed25519,
        COSE_ML_DSA_65 => SignatureAlgorithm::MlDsa65,
        COSE_ML_DSA_87 => SignatureAlgorithm::MlDsa87,
        _ => panic!("Unsupported portable signature"),
    };
}

impl<const ALG: i32> CredentialSignatureBackend for Portable<ALG> {
    fn algorithm(&self) -> CredentialAlgorithm {
        CredentialAlgorithm::from_cose_algorithm(ALG.into()).expect("known signature")
    }

    fn create_key_material(
        &mut self,
        entropy: &mut dyn EntropySource,
    ) -> Result<[u8; 32], CredentialSignatureError> {
        let mut seed = Zeroizing::new([0; 32]);
        PortableSignatures
            .generate_key(Self::ALGORITHM, entropy, &mut seed[..])
            .map_err(|_| CredentialSignatureError::EntropyUnavailable)?;
        Ok(*seed)
    }

    fn public_key<'a>(
        &mut self,
        key: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], CredentialSignatureError> {
        let used = PortableSignatures
            .public_key(Self::ALGORITHM, key, output)
            .map_err(|_| CredentialSignatureError::InvalidPublicKey)?;
        Ok(&output[..used])
    }

    fn write_public_key_cose<'a>(
        &mut self,
        key: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], CredentialSignatureError> {
        let mut public = [0; SignatureAlgorithm::MlDsa87.public_key_max()];
        let public = self.public_key(key, &mut public)?;
        let used = PortableSignatures
            .public_key_cose(Self::ALGORITHM, public, output)
            .map_err(|_| CredentialSignatureError::BufferTooSmall)?;
        Ok(&output[..used])
    }

    fn sign<'a>(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], CredentialSignatureError> {
        // CTAP concatenates authenticator data and a 32-byte client hash.
        let mut message = [0; 3104];
        let mut used = 0usize;
        for part in parts {
            let end = used
                .checked_add(part.len())
                .ok_or(CredentialSignatureError::BufferTooSmall)?;
            message
                .get_mut(used..end)
                .ok_or(CredentialSignatureError::BufferTooSmall)?
                .copy_from_slice(part);
            used = end;
        }
        let used = PortableSignatures
            .sign(Self::ALGORITHM, key, &message[..used], output)
            .map_err(|_| CredentialSignatureError::BackendFailure)?;
        Ok(&output[..used])
    }
}
