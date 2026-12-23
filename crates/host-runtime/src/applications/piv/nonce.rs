use super::*;
use manekey::crypto_service::nonce::{NonceRange, NonceStore};

const LEDGER: u16 = 0xf201;
const HEADER: &[u8; 4] = b"PNC1";
const ENTRY: usize = 44;
const MAX_ENTRIES: usize = 16;

impl NonceStore for HostPivBackend {
    fn reserve(&mut self, reference: &[u8; 32], count: u64) -> Result<NonceRange, CryptoError> {
        self.ensure().map_err(crypto_error)?;
        if self.store.transaction.is_some() {
            return Err(CryptoError::Busy);
        }
        if count == 0 {
            return Err(CryptoError::Corrupt);
        }
        let mut bytes = match self.store.objects.get(&LEDGER) {
            Some((ObjectKind::PrivateState, value)) => value.clone(),
            Some(_) => return Err(CryptoError::Corrupt),
            None => Zeroizing::new(HEADER.to_vec()),
        };
        if bytes.len() < 4
            || &bytes[..4] != HEADER
            || (bytes.len() - 4) % ENTRY != 0
            || (bytes.len() - 4) / ENTRY > MAX_ENTRIES
        {
            return Err(CryptoError::Corrupt);
        }
        let mut found = None;
        for (i, entry) in bytes[4..].chunks_exact(ENTRY).enumerate() {
            if bytes[4..4 + i * ENTRY]
                .chunks_exact(ENTRY)
                .any(|previous| previous[..32] == entry[..32])
            {
                return Err(CryptoError::Corrupt);
            }
            if &entry[..32] == reference {
                found = Some(4 + i * ENTRY);
            }
        }
        let offset = match found {
            Some(offset) => offset,
            None => {
                if (bytes.len() - 4) / ENTRY == MAX_ENTRIES {
                    return Err(CryptoError::Full);
                }
                let mut prefix = [0; 4];
                rand_bytes(&mut prefix).map_err(|_| CryptoError::Entropy)?;
                let offset = bytes.len();
                bytes.extend_from_slice(reference);
                bytes.extend_from_slice(&prefix);
                bytes.extend_from_slice(&0u64.to_be_bytes());
                offset
            }
        };
        let start = u64::from_be_bytes(bytes[offset + 36..offset + 44].try_into().unwrap());
        let end = start.checked_add(count).ok_or(CryptoError::Full)?;
        bytes[offset + 36..offset + 44].copy_from_slice(&end.to_be_bytes());
        let range = NonceRange::new(
            bytes[offset + 32..offset + 36].try_into().unwrap(),
            start,
            end,
        )?;
        // commit is durable only outside the cancellable APDU checkpoint.
        self.write(
            ApplicationId::Piv,
            ObjectId(LEDGER),
            ObjectKind::PrivateState,
            &bytes,
        )
        .map_err(crypto_error)?;
        Ok(range)
    }
}
