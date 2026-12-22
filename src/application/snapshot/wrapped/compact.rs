





use super::{Banks, COMMIT, INNER, OUTER};
use crate::{
    application::{ObjectError, snapshot::SnapshotStorage},
    crypto_service::key_wrap::{self, OpaqueAes256Blocks},
};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"MKCMP001";
const ONCE_MAGIC: &[u8; 8] = b"MKCMPO01";

pub struct Compact<B, K, const N: usize, const WRITE_ONCE: bool = false> {
    banks: B,
    key: K,
    context: [u8; 8],
    active: Option<usize>,
    sequence: u64,
    loaded: bool,
    poisoned: bool,
}

impl<B: Banks, K: OpaqueAes256Blocks, const N: usize, const WRITE_ONCE: bool>
    Compact<B, K, N, WRITE_ONCE>
{
    pub fn new(banks: B, key: K, context: [u8; 8]) -> Self {
        Self {
            banks,
            key,
            context,
            active: None,
            sequence: 0,
            loaded: false,
            poisoned: false,
        }
    }

    fn blank(&mut self) -> Result<bool, ObjectError> {
        let mut bytes = [0; 256];
        for bank in 0..2 {
            for offset in (0..N).step_by(bytes.len()) {
                let len = (N - offset).min(bytes.len());
                self.banks.read(bank, offset, &mut bytes[..len])?;
                if bytes[..len].iter().any(|byte| *byte != 0xff) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn magic() -> &'static [u8; 8] {
        if WRITE_ONCE { ONCE_MAGIC } else { MAGIC }
    }

    fn cipher_len(header: &[u8; OUTER]) -> Result<usize, ObjectError> {
        let bytes = if WRITE_ONCE {
            if header[12..16] != [0xff; 4] || header[20..24] != [0xff; 4] {
                return Err(ObjectError::Corrupt);
            }
            &header[16..20]
        } else {
            if header[16..24] != [0xff; 8] {
                return Err(ObjectError::Corrupt);
            }
            &header[12..16]
        };
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    }
}

impl<B: Banks, K: OpaqueAes256Blocks, const N: usize, const WRITE_ONCE: bool> SnapshotStorage
    for Compact<B, K, N, WRITE_ONCE>
{
    #[cfg(feature = "object-snapshot-heap")]
    fn prepare_load_size_hint(&mut self) -> Option<usize> {
        if self.poisoned || self.loaded || N < OUTER + INNER + 8 || N > u32::MAX as usize {
            return None;
        }
        let mut maximum = 0;
        for bank in 0..2 {
            let mut header = [0; OUTER];
            self.banks.read(bank, 0, &mut header).ok()?;
            if &header[8..12] != COMMIT {
                continue;
            }
            if &header[..8] != Self::magic() {
                return None;
            }
            let length = Self::cipher_len(&header).ok()?;
            if length < INNER + 8 || length % 8 != 0 || length > N - OUTER {
                return None;
            }
            maximum = maximum.max(length - 8 - INNER);
        }
        Some(maximum)
    }

    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        output.zeroize();
        let result = (|| {
            if self.poisoned || self.loaded {
                return Err(ObjectError::Io);
            }
            if N < OUTER + INNER + 8 || N > u32::MAX as usize {
                return Err(ObjectError::Full);
            }
            self.poisoned = true;
            if self.blank()? {
                self.loaded = true;
                self.poisoned = false;
                return Ok(None);
            }
            let mut selected = None;
            let mut sequence = 0;
            let mut length = 0;
            for bank in 0..2 {
                let mut header = [0; OUTER];
                self.banks.read(bank, 0, &mut header)?;
                // Legacy key/paired journals commit at offset 16, not offset 8.
                // Never treat such a committed foreign owner as a torn blank bank.
                if &header[..8] != Self::magic() && &header[16..20] == COMMIT {
                    return Err(ObjectError::Corrupt);
                }
                if &header[8..12] != COMMIT {
                    continue;
                }
                if &header[..8] != Self::magic() {
                    return Err(ObjectError::Corrupt);
                }
                let cipher_len = Self::cipher_len(&header)?;
                if cipher_len < INNER + 8 || cipher_len % 8 != 0 || cipher_len > N - OUTER {
                    return Err(ObjectError::Corrupt);
                }
                let mut cipher = super::super::allocate_payload(cipher_len)?;
                self.banks.read(bank, OUTER, &mut cipher)?;
                key_wrap::unwrap_in_place(&mut self.key, &mut cipher)
                    .map_err(|_| ObjectError::Corrupt)?;
                let plain = &cipher[8..];
                let mut tail = [0; 256];
                for offset in (OUTER + cipher_len..N).step_by(tail.len()) {
                    let count = (N - offset).min(tail.len());
                    self.banks.read(bank, offset, &mut tail[..count])?;
                    if tail[..count].iter().any(|byte| *byte != 0xff) {
                        return Err(ObjectError::Corrupt);
                    }
                }
                let seq = u64::from_le_bytes(plain[8..16].try_into().unwrap());
                let len = u32::from_le_bytes(plain[16..20].try_into().unwrap()) as usize;
                if &plain[..8] != Self::magic()
                    || plain[20..28] != self.context
                    || plain[28..32] != [0; 4]
                    || seq == 0
                    || len > plain.len() - INNER
                    || (INNER + len + 7) / 8 * 8 != plain.len()
                    || plain[INNER + len..].iter().any(|b| *b != 0)
                    || (selected.is_some() && seq == sequence)
                {
                    return Err(ObjectError::Corrupt);
                }
                if selected.is_none() || seq > sequence {
                    output.zeroize();
                    if output.len() >= len {
                        output[..len].copy_from_slice(&plain[INNER..INNER + len]);
                    }
                    selected = Some(bank);
                    sequence = seq;
                    length = len;
                }
            }
            if selected.is_none() {
                return Err(ObjectError::Corrupt);
            }
            if output.len() < length {
                return Err(ObjectError::BufferTooSmall);
            }
            self.active = selected;
            self.sequence = sequence;
            self.loaded = true;
            self.poisoned = false;
            Ok(Some(length))
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }

    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        if self.poisoned || !self.loaded {
            return Err(ObjectError::Io);
        }
        let plain_len = INNER
            .checked_add(snapshot.len())
            .and_then(|v| v.checked_add(7))
            .map(|v| v / 8 * 8)
            .ok_or(ObjectError::Full)?;
        let cipher_len = plain_len.checked_add(8).ok_or(ObjectError::Full)?;
        if N < OUTER || cipher_len > N - OUTER || snapshot.len() > u32::MAX as usize {
            return Err(ObjectError::Full);
        }
        let sequence = self.sequence.checked_add(1).ok_or(ObjectError::Full)?;
        let bank = self.active.map_or(0, |active| 1 - active);
        let mut cipher = super::super::allocate_payload(cipher_len)?;
        let plain = &mut cipher[8..];
        plain[..8].copy_from_slice(Self::magic());
        plain[8..16].copy_from_slice(&sequence.to_le_bytes());
        plain[16..20].copy_from_slice(&(snapshot.len() as u32).to_le_bytes());
        plain[20..28].copy_from_slice(&self.context);
        plain[INNER..INNER + snapshot.len()].copy_from_slice(snapshot);
        key_wrap::wrap_in_place(&mut self.key, &mut cipher).map_err(|_| ObjectError::Io)?;
        let mut header = [0xff; OUTER];
        header[..8].copy_from_slice(Self::magic());
        if WRITE_ONCE {
            header[16..20].copy_from_slice(&(cipher_len as u32).to_le_bytes());
        } else {
            header[12..16].copy_from_slice(&(cipher_len as u32).to_le_bytes());
        }
        self.poisoned = true;
        self.banks.erase(bank)?;
        if WRITE_ONCE {
            self.banks.program(bank, 0, &header[..8])?;
            self.banks.program(bank, 16, &header[16..24])?;
        } else {
            self.banks.program(bank, 0, &header)?;
        }
        self.banks.program(bank, OUTER, &cipher)?;
        let mut check = [0; 256];
        for offset in (0..N).step_by(check.len()) {
            let len = (N - offset).min(check.len());
            self.banks.read(bank, offset, &mut check[..len])?;
            for (i, actual) in check[..len].iter().enumerate() {
                let at = offset + i;
                let expected = if at < OUTER {
                    header[at]
                } else if at < OUTER + cipher_len {
                    cipher[at - OUTER]
                } else {
                    0xff
                };
                if *actual != expected {
                    return Err(ObjectError::Io);
                }
            }
        }
        if WRITE_ONCE {
            self.banks.program(bank, 8, b"CMIT\xff\xff\xff\xff")?;
        } else {
            self.banks.program(bank, 8, COMMIT)?;
        }
        let mut marker = [0; 4];
        self.banks.read(bank, 8, &mut marker)?;
        if &marker != COMMIT {
            return Err(ObjectError::Io);
        }
        self.active = Some(bank);
        self.sequence = sequence;
        self.poisoned = false;
        Ok(())
    }
}
