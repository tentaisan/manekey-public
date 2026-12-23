

use super::CryptoError;



pub trait NonceStore {
    fn reserve(&mut self, key_reference: &[u8; 32], count: u64) -> Result<NonceRange, CryptoError>;
}

pub struct NonceRange {
    prefix: [u8; 4],
    next: u64,
    end: u64,
}

impl NonceRange {
    pub fn new(prefix: [u8; 4], start: u64, end: u64) -> Result<Self, CryptoError> {
        if start >= end {
            return Err(CryptoError::Corrupt);
        }
        Ok(Self {
            prefix,
            next: start,
            end,
        })
    }
    pub fn next_nonce(&mut self) -> Option<[u8; 12]> {
        if self.next == self.end {
            return None;
        }
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.prefix);
        nonce[4..].copy_from_slice(&self.next.to_be_bytes());
        self.next += 1;
        Some(nonce)
    }
}


pub struct NonceSequence {
    reference: [u8; 32],
    batch: u64,
    range: Option<NonceRange>,
    failed: bool,
}

impl NonceSequence {
    pub fn new(reference: [u8; 32], batch: u64) -> Result<Self, CryptoError> {
        if batch == 0 {
            return Err(CryptoError::Corrupt);
        }
        Ok(Self {
            reference,
            batch,
            range: None,
            failed: false,
        })
    }
    pub fn next_nonce<S: NonceStore>(&mut self, store: &mut S) -> Result<[u8; 12], CryptoError> {
        if self.failed {
            return Err(CryptoError::Io);
        }
        if let Some(nonce) = self.range.as_mut().and_then(NonceRange::next_nonce) {
            return Ok(nonce);
        }
        match store.reserve(&self.reference, self.batch) {
            Ok(mut range) => {
                let nonce = range.next_nonce().ok_or(CryptoError::Corrupt)?;
                self.range = Some(range);
                Ok(nonce)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }
}
