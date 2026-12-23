
use super::SnapshotStorage;
#[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
use super::alloc;
use crate::{
    application::ObjectError,
    crypto_service::key_wrap::{self, OpaqueAes256Blocks},
};
use zeroize::Zeroize;
use zeroize::Zeroizing;
#[cfg(feature = "object-snapshot-heap")]
pub mod compact;
pub mod managed;

const OUTER: usize = 24;
const INNER: usize = 32;
const MAGIC: &[u8; 8] = b"MKOBJ001";
const COMMIT: &[u8; 4] = b"CMIT";



pub trait Banks {
    fn read(&mut self, bank: usize, offset: usize, output: &mut [u8]) -> Result<(), ObjectError>;
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError>;
    fn program(&mut self, bank: usize, offset: usize, data: &[u8]) -> Result<(), ObjectError>;
}

pub struct WrappedSnapshot<B, K, const N: usize> {
    banks: B,
    key: K,
    context: [u8; 8],
    active: Option<usize>,
    sequence: u64,
    loaded: bool,
    poisoned: bool,
}

impl<B, K, const N: usize> WrappedSnapshot<B, K, N> {
    pub const fn new(banks: B, key: K, context: [u8; 8]) -> Self {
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

    pub const fn capacity() -> usize {
        N.saturating_sub(OUTER + 8 + INNER)
    }

    fn geometry() -> Result<usize, ObjectError> {
        if N < 72 || N % 8 != 0 || N > u32::MAX as usize {
            return Err(ObjectError::Full);
        }
        Ok(N - OUTER - 8)
    }
}

impl<B: Banks, K: OpaqueAes256Blocks, const N: usize> SnapshotStorage for WrappedSnapshot<B, K, N> {
    #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
    fn load_owned(
        &mut self,
        max: usize,
    ) -> Option<Result<(Zeroizing<alloc::vec::Vec<u8>>, Option<usize>), ObjectError>> {
        Some((|| {
            if self.poisoned || self.loaded {
                return Err(ObjectError::Io);
            }
            self.poisoned = true;
            let plain_len = Self::geometry()?;
            if self.banks_are_blank()? {
                let bytes = super::allocate_payload(8)?;
                self.active = None;
                self.sequence = 0;
                self.loaded = true;
                self.poisoned = false;
                return Ok((bytes, None));
            }
            let mut physical = super::allocate_payload(N)?;
            let mut selected: Option<(usize, u64, usize)> = None;
            let mut last_decoded = None;
            for bank in 0..2 {
                self.banks.read(bank, 0, &mut physical[..])?;
                last_decoded = None;
                if &physical[8..12] != COMMIT {
                    continue;
                }
                let (seq, len) = decode_bank_in_place(
                    &mut self.key,
                    &self.context,
                    &mut physical[..],
                    plain_len,
                )?;
                if selected.is_some_and(|(_, previous, _)| previous == seq) {
                    return Err(ObjectError::Corrupt);
                }
                if selected.is_none_or(|(_, previous, _)| seq > previous) {
                    selected = Some((bank, seq, len));
                }
                last_decoded = Some(bank);
            }
            let (bank, seq, len) = selected.ok_or(ObjectError::Corrupt)?;
            if len > max {
                return Err(ObjectError::BufferTooSmall);
            }
            if last_decoded != Some(bank) {
                self.banks.read(bank, 0, &mut physical[..])?;
                if decode_bank_in_place(&mut self.key, &self.context, &mut physical[..], plain_len)?
                    != (seq, len)
                {
                    return Err(ObjectError::Corrupt);
                }
            }
            physical.copy_within(OUTER + 8 + INNER..OUTER + 8 + INNER + len, 0);
            physical[len..].zeroize();
            physical.truncate(len);
            self.active = Some(bank);
            self.sequence = seq;
            self.loaded = true;
            self.poisoned = false;
            Ok((physical, Some(len)))
        })())
    }

    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        output.zeroize();
        let result = (|| {
            if self.poisoned || self.loaded {
                return Err(ObjectError::Io);
            }
            self.poisoned = true;
            let plain_len = Self::geometry()?;
            if self.banks_are_blank()? {
                self.active = None;
                self.sequence = 0;
                self.loaded = true;
                self.poisoned = false;
                return Ok(None);
            }
            #[cfg(feature = "object-snapshot-heap")]
            let mut physical = super::allocate_payload(N)?;
            #[cfg(not(feature = "object-snapshot-heap"))]
            let mut physical = Zeroizing::new([0; N]);
            let mut active = None;
            let mut length = 0;
            let mut sequence = 0;
            let mut nonblank = false;
            for bank in 0..2 {
                self.banks.read(bank, 0, &mut physical[..])?;
                nonblank |= physical.iter().any(|b| *b != 0xff);
                if &physical[8..12] != COMMIT {
                    continue;
                }
                if &physical[..8] != MAGIC || physical[12..OUTER] != [0xff; 12] {
                    return Err(ObjectError::Corrupt);
                }
                key_wrap::unwrap_in_place(&mut self.key, &mut physical[OUTER..])
                    .map_err(|_| ObjectError::Corrupt)?;
                let plain = &physical[OUTER + 8..];
                let len = u32::from_le_bytes(plain[16..20].try_into().unwrap()) as usize;
                if &plain[..8] != MAGIC
                    || plain[20..28] != self.context
                    || plain[28..32] != [0; 4]
                    || len > Self::capacity()
                    || plain[INNER + len..plain_len].iter().any(|b| *b != 0)
                {
                    return Err(ObjectError::Corrupt);
                }
                let seq = u64::from_le_bytes(plain[8..16].try_into().unwrap());
                if seq == 0 || (active.is_some() && seq == sequence) {
                    return Err(ObjectError::Corrupt);
                }
                if active.is_none() || seq > sequence {
                    output.zeroize();
                    if output.len() >= len {
                        output[..len].copy_from_slice(&plain[INNER..INNER + len]);
                    }
                    active = Some(bank);
                    sequence = seq;
                    length = len;
                }
            }
            if active.is_none() && nonblank {
                return Err(ObjectError::Corrupt);
            }
            if active.is_some() && output.len() < length {
                return Err(ObjectError::BufferTooSmall);
            }
            self.active = active;
            self.sequence = sequence;
            self.loaded = true;
            self.poisoned = false;
            Ok(active.map(|_| length))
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
        Self::geometry()?;
        if snapshot.len() > Self::capacity() {
            return Err(ObjectError::Full);
        }
        #[cfg(feature = "object-snapshot-small-bank-stack-publish")]
        if N <= 1024 {
            return self.publish_with_stack(snapshot);
        }
        #[cfg(feature = "object-snapshot-heap")]
        {
            let mut bytes = super::allocate_payload(N)?;
            self.publish_buffered(snapshot, &mut bytes)
        }
        #[cfg(not(feature = "object-snapshot-heap"))]
        self.publish_with_stack(snapshot)
    }
}

impl<B: Banks, K: OpaqueAes256Blocks, const N: usize> WrappedSnapshot<B, K, N> {
    #[cfg(any(
        not(feature = "object-snapshot-heap"),
        feature = "object-snapshot-small-bank-stack-publish"
    ))]
    #[inline(never)]
    fn publish_with_stack(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        let mut physical = Zeroizing::new([0; N]);
        self.publish_buffered(snapshot, &mut physical[..])
    }

    fn publish_buffered(
        &mut self,
        snapshot: &[u8],
        physical: &mut [u8],
    ) -> Result<(), ObjectError> {
        let sequence = self.sequence.checked_add(1).ok_or(ObjectError::Full)?;
        let bank = self.active.map_or(0, |active| 1 - active);
        physical[..OUTER + 8].fill(0xff);
        physical[..8].copy_from_slice(MAGIC);
        let plain = &mut physical[OUTER + 8..];
        plain.fill(0);
        plain[..8].copy_from_slice(MAGIC);
        plain[8..16].copy_from_slice(&sequence.to_le_bytes());
        plain[16..20].copy_from_slice(&(snapshot.len() as u32).to_le_bytes());
        plain[20..28].copy_from_slice(&self.context);
        plain[INNER..INNER + snapshot.len()].copy_from_slice(snapshot);
        key_wrap::wrap_in_place(&mut self.key, &mut physical[OUTER..])
            .map_err(|_| ObjectError::Io)?;
        self.poisoned = true;
        self.banks.erase(bank)?;
        self.banks.program(bank, 0, &physical[..])?;
        // Verify the complete uncommitted bank before publishing its commit word.
        let mut verified = [0u8; 256];
        for (index, chunk) in physical.chunks(verified.len()).enumerate() {
            let read = &mut verified[..chunk.len()];
            self.banks.read(bank, index * 256, read)?;
            if read != chunk {
                return Err(ObjectError::Io);
            }
        }
        self.banks.program(bank, 8, COMMIT)?;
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

#[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
fn decode_bank_in_place<K: OpaqueAes256Blocks>(
    key: &mut K,
    context: &[u8; 8],
    physical: &mut [u8],
    plain_len: usize,
) -> Result<(u64, usize), ObjectError> {
    if &physical[..8] != MAGIC || &physical[8..12] != COMMIT || physical[12..OUTER] != [0xff; 12] {
        return Err(ObjectError::Corrupt);
    }
    key_wrap::unwrap_in_place(key, &mut physical[OUTER..]).map_err(|_| ObjectError::Corrupt)?;
    let plain = &physical[OUTER + 8..];
    let len = u32::from_le_bytes(plain[16..20].try_into().unwrap()) as usize;
    let seq = u64::from_le_bytes(plain[8..16].try_into().unwrap());
    if &plain[..8] != MAGIC
        || &plain[20..28] != context
        || plain[28..32] != [0; 4]
        || len > plain_len - INNER
        || plain[INNER + len..plain_len].iter().any(|b| *b != 0)
        || seq == 0
    {
        return Err(ObjectError::Corrupt);
    }
    Ok((seq, len))
}

impl<B: Banks, K, const N: usize> WrappedSnapshot<B, K, N> {
    #[inline(never)]
    fn banks_are_blank(&mut self) -> Result<bool, ObjectError> {
        let mut bytes = [0u8; 256];
        for bank in 0..2 {
            for offset in (0..N).step_by(bytes.len()) {
                let count = (N - offset).min(bytes.len());
                self.banks.read(bank, offset, &mut bytes[..count])?;
                if bytes[..count].iter().any(|byte| *byte != 0xff) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}



pub struct LowRamReader<B, K, const N: usize>(pub WrappedSnapshot<B, K, N>);

impl<B: Banks, K: OpaqueAes256Blocks, const N: usize> SnapshotStorage for LowRamReader<B, K, N> {
    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        output.zeroize();
        let result = (|| {
            let inner = &mut self.0;
            if inner.poisoned || inner.loaded {
                return Err(ObjectError::Io);
            }
            inner.poisoned = true;
            let plain_len = WrappedSnapshot::<B, K, N>::geometry()?;
            if output.len() < plain_len {
                return Err(ObjectError::BufferTooSmall);
            }
            if inner.banks_are_blank()? {
                inner.active = None;
                inner.sequence = 0;
                inner.loaded = true;
                inner.poisoned = false;
                return Ok(None);
            }
            #[cfg(feature = "object-snapshot-heap")]
            let mut physical = super::allocate_payload(N)?;
            #[cfg(not(feature = "object-snapshot-heap"))]
            let mut physical = Zeroizing::new([0; N]);
            let mut selected = None;
            let mut sequence = 0;
            let mut length = 0;
            for bank in 0..2 {
                inner.banks.read(bank, 0, &mut physical[..])?;
                if &physical[8..12] != COMMIT {
                    continue;
                }
                let (seq, len) =
                    decode_bank(&mut inner.key, &inner.context, &physical[..], output)?;
                if selected.is_some() && seq == sequence {
                    return Err(ObjectError::Corrupt);
                }
                if selected.is_none() || seq > sequence {
                    selected = Some(bank);
                    sequence = seq;
                    length = len;
                }
            }
            let bank = selected.ok_or(ObjectError::Corrupt)?;
            inner.banks.read(bank, 0, &mut physical[..])?;
            let (seq, len) = decode_bank(&mut inner.key, &inner.context, &physical[..], output)?;
            if seq != sequence || len != length {
                return Err(ObjectError::Corrupt);
            }
            output.copy_within(INNER..INNER + len, 0);
            output[len..].zeroize();
            inner.active = selected;
            inner.sequence = sequence;
            inner.loaded = true;
            inner.poisoned = false;
            Ok(Some(len))
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }

    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        self.0.publish(snapshot)
    }
}

fn decode_bank<K: OpaqueAes256Blocks>(
    key: &mut K,
    context: &[u8; 8],
    physical: &[u8],
    plain: &mut [u8],
) -> Result<(u64, usize), ObjectError> {
    if physical.len() < OUTER + 24
        || &physical[..8] != MAGIC
        || &physical[8..12] != COMMIT
        || physical[12..OUTER] != [0xff; 12]
    {
        return Err(ObjectError::Corrupt);
    }
    let plain_len = physical.len() - OUTER - 8;
    key_wrap::unwrap(key, &physical[OUTER..], &mut plain[..plain_len])
        .map_err(|_| ObjectError::Corrupt)?;
    let len = u32::from_le_bytes(plain[16..20].try_into().unwrap()) as usize;
    let seq = u64::from_le_bytes(plain[8..16].try_into().unwrap());
    if &plain[..8] != MAGIC
        || &plain[20..28] != context
        || plain[28..32] != [0; 4]
        || len > plain_len - INNER
        || plain[INNER + len..plain_len].iter().any(|b| *b != 0)
        || seq == 0
    {
        return Err(ObjectError::Corrupt);
    }
    Ok((seq, len))
}
