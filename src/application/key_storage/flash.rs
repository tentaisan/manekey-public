


use zeroize::{Zeroize, Zeroizing};
#[cfg(feature = "managed-key-heap-page")]
extern crate alloc;

use super::{KeyPersistenceProtection, ManagedKeyError, RamKeyStorage};
use crate::{
    application::pages::{FLASH_SECTOR_SIZE, STORAGE_PAGE_COMMIT_MARKER, StorageBackend},
    crypto_service::{
        entropy::EntropySource,
        hash::{Sha256Backend, SoftwareSha256},
        p256 as crypto,
    },
};

const MAGIC: &[u8; 8] = b"MKFLASH1";
const HEADER: usize = 64;
const ROOT_END: usize = HEADER + 32;
const RECORD: usize = 64;

pub const fn used_len(capacity: usize) -> usize {
    ROOT_END + capacity * RECORD
}

#[cfg(not(feature = "managed-key-heap-page"))]
type JournalPage = Zeroizing<[u8; FLASH_SECTOR_SIZE]>;

#[cfg(feature = "managed-key-heap-page")]
struct JournalPage(Zeroizing<alloc::vec::Vec<u8>>);

#[cfg(feature = "managed-key-heap-page")]
impl core::ops::Deref for JournalPage {
    type Target = [u8; FLASH_SECTOR_SIZE];
    fn deref(&self) -> &Self::Target {
        self.0[..].try_into().expect("journal page length")
    }
}
#[cfg(feature = "managed-key-heap-page")]
impl core::ops::DerefMut for JournalPage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        (&mut self.0[..]).try_into().expect("journal page length")
    }
}
#[cfg(feature = "managed-key-heap-page")]
impl Zeroize for JournalPage {
    fn zeroize(&mut self) {
        self.0[..].zeroize();
    }
}

pub struct FlashKeyStorage<B, const C: usize> {
    // Dedicated plaintext two-page storage; never overlap credentials/PIN physical pages.
    // Backend owns exclusive access and ordered persistent I/O under the chosen boundary.
    // Unkeyed checksum is not authentication/rollback defense; logical release may
    // leave root/private bytes in an older page and is not secure erase.
    backend: B,
    page: JournalPage,
    active: Option<usize>,
    sequence: u64,
    poisoned: bool,
    owner: [u8; 8],
}

fn checksum(page: &[u8; FLASH_SECTOR_SIZE]) -> [u8; 32] {
    // Commit marker and checksum are excluded; all format/sequence/payload bytes are covered.
    SoftwareSha256
        .digest_parts(&[&page[..16], &page[20..24], &page[56..]])
        .expect("software SHA256 supports multipart")
}

fn valid<const C: usize>(page: &[u8; FLASH_SECTOR_SIZE]) -> Option<u64> {
    if &page[..8] != MAGIC
        || page[16..20] != STORAGE_PAGE_COMMIT_MARKER
        || page[24..56] != checksum(page)
        || page[20..24] != [0xff; 4]
    {
        return None;
    }
    for index in 0..C {
        let start = ROOT_END + index * RECORD;
        let record = &page[start..start + RECORD];
        if record.iter().all(|b| *b == 0xff) {
            continue;
        }
        if record[0] != 1
            || record[49..] != [0xff; 15]
            || !crypto::p256_private_scalar_is_valid(record[17..49].try_into().ok()?)
        {
            return None;
        }
    }
    if page[ROOT_END + C * RECORD..].iter().any(|b| *b != 0xff) {
        return None;
    }
    Some(u64::from_le_bytes(page[8..16].try_into().ok()?))
}

impl<B: StorageBackend, const C: usize> FlashKeyStorage<B, C> {

    fn read_active(
        backend: &mut B,
        owner: [u8; 8],
        page: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(Option<usize>, u64), ManagedKeyError> {
        const { assert!(used_len(C) <= FLASH_SECTOR_SIZE) };
        if owner == [0xff; 8] {
            return Err(ManagedKeyError::InvalidConfiguration);
        }
        let mut active = None;
        let mut sequence = 0;
        let mut selected_checksum = [0; 32];
        let mut any_nonblank = false;
        for index in 0..2 {
            backend
                .read_page(index, page)
                .map_err(|_| ManagedKeyError::Hardware)?;
            any_nonblank |= page.iter().any(|b| *b != 0xff);
            if let Some(candidate) = valid::<C>(page) {
                if page[56..HEADER] != owner {
                    return Err(ManagedKeyError::ForeignAsset);
                }
                if active.is_some() && candidate == sequence {
                    return Err(ManagedKeyError::CorruptStorage);
                }
                if active.is_none() || candidate > sequence {
                    active = Some(index);
                    sequence = candidate;
                    selected_checksum.copy_from_slice(&page[24..56]);
                }
            }
        }
        if let Some(index) = active {
            backend
                .read_page(index, page)
                .map_err(|_| ManagedKeyError::Hardware)?;
            if valid::<C>(page) != Some(sequence) {
                return Err(ManagedKeyError::CorruptStorage);
            }
            if page[56..HEADER] != owner {
                return Err(ManagedKeyError::ForeignAsset);
            }
            if page[24..56] != selected_checksum {
                return Err(ManagedKeyError::CorruptStorage);
            }
        } else {
            if any_nonblank {
                return Err(ManagedKeyError::CorruptStorage);
            }
            page.fill(0xff);
        }
        Ok((active, sequence))
    }



    pub fn read_existing_root(
        mut backend: B,
        owner: [u8; 8],
    ) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError> {
        let mut page = Zeroizing::new([0xff; FLASH_SECTOR_SIZE]);
        let (active, _) = Self::read_active(&mut backend, owner, &mut page)?;
        if active.is_none() {
            return Err(ManagedKeyError::MissingAsset);
        }
        Ok(Zeroizing::new(page[HEADER..ROOT_END].try_into().unwrap()))
    }



    #[cfg(feature = "object-mailbox")]
    pub(crate) fn inspect_existing_page(
        backend: &mut B,
        owner: [u8; 8],
        scratch: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<usize, ManagedKeyError> {
        let (active, _) = Self::read_active(backend, owner, scratch)?;
        active.ok_or(ManagedKeyError::MissingAsset)
    }

    #[cfg(feature = "object-mailbox")]
    pub(crate) fn inspect_existing_root(
        backend: &mut B,
        owner: [u8; 8],
        scratch: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError> {
        Self::inspect_existing_page(backend, owner, scratch)?;
        Ok(Zeroizing::new(
            scratch[HEADER..ROOT_END].try_into().unwrap(),
        ))
    }


    pub fn open(mut backend: B, owner: [u8; 8]) -> Result<Self, ManagedKeyError> {
        #[cfg(not(feature = "managed-key-heap-page"))]
        let mut page = Zeroizing::new([0xff; FLASH_SECTOR_SIZE]);
        #[cfg(feature = "managed-key-heap-page")]
        let mut page = {
            let mut bytes = crate::application::snapshot::allocate_payload(FLASH_SECTOR_SIZE)
                .map_err(|_| ManagedKeyError::Full)?;
            bytes.fill(0xff);
            JournalPage(bytes)
        };
        let (active, sequence) = Self::read_active(&mut backend, owner, &mut page)?;
        Ok(Self {
            backend,
            page,
            active,
            sequence,
            poisoned: false,
            owner,
        })
    }


    pub fn initialize_root<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        empty_journal: bool,
    ) -> Result<(), ManagedKeyError> {
        // Caller must independently establish an empty credential journal before
        // first provisioning; the boolean is not a journal scan or authorization.
        if self.poisoned {
            return Err(ManagedKeyError::Hardware);
        }
        if self.active.is_some() {
            return Err(ManagedKeyError::ForeignAsset);
        }
        if !empty_journal {
            return Err(ManagedKeyError::InvalidHandle);
        }
        let root: Zeroizing<[u8; 32]> = Zeroizing::new(
            crate::crypto_service::entropy::generate_random_bytes(entropy)
                .ok_or(ManagedKeyError::Entropy)?,
        );
        self.page[HEADER..ROOT_END].copy_from_slice(&*root);
        self.commit()
    }

    pub fn load_root(&self) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError> {
        self.ready()?;
        Ok(Zeroizing::new(
            self.page[HEADER..ROOT_END].try_into().unwrap(),
        ))
    }

    pub fn into_backend(self) -> B {
        self.backend
    }

    fn ready(&self) -> Result<(), ManagedKeyError> {
        if self.poisoned {
            return Err(ManagedKeyError::Hardware);
        }
        if self.active.is_none() {
            return Err(ManagedKeyError::MissingAsset);
        }
        Ok(())
    }

    fn offset(&self, index: usize) -> Result<usize, ManagedKeyError> {
        self.ready()?;
        if index >= C {
            return Err(ManagedKeyError::InvalidHandle);
        }
        Ok(ROOT_END + index * RECORD)
    }

    fn commit(&mut self) -> Result<(), ManagedKeyError> {
        self.poisoned = true;
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.page.zeroize();
            return Err(ManagedKeyError::Full);
        };
        let target = self.active.map_or(0, |index| 1 - index);
        self.page[..8].copy_from_slice(MAGIC);
        self.page[56..HEADER].copy_from_slice(&self.owner);
        self.page[8..16].copy_from_slice(&sequence.to_le_bytes());
        self.page[16..20].fill(0xff);
        let digest = checksum(&self.page);
        self.page[24..56].copy_from_slice(&digest);
        // After an ambiguous write/commit failure this object must be reopened,
        // not used with a potentially uncommitted RAM snapshot.
        self.poisoned = true;
        let result = (|| {
            self.backend
                .write_page(target, &self.page)
                .map_err(|_| ManagedKeyError::Hardware)?;
            self.backend
                .commit_page(target)
                .map_err(|_| ManagedKeyError::Hardware)?;
            self.page.zeroize();
            self.backend
                .read_page(target, &mut self.page)
                .map_err(|_| ManagedKeyError::Hardware)?;
            if valid::<C>(&self.page) != Some(sequence) {
                return Err(ManagedKeyError::CorruptStorage);
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.backend.cancel_page();
            self.page.zeroize();
        }
        result?;
        self.active = Some(target);
        self.sequence = sequence;
        self.poisoned = false;
        Ok(())
    }
}

impl<B: StorageBackend, const C: usize> RamKeyStorage for FlashKeyStorage<B, C> {
    fn capacity(&self) -> usize {
        C
    }
    fn protection(&self) -> KeyPersistenceProtection {
        KeyPersistenceProtection::Plaintext
    }

    fn nonce(&mut self, index: usize) -> Result<Option<[u8; 16]>, ManagedKeyError> {
        let start = self.offset(index)?;
        if self.page[start] == 0xff {
            return Ok(None);
        }
        Ok(Some(self.page[start + 1..start + 17].try_into().unwrap()))
    }

    fn load_private(&mut self, index: usize) -> Result<Zeroizing<[u8; 32]>, ManagedKeyError> {
        if self.nonce(index)?.is_none() {
            return Err(ManagedKeyError::MissingAsset);
        }
        let start = self.offset(index)?;
        Ok(Zeroizing::new(
            self.page[start + 17..start + 49].try_into().unwrap(),
        ))
    }

    fn provision(
        &mut self,
        index: usize,
        private: &[u8; 32],
        nonce: &[u8; 16],
    ) -> Result<(), ManagedKeyError> {
        if self.nonce(index)?.is_some() {
            return Err(ManagedKeyError::ForeignAsset);
        }
        if !crypto::p256_private_scalar_is_valid(private) {
            return Err(ManagedKeyError::InvalidHandle);
        }
        let start = self.offset(index)?;
        self.page[start] = 1;
        self.page[start + 1..start + 17].copy_from_slice(nonce);
        self.page[start + 17..start + 49].copy_from_slice(private);
        self.commit()
    }

    fn release(&mut self, index: usize) -> Result<(), ManagedKeyError> {
        if self.nonce(index)?.is_none() {
            return Ok(());
        }
        let start = self.offset(index)?;
        self.page[start..start + RECORD].fill(0xff);
        self.commit()
    }
}
