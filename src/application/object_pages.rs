
use super::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind};
use crate::application::pages::{
    FLASH_SECTOR_SIZE, STORAGE_PAGE_COMMIT_MARKER, STORAGE_PAGE_COMMIT_OFFSET, STORAGE_PAGE_COUNT,
    StorageBackend, StorageError,
};
use zeroize::Zeroizing;
#[cfg(feature = "object-snapshot-heap")]
extern crate alloc;

pub struct ObjectPages<B> {
    objects: B,
    owner: ApplicationId,
    first: ObjectId,
}




pub struct FrozenManagedJournal {
    #[cfg(not(feature = "object-snapshot-heap"))]
    pages: Zeroizing<[[u8; FLASH_SECTOR_SIZE]; STORAGE_PAGE_COUNT]>,
    #[cfg(feature = "object-snapshot-heap")]
    pages: Zeroizing<alloc::vec::Vec<u8>>,
    active_page: usize,
}

impl FrozenManagedJournal {
    pub fn capture<B: StorageBackend, const C: usize>(
        mut source: B,
        owner: [u8; 8],
    ) -> Result<Self, ObjectError> {
        use crate::application::key_storage::flash::FlashKeyStorage;

        let mut frozen = Self {
            #[cfg(not(feature = "object-snapshot-heap"))]
            pages: Zeroizing::new([[0; FLASH_SECTOR_SIZE]; STORAGE_PAGE_COUNT]),
            #[cfg(feature = "object-snapshot-heap")]
            pages: super::snapshot::allocate_payload(FLASH_SECTOR_SIZE * STORAGE_PAGE_COUNT)?,
            active_page: 0,
        };
        #[cfg(not(feature = "object-journal-heap-scratch"))]
        let mut second = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        #[cfg(feature = "object-journal-heap-scratch")]
        let mut second = super::snapshot::allocate_payload(FLASH_SECTOR_SIZE)?;
        let second: &mut [u8; FLASH_SECTOR_SIZE] = (&mut second[..])
            .try_into()
            .map_err(|_| ObjectError::Corrupt)?;
        for page in 0..STORAGE_PAGE_COUNT {
            #[cfg(not(feature = "object-snapshot-heap"))]
            let target = &mut frozen.pages[page];
            #[cfg(feature = "object-snapshot-heap")]
            let target: &mut [u8; FLASH_SECTOR_SIZE] = (&mut frozen.pages
                [page * FLASH_SECTOR_SIZE..(page + 1) * FLASH_SECTOR_SIZE])
                .try_into()
                .map_err(|_| ObjectError::Corrupt)?;
            source
                .read_page(page, target)
                .map_err(|_| ObjectError::Io)?;
            source
                .read_page(page, second)
                .map_err(|_| ObjectError::Io)?;
            if *target != *second {
                return Err(ObjectError::Corrupt);
            }
        }
        frozen.active_page =
            FlashKeyStorage::<Self, C>::inspect_existing_page(&mut frozen, owner, second)
                .map_err(|_| ObjectError::Corrupt)?;
        Ok(frozen)
    }



    pub fn active_page(&self) -> usize {
        self.active_page
    }

    #[cfg(feature = "key-wrap")]
    fn page(&self, page: usize) -> Option<&[u8]> {
        #[cfg(not(feature = "object-snapshot-heap"))]
        {
            self.pages.get(page).map(|bytes| &bytes[..])
        }
        #[cfg(feature = "object-snapshot-heap")]
        {
            let start = page.checked_mul(FLASH_SECTOR_SIZE)?;
            let end = start.checked_add(FLASH_SECTOR_SIZE)?;
            self.pages.get(start..end)
        }
    }
}

impl StorageBackend for FrozenManagedJournal {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        out.fill(0);
        #[cfg(not(feature = "object-snapshot-heap"))]
        {
            *out = *self.pages.get(page).ok_or(StorageError::ReadFailed)?;
        }
        #[cfg(feature = "object-snapshot-heap")]
        {
            let start = page
                .checked_mul(FLASH_SECTOR_SIZE)
                .ok_or(StorageError::ReadFailed)?;
            let end = start
                .checked_add(FLASH_SECTOR_SIZE)
                .ok_or(StorageError::ReadFailed)?;
            out.copy_from_slice(self.pages.get(start..end).ok_or(StorageError::ReadFailed)?);
        }
        Ok(())
    }
    fn write_page(&mut self, _: usize, _: &[u8; FLASH_SECTOR_SIZE]) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
}

impl StorageBackend for &mut FrozenManagedJournal {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        (**self).read_page(page, out)
    }
    fn write_page(&mut self, _: usize, _: &[u8; FLASH_SECTOR_SIZE]) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn commit_page(&mut self, _: usize) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        Err(StorageError::WriteFailed)
    }
}





#[cfg(feature = "key-wrap")]
pub fn verify_captured_journal<B: StorageBackend>(
    captured: &FrozenManagedJournal,
    destination: &mut B,
    active_only: bool,
) -> Result<(), ObjectError> {
    #[cfg(feature = "object-snapshot-heap")]
    let mut buffer = super::snapshot::allocate_payload(FLASH_SECTOR_SIZE)?;
    #[cfg(not(feature = "object-snapshot-heap"))]
    let mut buffer = Zeroizing::new([0u8; FLASH_SECTOR_SIZE]);
    for page in 0..STORAGE_PAGE_COUNT {
        if active_only && page != captured.active_page() {
            continue;
        }
        let expected = captured.page(page).ok_or(ObjectError::Corrupt)?;
        for _ in 0..2 {
            destination
                .read_page(
                    page,
                    (&mut buffer[..]).try_into().map_err(|_| ObjectError::Io)?,
                )
                .map_err(|_| ObjectError::Io)?;
            if &buffer[..] != expected {
                return Err(ObjectError::Corrupt);
            }
        }
    }
    Ok(())
}






#[cfg(feature = "key-wrap")]
pub struct MigrationBanks<B, const N: usize> {
    banks: B,
    protected: usize,
    target_ready: bool,
    failed: bool,
}





#[cfg(feature = "key-wrap")]
pub struct MigrationReadOnly<B, const N: usize> {
    banks: B,
    protected: usize,
}

#[cfg(feature = "key-wrap")]
impl<B: super::snapshot::wrapped::Banks, const N: usize> MigrationReadOnly<B, N> {

    pub fn checked_new(mut banks: B, snapshot: &FrozenManagedJournal) -> Result<Self, ObjectError> {
        if N < FLASH_SECTOR_SIZE {
            return Err(ObjectError::Denied);
        }
        let protected = snapshot.active_page();
        let captured = snapshot.page(protected).ok_or(ObjectError::Corrupt)?;
        let mut first = Zeroizing::new([0u8; 64]);
        let mut second = Zeroizing::new([0u8; 64]);
        for (index, chunk) in captured.chunks(first.len()).enumerate() {
            let offset = index * first.len();
            banks.read(protected, offset, &mut first[..chunk.len()])?;
            banks.read(protected, offset, &mut second[..chunk.len()])?;
            if &first[..chunk.len()] != chunk || &second[..chunk.len()] != chunk {
                return Err(ObjectError::Corrupt);
            }
        }
        Ok(Self { banks, protected })
    }
}

#[cfg(feature = "key-wrap")]
impl<B: super::snapshot::wrapped::Banks, const N: usize> super::snapshot::wrapped::Banks
    for MigrationReadOnly<B, N>
{
    fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        if bank >= 2 || offset.checked_add(out.len()).is_none_or(|end| end > N) {
            return Err(ObjectError::Denied);
        }
        if bank == self.protected {
            out.fill(0xff);
            Ok(())
        } else {
            self.banks.read(bank, offset, out)
        }
    }
    fn erase(&mut self, _: usize) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    fn program(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}

#[cfg(feature = "key-wrap")]
impl<B, const N: usize> MigrationBanks<B, N> {
    fn new(banks: B, snapshot: &FrozenManagedJournal) -> Self {
        Self {
            banks,
            protected: snapshot.active_page(),
            target_ready: false,
            failed: false,
        }
    }
    pub fn into_inner(self) -> B {
        self.banks
    }
    fn valid(bank: usize, offset: usize, length: usize) -> bool {
        bank < 2 && offset.checked_add(length).is_some_and(|end| end <= N)
    }
}

#[cfg(feature = "key-wrap")]
impl<B: super::snapshot::wrapped::Banks, const N: usize> MigrationBanks<B, N> {


    pub fn checked_new(mut banks: B, snapshot: &FrozenManagedJournal) -> Result<Self, ObjectError> {
        if N < FLASH_SECTOR_SIZE {
            return Err(ObjectError::Denied);
        }
        let mut first = Zeroizing::new([0u8; 64]);
        let mut second = Zeroizing::new([0u8; 64]);
        for bank in 0..STORAGE_PAGE_COUNT {
            let captured = snapshot.page(bank).ok_or(ObjectError::Corrupt)?;
            for (index, chunk) in captured.chunks(first.len()).enumerate() {
                let offset = index * first.len();
                banks.read(bank, offset, &mut first[..chunk.len()])?;
                banks.read(bank, offset, &mut second[..chunk.len()])?;
                if &first[..chunk.len()] != chunk || &second[..chunk.len()] != chunk {
                    return Err(ObjectError::Corrupt);
                }
            }
        }
        Ok(Self::new(banks, snapshot))
    }
}

#[cfg(feature = "key-wrap")]
impl<B: super::snapshot::wrapped::Banks, const N: usize> super::snapshot::wrapped::Banks
    for MigrationBanks<B, N>
{
    fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        if self.failed || !Self::valid(bank, offset, out.len()) {
            return Err(ObjectError::Io);
        }
        if bank == self.protected || !self.target_ready {
            out.fill(0xff);
            Ok(())
        } else {
            let result = self.banks.read(bank, offset, out);
            self.failed |= result.is_err();
            result
        }
    }
    fn erase(&mut self, bank: usize) -> Result<(), ObjectError> {
        if self.failed || self.target_ready || bank >= 2 || bank == self.protected {
            return Err(ObjectError::Denied);
        }
        let result = self.banks.erase(bank);
        self.failed = result.is_err();
        self.target_ready = result.is_ok();
        result
    }
    fn program(&mut self, bank: usize, offset: usize, data: &[u8]) -> Result<(), ObjectError> {
        if self.failed
            || !self.target_ready
            || !Self::valid(bank, offset, data.len())
            || bank == self.protected
        {
            return Err(ObjectError::Denied);
        }
        let result = self.banks.program(bank, offset, data);
        self.failed |= result.is_err();
        result
    }
}
impl<B: ObjectBackend> ObjectPages<B> {

    pub fn new(objects: B, owner: ApplicationId, first: ObjectId) -> Result<Self, ObjectError> {
        let count = u16::try_from(STORAGE_PAGE_COUNT).map_err(|_| ObjectError::Full)?;
        first
            .0
            .checked_add(count.checked_sub(1).ok_or(ObjectError::Full)?)
            .ok_or(ObjectError::Full)?;
        Ok(Self {
            objects,
            owner,
            first,
        })
    }
    fn object(&self, page: usize) -> Result<ObjectId, StorageError> {
        if page >= STORAGE_PAGE_COUNT {
            return Err(StorageError::ReadFailed);
        }
        Ok(ObjectId(self.first.0 + page as u16))
    }
    pub fn into_backend(self) -> B {
        self.objects
    }
}


pub trait BlankJournalDestination: StorageBackend {
    fn require_blank(&mut self) -> Result<(), ObjectError>;
}

impl<B: ObjectBackend> BlankJournalDestination for ObjectPages<B> {
    fn require_blank(&mut self) -> Result<(), ObjectError> {
        for page in 0..STORAGE_PAGE_COUNT {
            let id = self.object(page).map_err(|_| ObjectError::Corrupt)?;
            match self.objects.kind(self.owner, id) {
                Err(ObjectError::Missing) => {}
                Ok(_) => return Err(ObjectError::Denied),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}







pub fn copy_managed_journal<B: StorageBackend, D: BlankJournalDestination, const C: usize>(
    source: B,
    mut destination: D,
    owner: [u8; 8],
) -> Result<D, ObjectError> {
    use crate::application::key_storage::flash::FlashKeyStorage;

    let mut source = source;
    let mut first = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
    #[cfg(not(feature = "object-journal-heap-scratch"))]
    let mut second = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
    #[cfg(feature = "object-journal-heap-scratch")]
    let mut second = super::snapshot::allocate_payload(FLASH_SECTOR_SIZE)?;
    let second: &mut [u8; FLASH_SECTOR_SIZE] = (&mut second[..])
        .try_into()
        .map_err(|_| ObjectError::Corrupt)?;
    let expected_root =
        FlashKeyStorage::<B, C>::inspect_existing_root(&mut source, owner, &mut first)
            .map_err(|_| ObjectError::Corrupt)?;
    destination.require_blank()?;
    for page in 0..STORAGE_PAGE_COUNT {
        source
            .read_page(page, &mut first)
            .map_err(|_| ObjectError::Io)?;
        source
            .read_page(page, second)
            .map_err(|_| ObjectError::Io)?;
        if *first != *second {
            return Err(ObjectError::Corrupt);
        }
        destination
            .write_page(page, &first)
            .map_err(|_| ObjectError::Io)?;
        destination
            .read_page(page, second)
            .map_err(|_| ObjectError::Io)?;
        if *first != *second {
            return Err(ObjectError::Corrupt);
        }
    }
    // A later object write must not have altered an earlier journal page.
    for page in 0..STORAGE_PAGE_COUNT {
        source
            .read_page(page, &mut first)
            .map_err(|_| ObjectError::Io)?;
        destination
            .read_page(page, second)
            .map_err(|_| ObjectError::Io)?;
        if *first != *second {
            return Err(ObjectError::Corrupt);
        }
    }
    let actual_root =
        FlashKeyStorage::<D, C>::inspect_existing_root(&mut destination, owner, &mut first)
            .map_err(|_| ObjectError::Corrupt)?;
    if *actual_root != *expected_root {
        return Err(ObjectError::Corrupt);
    }
    Ok(destination)
}
impl<B: ObjectBackend> StorageBackend for ObjectPages<B> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        out.fill(0);
        let object = self.object(page)?;
        let result = match self.objects.kind(self.owner, object) {
            Err(ObjectError::Missing) => {
                out.fill(0xff);
                return Ok(());
            }
            Ok(ObjectKind::PrivateState) => self.objects.read(self.owner, object, out),
            _ => return Err(StorageError::ReadFailed),
        };
        if result == Ok(FLASH_SECTOR_SIZE) {
            Ok(())
        } else {
            out.fill(0);
            Err(StorageError::ReadFailed)
        }
    }
    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        let object = self.object(page).map_err(|_| StorageError::WriteFailed)?;
        // Do not overwrite an unexpected object in a supposedly reserved range.
        match self.objects.kind(self.owner, object) {
            Ok(ObjectKind::PrivateState) | Err(ObjectError::Missing) => {}
            _ => return Err(StorageError::WriteFailed),
        }
        self.objects
            .write(self.owner, object, ObjectKind::PrivateState, data)
            .map_err(|_| StorageError::WriteFailed)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        let object = self.object(page).map_err(|_| StorageError::WriteFailed)?;
        if self.objects.kind(self.owner, object) != Ok(ObjectKind::PrivateState) {
            return Err(StorageError::WriteFailed);
        }
        let mut data = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        self.read_page(page, &mut data)
            .map_err(|_| StorageError::WriteFailed)?;
        data[STORAGE_PAGE_COMMIT_OFFSET
            ..STORAGE_PAGE_COMMIT_OFFSET + STORAGE_PAGE_COMMIT_MARKER.len()]
            .copy_from_slice(&STORAGE_PAGE_COMMIT_MARKER);
        self.objects
            .write(self.owner, object, ObjectKind::PrivateState, &data[..])
            .map_err(|_| StorageError::WriteFailed)
    }
    fn clear_pages(&mut self) -> Result<(), StorageError> {
        // Validate the complete reserved range before deleting anything. This
        // is not a multi-object atomic reset and never resets the namespace.
        for page in 0..STORAGE_PAGE_COUNT {
            let object = self.object(page).map_err(|_| StorageError::WriteFailed)?;
            match self.objects.kind(self.owner, object) {
                Ok(ObjectKind::PrivateState) | Err(ObjectError::Missing) => {}
                _ => return Err(StorageError::WriteFailed),
            }
        }
        for page in 0..STORAGE_PAGE_COUNT {
            let object = self.object(page).map_err(|_| StorageError::WriteFailed)?;
            match self.objects.kind(self.owner, object) {
                Err(ObjectError::Missing) => {}
                Ok(ObjectKind::PrivateState) => self
                    .objects
                    .remove(self.owner, object)
                    .map_err(|_| StorageError::WriteFailed)?,
                _ => return Err(StorageError::WriteFailed),
            }
        }
        Ok(())
    }
}



#[cfg(feature = "object-pages-compact-experimental")]
pub struct CompactObjectPages<B>(ObjectPages<B>);

#[cfg(feature = "object-pages-compact-experimental")]
impl<B: ObjectBackend> CompactObjectPages<B> {
    pub fn new(objects: B, owner: ApplicationId, first: ObjectId) -> Result<Self, ObjectError> {
        Ok(Self(ObjectPages::new(objects, owner, first)?))
    }

    pub fn into_backend(self) -> B {
        self.0.into_backend()
    }
}

#[cfg(feature = "object-pages-compact-experimental")]
impl<B: ObjectBackend> BlankJournalDestination for CompactObjectPages<B> {
    fn require_blank(&mut self) -> Result<(), ObjectError> {
        self.0.require_blank()
    }
}

#[cfg(feature = "object-pages-compact-experimental")]
impl<B: ObjectBackend> StorageBackend for CompactObjectPages<B> {
    fn read_page(
        &mut self,
        page: usize,
        out: &mut [u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        const MAGIC: &[u8; 8] = b"MKPGC001";
        out.fill(0);
        let object = self.0.object(page)?;
        let result = match self.0.objects.kind(self.0.owner, object) {
            Err(ObjectError::Missing) => {
                out.fill(0xff);
                return Ok(());
            }
            Ok(ObjectKind::PrivateState) => self.0.objects.read(self.0.owner, object, out),
            _ => Err(ObjectError::Corrupt),
        };
        let length = match result {
            Ok(length) => length,
            Err(_) => {
                out.fill(0);
                return Err(StorageError::ReadFailed);
            }
        };
        if length == FLASH_SECTOR_SIZE {
            return Ok(());
        }
        if !(10..FLASH_SECTOR_SIZE).contains(&length) || &out[..8] != MAGIC {
            out.fill(0);
            return Err(StorageError::ReadFailed);
        }
        let used = u16::from_le_bytes([out[8], out[9]]) as usize;
        if used + 10 != length || (used != 0 && out[length - 1] == 0xff) {
            out.fill(0);
            return Err(StorageError::ReadFailed);
        }
        out.copy_within(10..length, 0);
        out[used..].fill(0xff);
        Ok(())
    }

    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; FLASH_SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        let object = self.0.object(page).map_err(|_| StorageError::WriteFailed)?;
        match self.0.objects.kind(self.0.owner, object) {
            Ok(ObjectKind::PrivateState) | Err(ObjectError::Missing) => {}
            _ => return Err(StorageError::WriteFailed),
        }
        let used = data
            .iter()
            .rposition(|byte| *byte != 0xff)
            .map_or(0, |i| i + 1);
        if used + 10 >= FLASH_SECTOR_SIZE {
            return self
                .0
                .objects
                .write(self.0.owner, object, ObjectKind::PrivateState, data)
                .map_err(|_| StorageError::WriteFailed);
        }
        #[cfg(not(feature = "object-snapshot-heap"))]
        let mut encoded = Zeroizing::new([0u8; FLASH_SECTOR_SIZE]);
        #[cfg(feature = "object-snapshot-heap")]
        let mut encoded =
            super::snapshot::allocate_payload(10 + used).map_err(|_| StorageError::WriteFailed)?;
        encoded[..8].copy_from_slice(b"MKPGC001");
        encoded[8..10].copy_from_slice(&(used as u16).to_le_bytes());
        encoded[10..10 + used].copy_from_slice(&data[..used]);
        self.0
            .objects
            .write(
                self.0.owner,
                object,
                ObjectKind::PrivateState,
                &encoded[..10 + used],
            )
            .map_err(|_| StorageError::WriteFailed)
    }

    fn commit_page(&mut self, page: usize) -> Result<(), StorageError> {
        let object = self.0.object(page).map_err(|_| StorageError::WriteFailed)?;
        if self.0.objects.kind(self.0.owner, object) != Ok(ObjectKind::PrivateState) {
            return Err(StorageError::WriteFailed);
        }
        let mut data = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        self.read_page(page, &mut data)
            .map_err(|_| StorageError::WriteFailed)?;
        data[STORAGE_PAGE_COMMIT_OFFSET
            ..STORAGE_PAGE_COMMIT_OFFSET + STORAGE_PAGE_COMMIT_MARKER.len()]
            .copy_from_slice(&STORAGE_PAGE_COMMIT_MARKER);
        self.write_page(page, &data)
    }

    fn clear_pages(&mut self) -> Result<(), StorageError> {
        self.0.clear_pages()
    }
}







#[cfg(all(
    feature = "object-pages-compact-experimental",
    feature = "object-transactions"
))]
pub fn convert_validated_journal<
    S: super::snapshot::SnapshotStorage,
    const N: usize,
    const C: usize,
>(
    objects: super::snapshot::ObjectSnapshot<S, N>,
    owner: ApplicationId,
    first: ObjectId,
    journal_owner: [u8; 8],
    page: &mut [u8; FLASH_SECTOR_SIZE],
    verify: &mut [u8; FLASH_SECTOR_SIZE],
) -> Result<super::snapshot::ObjectSnapshot<S, N>, ObjectError> {
    use super::key_storage::flash::FlashKeyStorage;
    use zeroize::Zeroize;
    let result = (|| {
        let mut legacy = ObjectPages::new(objects, owner, first)?;
        let root = FlashKeyStorage::<ObjectPages<_>, C>::inspect_existing_root(
            &mut legacy,
            journal_owner,
            page,
        )
        .map_err(|_| ObjectError::Corrupt)?;
        let mut objects = legacy.into_backend();
        let mut present = [false; STORAGE_PAGE_COUNT];
        for (index, present) in present.iter_mut().enumerate() {
            let id = ObjectId(first.0 + index as u16);
            *present = match objects.kind(owner, id) {
                Ok(ObjectKind::PrivateState) => true,
                Err(ObjectError::Missing) => false,
                _ => return Err(ObjectError::Corrupt),
            };
        }
        objects.begin_transaction(owner)?;
        let mut pages = CompactObjectPages::new(objects, owner, first)?;
        for (index, present) in present.into_iter().enumerate() {
            if !present {
                continue;
            }
            pages.read_page(index, page).map_err(|_| ObjectError::Io)?;
            pages.write_page(index, page).map_err(|_| ObjectError::Io)?;
            pages
                .read_page(index, verify)
                .map_err(|_| ObjectError::Io)?;
            if page != verify {
                return Err(ObjectError::Corrupt);
            }
        }
        let converted_root = FlashKeyStorage::<CompactObjectPages<_>, C>::inspect_existing_root(
            &mut pages,
            journal_owner,
            verify,
        )
        .map_err(|_| ObjectError::Corrupt)?;
        if *root != *converted_root {
            return Err(ObjectError::Corrupt);
        }
        let mut objects = pages.into_backend();
        objects.finish_transaction(owner, true)?;
        Ok(objects)
    })();
    page.zeroize();
    verify.zeroize();
    result
}
