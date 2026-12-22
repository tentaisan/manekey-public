
use super::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectInventory, ObjectKind};
use zeroize::{Zeroize, Zeroizing};
#[cfg(any(feature = "object-transactions", feature = "object-backend-alloc"))]
extern crate alloc;

#[cfg(feature = "key-wrap")]
pub mod wrapped;

const HEADER: usize = 8;
const ENTRY: usize = 8;
const MAX_OBJECTS: usize = 32;

pub mod multiplex;

#[cfg(feature = "object-snapshot-heap")]
pub(super) fn allocate_payload(
    length: usize,
) -> Result<Zeroizing<alloc::vec::Vec<u8>>, ObjectError> {
    let mut bytes = alloc::vec::Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| ObjectError::Full)?;
    bytes.resize(length, 0);
    Ok(Zeroizing::new(bytes))
}

#[cfg(feature = "object-snapshot-heap")]
#[inline(never)]
fn compact_payload(
    bytes: &mut Zeroizing<alloc::vec::Vec<u8>>,
    length: usize,
) -> Result<(), ObjectError> {
    if bytes.len() == length && bytes.capacity() == length {
        return Ok(());
    }
    if length == 0 {
        *bytes = Zeroizing::new(alloc::vec::Vec::new());
        return Ok(());
    }
    #[cfg(not(feature = "object-snapshot-no-large-stack"))]
    if length <= 512 {
        return compact_small_payload::<512>(bytes, length);
    }
    #[cfg(not(feature = "object-snapshot-no-large-stack"))]
    const STACK_COMPACT_LIMIT: usize = 4096;
    #[cfg(not(feature = "object-snapshot-no-large-stack"))]
    if length <= STACK_COMPACT_LIMIT {
        return compact_small_payload::<STACK_COMPACT_LIMIT>(bytes, length);
    }
    // On small-stack targets, retain the original allocation if a second
    // allocation is unavailable; compaction is an optimization, not a gate.
    if let Ok(mut compact) = allocate_payload(length) {
        compact.copy_from_slice(&bytes[..length]);
        *bytes = compact;
    }
    Ok(())
}

#[cfg(all(
    feature = "object-snapshot-heap",
    not(feature = "object-snapshot-no-large-stack")
))]
#[inline(never)]
fn compact_small_payload<const SCRATCH: usize>(
    bytes: &mut Zeroizing<alloc::vec::Vec<u8>>,
    length: usize,
) -> Result<(), ObjectError> {
    // Release the large allocation before retaining the small one.
    let mut temporary = Zeroizing::new([0u8; SCRATCH]);
    temporary[..length].copy_from_slice(&bytes[..length]);
    *bytes = Zeroizing::new(alloc::vec::Vec::new());
    let mut compact = allocate_payload(length)?;
    compact.copy_from_slice(&temporary[..length]);
    *bytes = compact;
    Ok(())
}



pub const fn required_capacity(objects: usize, payload_bytes: usize) -> Option<usize> {
    if objects > MAX_OBJECTS || payload_bytes > u32::MAX as usize {
        return None;
    }
    let Some(entry) = ENTRY.checked_add(payload_bytes) else {
        return None;
    };
    let Some(records) = objects.checked_mul(entry) else {
        return None;
    };
    let Some(total) = HEADER.checked_add(records) else {
        return None;
    };
    if total > u32::MAX as usize {
        None
    } else {
        Some(total)
    }
}



pub trait SnapshotStorage {



    fn prepare_publish(&mut self) -> Result<(), ObjectError> {
        Ok(())
    }

    fn cancel_publish(&mut self) {}


    #[cfg(feature = "object-snapshot-heap")]
    fn load_size_hint(&self) -> Option<usize> {
        None
    }

    #[cfg(feature = "object-snapshot-heap")]
    fn prepare_load_size_hint(&mut self) -> Option<usize> {
        self.load_size_hint()
    }

    #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
    fn load_owned(
        &mut self,
        _max: usize,
    ) -> Option<Result<(Zeroizing<alloc::vec::Vec<u8>>, Option<usize>), ObjectError>> {
        None
    }
    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError>;

    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError>;
}


pub struct ObjectChange<'a> {
    pub object: ObjectId,
    pub value: Option<(ObjectKind, &'a [u8])>,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotUsage {
    pub used_bytes: usize,
    pub capacity_bytes: usize,
    pub objects: usize,
    pub object_limit: usize,
}

pub struct ObjectSnapshot<S, const N: usize> {
    storage: S,
    owner: ApplicationId,
    #[cfg(not(feature = "object-snapshot-heap"))]
    bytes: Zeroizing<[u8; N]>,
    #[cfg(feature = "object-snapshot-heap")]
    bytes: Zeroizing<alloc::vec::Vec<u8>>,
    length: usize,
    poisoned: bool,
    #[cfg(feature = "object-transactions")]
    transaction: Option<Zeroizing<alloc::vec::Vec<u8>>>,
}

const fn owner_code(owner: ApplicationId) -> u8 {
    owner.storage_code()
}

const fn kind_code(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::PublicData => 1,
        ObjectKind::PrivateState => 2,
        ObjectKind::KeyReference => 3,
    }
}

fn decode_kind(code: u8) -> Result<ObjectKind, ObjectError> {
    match code {
        1 => Ok(ObjectKind::PublicData),
        2 => Ok(ObjectKind::PrivateState),
        3 => Ok(ObjectKind::KeyReference),
        _ => Err(ObjectError::Corrupt),
    }
}

fn entry(bytes: &[u8], offset: usize) -> Result<(ObjectId, ObjectKind, usize), ObjectError> {
    let h = bytes
        .get(offset..offset.checked_add(ENTRY).ok_or(ObjectError::Corrupt)?)
        .ok_or(ObjectError::Corrupt)?;
    if h[3] != 0 {
        return Err(ObjectError::Corrupt);
    }
    let length = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
    let end = offset
        .checked_add(ENTRY)
        .and_then(|v| v.checked_add(length))
        .filter(|end| *end <= bytes.len())
        .ok_or(ObjectError::Corrupt)?;
    Ok((
        ObjectId(u16::from_le_bytes([h[0], h[1]])),
        decode_kind(h[2])?,
        end,
    ))
}

impl<S: SnapshotStorage, const N: usize> ObjectSnapshot<S, N> {

    #[cfg(feature = "object-backend-alloc")]
    #[inline(never)]
    pub fn open_boxed(
        storage: S,
        owner: ApplicationId,
    ) -> Result<alloc::boxed::Box<Self>, ObjectError> {
        let mut objects = alloc::boxed::Box::<Self>::new_uninit();
        objects.write(Self::open(storage, owner)?);
        // The allocation is initialized only after authenticated storage validation succeeds.
        Ok(unsafe { objects.assume_init() })
    }

    pub fn open(mut storage: S, owner: ApplicationId) -> Result<Self, ObjectError> {
        if N < HEADER || N > u32::MAX as usize {
            return Err(ObjectError::Full);
        }
        #[cfg(not(feature = "object-snapshot-heap"))]
        let mut bytes = Zeroizing::new([0; N]);
        // Load into a bounded payload, then retain only the initialized contents.
        #[cfg(all(
            feature = "object-snapshot-heap",
            not(feature = "object-snapshot-wrapped-owned-load-experimental")
        ))]
        let mut bytes = allocate_payload(
            storage
                .prepare_load_size_hint()
                .unwrap_or(N)
                .clamp(HEADER, N),
        )?;
        #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
        let (mut bytes, length) = Self::load_heap(&mut storage, owner)?;
        #[cfg(not(feature = "object-snapshot-wrapped-owned-load-experimental"))]
        let length = Self::load_validated(&mut storage, owner, &mut bytes[..])?;
        #[cfg(feature = "object-snapshot-heap")]
        compact_payload(&mut bytes, length)?;
        Ok(Self {
            storage,
            owner,
            bytes,
            length,
            poisoned: false,
            #[cfg(feature = "object-transactions")]
            transaction: None,
        })
    }




    pub fn initialize_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        #[allow(unused_mut)] mut storage: S,
        owner: ApplicationId,
    ) -> Result<&mut Self, ObjectError> {
        if N < HEADER || N > u32::MAX as usize {
            return Err(ObjectError::Full);
        }
        #[cfg(all(
            feature = "object-snapshot-heap",
            not(feature = "object-snapshot-wrapped-owned-load-experimental")
        ))]
        let bytes = allocate_payload(
            storage
                .prepare_load_size_hint()
                .unwrap_or(N)
                .clamp(HEADER, N),
        )?;
        #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
        let (bytes, loaded_length) = Self::load_heap(&mut storage, owner)?;
        let pointer = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).storage).write(storage);
            core::ptr::addr_of_mut!((*pointer).owner).write(owner);
            #[cfg(not(feature = "object-snapshot-heap"))]
            // Zeroizing<T> guarantees repr(transparent); the only inner value
            // here is [u8; N], for which every zero byte is valid. No temporary
            // N-byte array or reference to a partially initialized Self is made.
            core::ptr::addr_of_mut!((*pointer).bytes).write_bytes(0, 1);
            #[cfg(feature = "object-snapshot-heap")]
            core::ptr::addr_of_mut!((*pointer).bytes).write(bytes);
            core::ptr::addr_of_mut!((*pointer).length).write(0);
            core::ptr::addr_of_mut!((*pointer).poisoned).write(true);
            #[cfg(feature = "object-transactions")]
            core::ptr::addr_of_mut!((*pointer).transaction).write(None);
        }
        // All fields are valid now; load failures must also zeroize the payload.
        let objects = unsafe { &mut *pointer };
        #[cfg(not(feature = "object-snapshot-wrapped-owned-load-experimental"))]
        let result = Self::load_validated(&mut objects.storage, owner, &mut objects.bytes[..]);
        #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
        let result = Ok(loaded_length);
        #[cfg(feature = "object-snapshot-heap")]
        let result = result.and_then(|length| {
            compact_payload(&mut objects.bytes, length)?;
            Ok(length)
        });
        match result {
            Ok(length) => {
                objects.length = length;
                objects.poisoned = false;
                Ok(objects)
            }
            Err(error) => {
                objects.bytes.zeroize();
                unsafe { core::ptr::drop_in_place(pointer) };
                Err(error)
            }
        }
    }

    #[cfg(not(feature = "object-snapshot-wrapped-owned-load-experimental"))]
    fn load_validated(
        storage: &mut S,
        owner: ApplicationId,
        bytes: &mut [u8],
    ) -> Result<usize, ObjectError> {
        let loaded = storage.load(bytes)?;
        Self::validate_loaded(owner, bytes, loaded)
    }

    #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
    fn load_heap(
        storage: &mut S,
        owner: ApplicationId,
    ) -> Result<(Zeroizing<alloc::vec::Vec<u8>>, usize), ObjectError> {
        let (mut bytes, loaded) = match storage.load_owned(N) {
            Some(result) => result?,
            None => {
                let mut bytes = allocate_payload(
                    storage
                        .prepare_load_size_hint()
                        .unwrap_or(N)
                        .clamp(HEADER, N),
                )?;
                let loaded = storage.load(&mut bytes[..])?;
                (bytes, loaded)
            }
        };
        if bytes.len() < HEADER || loaded.is_some_and(|length| length > N) {
            return Err(ObjectError::Corrupt);
        }
        let length = Self::validate_loaded(owner, &mut bytes[..], loaded)?;
        Ok((bytes, length))
    }

    fn validate_loaded(
        owner: ApplicationId,
        bytes: &mut [u8],
        loaded: Option<usize>,
    ) -> Result<usize, ObjectError> {
        let length = match loaded {
            None => {
                bytes.fill(0);
                bytes[..4].copy_from_slice(b"MOS1");
                bytes[4] = owner_code(owner);
                HEADER
            }
            Some(length) => {
                let data = bytes.get(..length).ok_or(ObjectError::Corrupt)?;
                if length < HEADER
                    || &data[..4] != b"MOS1"
                    || data[4] != owner_code(owner)
                    || data[5] as usize > MAX_OBJECTS
                    || data[6..8] != [0; 2]
                {
                    return Err(ObjectError::Corrupt);
                }
                let mut ids = [ObjectId(0); MAX_OBJECTS];
                let mut offset = HEADER;
                for index in 0..data[5] as usize {
                    let (id, _, end) = entry(data, offset)?;
                    if ids[..index].contains(&id) {
                        return Err(ObjectError::Corrupt);
                    }
                    ids[index] = id;
                    offset = end;
                }
                if offset != length {
                    return Err(ObjectError::Corrupt);
                }
                length
            }
        };
        Ok(length)
    }


    #[cfg(feature = "object-transactions")]
    pub fn begin_transaction(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        self.check(owner)?;
        if self.transaction.is_some() {
            return Err(ObjectError::Denied);
        }
        // An empty vector marks a transaction that has not yet changed state.
        self.transaction = Some(Zeroizing::new(alloc::vec::Vec::new()));
        Ok(())
    }

    #[cfg(feature = "object-transactions")]
    pub fn finish_transaction(
        &mut self,
        owner: ApplicationId,
        accepted: bool,
    ) -> Result<(), ObjectError> {
        self.check(owner)?;
        let previous = self.transaction.take().ok_or(ObjectError::Denied)?;
        if previous.is_empty() {
            return Ok(());
        }
        if accepted {
            let changed = previous[..] != self.bytes[..self.length];
            if changed {
                if let Err(error) = self.storage.prepare_publish() {
                    #[cfg(feature = "object-snapshot-heap")]
                    {
                        self.length = previous.len();
                        self.bytes = previous;
                    }
                    #[cfg(not(feature = "object-snapshot-heap"))]
                    {
                        self.bytes.fill(0);
                        self.bytes[..previous.len()].copy_from_slice(&previous);
                        self.length = previous.len();
                    }
                    return Err(error);
                }
            }
            // A failed publish poisons this owner; the rollback copy cannot be
            // used afterwards and must not coexist with the media work buffers.
            drop(previous);
            if changed {
                self.poisoned = true;
                let result = self.storage.publish(&self.bytes[..self.length]);
                self.storage.cancel_publish();
                result?;
                self.poisoned = false;
            }
        } else {
            #[cfg(feature = "object-snapshot-heap")]
            {
                self.length = previous.len();
                self.bytes = previous;
            }
            #[cfg(not(feature = "object-snapshot-heap"))]
            {
                self.bytes.fill(0);
                self.bytes[..previous.len()].copy_from_slice(&previous);
                self.length = previous.len();
            }
        }
        Ok(())
    }

    fn check(&self, owner: ApplicationId) -> Result<(), ObjectError> {
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        if self.poisoned {
            return Err(ObjectError::Io);
        }
        Ok(())
    }

    pub fn is_empty(&self, owner: ApplicationId) -> Result<bool, ObjectError> {
        self.check(owner)?;
        Ok(self.bytes[5] == 0)
    }

    pub fn object_count(&self, owner: ApplicationId) -> Result<usize, ObjectError> {
        self.check(owner)?;
        Ok(self.bytes[5] as usize)
    }


    pub fn usage(&self, owner: ApplicationId) -> Result<SnapshotUsage, ObjectError> {
        self.check(owner)?;
        Ok(SnapshotUsage {
            used_bytes: self.length,
            capacity_bytes: N,
            objects: self.bytes[5] as usize,
            object_limit: MAX_OBJECTS,
        })
    }

    fn find(&self, object: ObjectId) -> Result<Option<(usize, ObjectKind, usize)>, ObjectError> {
        let mut offset = HEADER;
        while offset < self.length {
            let (id, kind, end) = entry(&self.bytes[..self.length], offset)?;
            if id == object {
                return Ok(Some((offset, kind, end)));
            }
            offset = end;
        }
        Ok(None)
    }

    fn publish(&mut self, candidate: &[u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "object-snapshot-heap")]
        if candidate.len() > self.bytes.len() {
            let mut expanded = allocate_payload(candidate.len())?;
            expanded[..self.bytes.len()].copy_from_slice(&self.bytes);
            self.bytes = expanded;
        }
        #[cfg(feature = "object-transactions")]
        if let Some(previous) = self.transaction.as_mut() {
            if previous.is_empty() {
                previous
                    .try_reserve_exact(self.length)
                    .map_err(|_| ObjectError::Full)?;
                previous.extend_from_slice(&self.bytes[..self.length]);
            }
        }
        #[cfg(feature = "object-transactions")]
        let staged = self.transaction.is_some();
        #[cfg(not(feature = "object-transactions"))]
        let staged = false;
        if !staged {
            self.storage.prepare_publish()?;
        }
        self.poisoned = true;
        if !staged {
            let result = self.storage.publish(candidate);
            self.storage.cancel_publish();
            result?;
        }
        self.bytes.fill(0);
        self.bytes[..candidate.len()].copy_from_slice(candidate);
        self.length = candidate.len();
        self.poisoned = false;
        Ok(())
    }

    #[cfg(feature = "object-snapshot-heap")]
    fn publish_owned(
        &mut self,
        candidate: Zeroizing<alloc::vec::Vec<u8>>,
    ) -> Result<(), ObjectError> {
        #[cfg(feature = "object-transactions")]
        if let Some(previous) = self.transaction.as_mut() {
            if previous.is_empty() {
                self.bytes[self.length..].zeroize();
                self.bytes.truncate(self.length);
                *previous =
                    core::mem::replace(&mut self.bytes, Zeroizing::new(alloc::vec::Vec::new()));
            }
            self.length = candidate.len();
            self.bytes = candidate;
            return Ok(());
        }
        // Publication can fail after commit; leave the owner poisoned on error.
        self.storage.prepare_publish()?;
        self.poisoned = true;
        #[cfg(feature = "object-snapshot-wrapped-owned-load-experimental")]
        {
            // Once publication starts, an error requires reopening the medium;
            // retaining the old in-memory copy cannot support a safe retry.
            self.bytes = Zeroizing::new(alloc::vec::Vec::new());
            self.length = 0;
        }
        let result = self.storage.publish(&candidate);
        self.storage.cancel_publish();
        result?;
        self.length = candidate.len();
        self.bytes = candidate;
        self.poisoned = false;
        Ok(())
    }


    pub fn update(
        &mut self,
        owner: ApplicationId,
        changes: &[ObjectChange<'_>],
    ) -> Result<(), ObjectError> {
        self.check(owner)?;
        if changes.is_empty() {
            return Ok(());
        }
        if changes.len() > MAX_OBJECTS {
            return Err(ObjectError::Full);
        }
        let mut count = self.bytes[5] as usize;
        for (index, change) in changes.iter().enumerate() {
            if changes[..index]
                .iter()
                .any(|other| other.object == change.object)
            {
                return Err(ObjectError::Denied);
            }
            let previous = self.find(change.object)?;
            if let (Some((_, before, _)), Some((after, _))) = (previous, change.value) {
                if before != after {
                    return Err(ObjectError::Denied);
                }
            }
            if change.value.is_none() && previous.is_none() {
                return Err(ObjectError::Missing);
            }
            count += usize::from(previous.is_none());
            count -= usize::from(change.value.is_none());
        }
        if count > MAX_OBJECTS {
            return Err(ObjectError::Full);
        }
        #[cfg(feature = "object-snapshot-heap")]
        let mut candidate = {
            let mut required = HEADER;
            let mut offset = HEADER;
            while offset < self.length {
                let (id, _, end) = entry(&self.bytes[..self.length], offset)?;
                if !changes.iter().any(|change| change.object == id) {
                    required = required
                        .checked_add(end - offset)
                        .ok_or(ObjectError::Full)?;
                }
                offset = end;
            }
            for change in changes {
                if let Some((_, data)) = change.value {
                    required = required
                        .checked_add(ENTRY)
                        .and_then(|value| value.checked_add(data.len()))
                        .filter(|value| *value <= N)
                        .ok_or(ObjectError::Full)?;
                }
            }
            allocate_payload(required)?
        };
        #[cfg(not(feature = "object-snapshot-heap"))]
        let mut candidate = Zeroizing::new([0; N]);
        candidate[..HEADER].copy_from_slice(&self.bytes[..HEADER]);
        candidate[5] = count as u8;
        let mut used = HEADER;
        let mut offset = HEADER;
        while offset < self.length {
            let (id, _, end) = entry(&self.bytes[..self.length], offset)?;
            if !changes.iter().any(|change| change.object == id) {
                candidate[used..used + end - offset].copy_from_slice(&self.bytes[offset..end]);
                used += end - offset;
            }
            offset = end;
        }
        for change in changes {
            let Some((kind, data)) = change.value else {
                continue;
            };
            let end = used
                .checked_add(ENTRY)
                .and_then(|v| v.checked_add(data.len()))
                .filter(|end| *end <= N)
                .ok_or(ObjectError::Full)?;
            candidate[used..used + 2].copy_from_slice(&change.object.0.to_le_bytes());
            candidate[used + 2] = kind_code(kind);
            candidate[used + 4..used + ENTRY].copy_from_slice(&(data.len() as u32).to_le_bytes());
            candidate[used + ENTRY..end].copy_from_slice(data);
            used = end;
        }
        #[cfg(feature = "object-snapshot-heap")]
        {
            debug_assert_eq!(used, candidate.len());
            self.publish_owned(candidate)
        }
        #[cfg(not(feature = "object-snapshot-heap"))]
        self.publish(&candidate[..used])
    }
}

impl<S: SnapshotStorage, const N: usize> ObjectInventory for ObjectSnapshot<S, N> {
    fn visit_objects(
        &mut self,
        owner: ApplicationId,
        visitor: &mut dyn FnMut(ObjectId, ObjectKind),
    ) -> Result<(), ObjectError> {
        self.check(owner)?;
        let mut offset = HEADER;
        while offset < self.length {
            let (id, kind, end) = entry(&self.bytes[..self.length], offset)?;
            visitor(id, kind);
            offset = end;
        }
        Ok(())
    }
}

impl<S: SnapshotStorage, const N: usize> ObjectBackend for ObjectSnapshot<S, N> {
    fn size(&mut self, owner: ApplicationId, object: ObjectId) -> Result<usize, ObjectError> {
        self.check(owner)?;
        let (start, _, end) = self.find(object)?.ok_or(ObjectError::Missing)?;
        Ok(end - start - ENTRY)
    }
    fn kind(&mut self, owner: ApplicationId, object: ObjectId) -> Result<ObjectKind, ObjectError> {
        self.check(owner)?;
        self.find(object)?
            .map(|(_, kind, _)| kind)
            .ok_or(ObjectError::Missing)
    }
    fn read(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.check(owner)?;
        let (start, _, end) = self.find(object)?.ok_or(ObjectError::Missing)?;
        let data = &self.bytes[start + ENTRY..end];
        let out = output
            .get_mut(..data.len())
            .ok_or(ObjectError::BufferTooSmall)?;
        out.copy_from_slice(data);
        Ok(data.len())
    }
    fn write(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        self.check(owner)?;
        self.update(
            owner,
            &[ObjectChange {
                object,
                value: Some((kind, data)),
            }],
        )
    }
    fn remove(&mut self, owner: ApplicationId, object: ObjectId) -> Result<(), ObjectError> {
        self.check(owner)?;
        self.update(
            owner,
            &[ObjectChange {
                object,
                value: None,
            }],
        )
    }
    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        self.check(owner)?;
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(b"MOS1");
        header[4] = owner_code(owner);
        self.publish(&header)
    }
}
