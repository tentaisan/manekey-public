





use super::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind};
use zeroize::Zeroizing;

const HEADER: usize = 12;
const MAGIC: &[u8; 4] = b"MUID";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArgument,
    UnsupportedFlags,
    Storage(ObjectError),
}

impl From<ObjectError> for Error {
    fn from(error: ObjectError) -> Self {
        Self::Storage(error)
    }
}



pub struct UidStorage<B, const S: usize, const N: usize> {
    backend: B,
    owner: ApplicationId,
}

impl<M: super::snapshot::SnapshotStorage, const C: usize, const S: usize, const N: usize>
    UidStorage<super::snapshot::ObjectSnapshot<M, C>, S, N>
{


    pub fn initialize_snapshot_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        medium: M,
        owner: ApplicationId,
    ) -> Result<&mut Self, Error> {
        if S == 0 || S > 65536 || N < HEADER {
            return Err(Error::InvalidArgument);
        }
        let pointer = destination.as_mut_ptr();
        // Only the backend subobject is borrowed before the owner is initialized.
        // ObjectSnapshot drops its own initialized fields on every open error.
        unsafe {
            let backend = &mut *core::ptr::addr_of_mut!((*pointer).backend)
                .cast::<core::mem::MaybeUninit<super::snapshot::ObjectSnapshot<M, C>>>();
            super::snapshot::ObjectSnapshot::initialize_in_place(backend, medium, owner)?;
            core::ptr::addr_of_mut!((*pointer).owner).write(owner);
            Ok(&mut *pointer)
        }
    }
}

impl<B: ObjectBackend, const S: usize, const N: usize> UidStorage<B, S, N> {
    pub fn new(backend: B, trusted_owner: ApplicationId) -> Result<Self, Error> {
        if S == 0 || S > 65536 || N < HEADER {
            return Err(Error::InvalidArgument);
        }
        Ok(Self {
            backend,
            owner: trusted_owner,
        })
    }

    pub fn into_backend(self) -> B {
        self.backend
    }

    fn read_slot(&mut self, slot: usize, record: &mut [u8; N]) -> Result<(u64, usize), Error> {
        let len = self
            .backend
            .read(self.owner, ObjectId(slot as u16), record)?;
        if !(HEADER..=N).contains(&len) || &record[..4] != MAGIC {
            return Err(ObjectError::Corrupt.into());
        }
        let uid = u64::from_le_bytes(record[4..HEADER].try_into().unwrap());
        if uid == 0 {
            return Err(ObjectError::Corrupt.into());
        }
        Ok((uid, len - HEADER))
    }

    // Scan the entire bounded namespace before returning a match. A duplicate
    // UID or foreign/corrupt record must not be mistaken for an empty slot.
    fn locate(&mut self, uid: u64) -> Result<(Option<usize>, Option<usize>), Error> {
        if uid == 0 {
            return Err(Error::InvalidArgument);
        }
        let mut found = None;
        let mut empty = None;
        let mut record = Zeroizing::new([0u8; N]);
        for slot in 0..S {
            match self.backend.kind(self.owner, ObjectId(slot as u16)) {
                Err(ObjectError::Missing) => {
                    empty.get_or_insert(slot);
                    continue;
                }
                Ok(ObjectKind::PrivateState) => {}
                Ok(_) => return Err(ObjectError::Corrupt.into()),
                Err(error) => return Err(error.into()),
            }
            let (stored, _) = self.read_slot(slot, &mut record)?;
            if stored == uid && found.replace(slot).is_some() {
                return Err(ObjectError::Corrupt.into());
            }
        }
        Ok((found, empty))
    }

    pub fn set(&mut self, uid: u64, data: &[u8], flags: u32) -> Result<(), Error> {
        // WRITE_ONCE is deliberately unsupported, never silently weakened.
        if flags != 0 {
            return Err(Error::UnsupportedFlags);
        }
        if data.len() > N - HEADER {
            return Err(ObjectError::Full.into());
        }
        let (found, empty) = self.locate(uid)?;
        let slot = found.or(empty).ok_or(ObjectError::Full)?;
        let mut record = Zeroizing::new([0u8; N]);
        record[..4].copy_from_slice(MAGIC);
        record[4..HEADER].copy_from_slice(&uid.to_le_bytes());
        record[HEADER..HEADER + data.len()].copy_from_slice(data);
        self.backend.write(
            self.owner,
            ObjectId(slot as u16),
            ObjectKind::PrivateState,
            &record[..HEADER + data.len()],
        )?;
        Ok(())
    }

    pub fn size(&mut self, uid: u64) -> Result<usize, Error> {
        let slot = self.locate(uid)?.0.ok_or(ObjectError::Missing)?;
        let mut record = Zeroizing::new([0u8; N]);
        let (stored, size) = self.read_slot(slot, &mut record)?;
        if stored != uid {
            return Err(ObjectError::Corrupt.into());
        }
        Ok(size)
    }



    pub fn get(&mut self, uid: u64, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        out.fill(0);
        let slot = self.locate(uid)?.0.ok_or(ObjectError::Missing)?;
        let mut record = Zeroizing::new([0u8; N]);
        let (stored, size) = self.read_slot(slot, &mut record)?;
        if stored != uid {
            return Err(ObjectError::Corrupt.into());
        }
        let end = offset
            .checked_add(out.len())
            .ok_or(Error::InvalidArgument)?;
        if end > size {
            return Err(Error::InvalidArgument);
        }
        out.copy_from_slice(&record[HEADER + offset..HEADER + end]);
        Ok(())
    }

    pub fn remove(&mut self, uid: u64) -> Result<(), Error> {
        let slot = self.locate(uid)?.0.ok_or(ObjectError::Missing)?;
        self.backend.remove(self.owner, ObjectId(slot as u16))?;
        Ok(())
    }
}
