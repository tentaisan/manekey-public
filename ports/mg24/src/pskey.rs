
use manekey::application::{
    ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectInventory, ObjectKind,
};
use manekey::{
    application::snapshot::{
        ObjectSnapshot,
        wrapped::{Banks, WrappedSnapshot},
    },
    crypto_service::key_wrap::OpaqueAes256Blocks,
};

pub const SNAPSHOT_CONTEXT: [u8; 8] = *b"MGPSK001";
pub type WrappedKeys<B, K, const N: usize, const C: usize> =
    Keys<ObjectSnapshot<WrappedSnapshot<B, K, N>, C>>;




pub fn open_wrapped<B: Banks, K: OpaqueAes256Blocks, const N: usize, const C: usize>(
    banks: B,
    key: K,
    trusted_owner: ApplicationId,
) -> Result<WrappedKeys<B, K, N, C>, ObjectError> {
    if C > WrappedSnapshot::<B, K, N>::capacity() {
        return Err(ObjectError::Full);
    }
    let media = WrappedSnapshot::new(banks, key, SNAPSHOT_CONTEXT);
    Ok(Keys::new(
        ObjectSnapshot::open(media, trusted_owner)?,
        trusted_owner,
    ))
}



pub struct Keys<B> {
    backend: B,
    owner: ApplicationId,
}

impl<M: manekey::application::snapshot::SnapshotStorage, const C: usize>
    Keys<ObjectSnapshot<M, C>>
{

    pub fn initialize_snapshot_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        medium: M,
        owner: ApplicationId,
    ) -> Result<&mut Self, ObjectError> {
        let pointer = destination.as_mut_ptr();
        unsafe {
            let backend = &mut *core::ptr::addr_of_mut!((*pointer).backend)
                .cast::<core::mem::MaybeUninit<ObjectSnapshot<M, C>>>();
            ObjectSnapshot::initialize_in_place(backend, medium, owner)?;
            core::ptr::addr_of_mut!((*pointer).owner).write(owner);
            Ok(&mut *pointer)
        }
    }
}


pub fn initialize_wrapped<B: Banks, K: OpaqueAes256Blocks, const N: usize, const C: usize>(
    destination: &mut core::mem::MaybeUninit<WrappedKeys<B, K, N, C>>,
    banks: B,
    key: K,
    owner: ApplicationId,
) -> Result<&mut WrappedKeys<B, K, N, C>, ObjectError> {
    if C > WrappedSnapshot::<B, K, N>::capacity() {
        return Err(ObjectError::Full);
    }
    Keys::initialize_snapshot_in_place(
        destination,
        WrappedSnapshot::new(banks, key, SNAPSHOT_CONTEXT),
        owner,
    )
}

impl<B: ObjectInventory> Keys<B> {

    pub fn enumerate(
        &mut self,
        min: u32,
        max: u32,
        output: &mut [u32],
    ) -> Result<usize, ObjectError> {
        let mut count = 0;
        let mut foreign_kind = false;
        self.backend.visit_objects(self.owner, &mut |id, kind| {
            let key = 0x40000 | u32::from(id.0);
            if key < min || key > max {
                return;
            }
            if kind != ObjectKind::PrivateState {
                foreign_kind = true;
                return;
            }
            if output.is_empty() {
                count += 1;
            } else if count < output.len() {
                output[count] = key;
                count += 1;
            }
        })?;
        if foreign_kind {
            return Err(ObjectError::Denied);
        }
        Ok(count)
    }
}





impl<B: ObjectBackend> Keys<B> {
    pub fn size(&mut self, key: u32) -> Result<usize, ObjectError> {
        let object = Self::object(key)?;
        self.private(object)?;
        self.backend.size(self.owner, object)
    }
    pub const fn new(backend: B, trusted_owner: ApplicationId) -> Self {
        Self {
            backend,
            owner: trusted_owner,
        }
    }

    fn object(key: u32) -> Result<ObjectId, ObjectError> {

        if key & 0xffff_0000 != 0x0004_0000 {
            return Err(ObjectError::Denied);
        }
        Ok(ObjectId(key as u16))
    }

    fn private(&mut self, object: ObjectId) -> Result<(), ObjectError> {
        if self.backend.kind(self.owner, object)? != ObjectKind::PrivateState {
            return Err(ObjectError::Denied);
        }
        Ok(())
    }


    pub fn ready(&mut self) -> Result<(), ObjectError> {
        match self.backend.kind(self.owner, ObjectId(0)) {
            Ok(ObjectKind::PrivateState) | Err(ObjectError::Missing) => Ok(()),
            Ok(_) => Err(ObjectError::Denied),
            Err(error) => Err(error),
        }
    }

    pub fn read(&mut self, key: u32, output: &mut [u8]) -> Result<usize, ObjectError> {
        let object = Self::object(key)?;
        self.private(object)?;
        self.backend.read(self.owner, object, output)
    }

    pub fn write(&mut self, key: u32, value: &[u8]) -> Result<(), ObjectError> {
        let object = Self::object(key)?;
        match self.backend.kind(self.owner, object) {
            Ok(ObjectKind::PrivateState) | Err(ObjectError::Missing) => {}
            Ok(_) => return Err(ObjectError::Denied),
            Err(error) => return Err(error),
        }
        self.backend
            .write(self.owner, object, ObjectKind::PrivateState, value)
    }

    pub fn remove(&mut self, key: u32) -> Result<(), ObjectError> {
        let object = Self::object(key)?;
        self.private(object)?;
        self.backend.remove(self.owner, object)
    }
}
