

pub mod key_binding;
pub mod key_storage;
#[cfg(feature = "object-mailbox")]
pub mod object_pages;
pub mod pages;
pub mod physical_bootstrap;
pub mod snapshot;
pub mod uid_storage;


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationId {
    Fido,
    Piv,
    OpenPgp,
    Oath,
    Custom(CustomApplicationId),
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustomApplicationId(u8);

impl CustomApplicationId {
    pub const fn new(code: u8) -> Option<Self> {
        if code >= 128 { Some(Self(code)) } else { None }
    }
}

impl ApplicationId {
    pub const fn from_storage_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Fido),
            2 => Some(Self::Piv),
            3 => Some(Self::OpenPgp),
            4 => Some(Self::Oath),
            128..=255 => Some(Self::Custom(CustomApplicationId(code))),
            _ => None,
        }
    }

    pub const fn storage_code(self) -> u8 {
        match self {
            Self::Fido => 1,
            Self::Piv => 2,
            Self::OpenPgp => 3,
            Self::Oath => 4,
            Self::Custom(id) => id.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    PublicData,
    PrivateState,
    KeyReference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectError {
    Missing,
    Denied,
    Expired,
    Full,
    BufferTooSmall,
    Corrupt,
    Io,
    Unsupported,
}



pub struct ApplicationPageBackend<B> {
    backend: B,
    owner: ApplicationId,
}

impl<B> ApplicationPageBackend<B> {
    pub const fn new(backend: B, trusted_owner: ApplicationId) -> Self {
        Self {
            backend,
            owner: trusted_owner,
        }
    }
    pub const fn owner(&self) -> ApplicationId {
        self.owner
    }
    pub fn for_application(
        &mut self,
        trusted_owner: ApplicationId,
    ) -> Result<&mut Self, ObjectError> {
        if trusted_owner != self.owner {
            return Err(ObjectError::Denied);
        }
        Ok(self)
    }
    pub fn into_backend(self) -> B {
        self.backend
    }
}

impl<B: crate::ctaphid::storage::StorageBackend> crate::ctaphid::storage::StorageBackend
    for ApplicationPageBackend<B>
{
    fn read_page(
        &mut self,
        page: usize,
        output: &mut [u8; crate::ctaphid::storage::FLASH_SECTOR_SIZE],
    ) -> Result<(), crate::ctaphid::storage::StorageError> {
        self.backend.read_page(page, output)
    }
    fn write_page(
        &mut self,
        page: usize,
        data: &[u8; crate::ctaphid::storage::FLASH_SECTOR_SIZE],
    ) -> Result<(), crate::ctaphid::storage::StorageError> {
        self.backend.write_page(page, data)
    }
    fn commit_page(&mut self, page: usize) -> Result<(), crate::ctaphid::storage::StorageError> {
        self.backend.commit_page(page)
    }
    fn clear_pages(&mut self) -> Result<(), crate::ctaphid::storage::StorageError> {
        self.backend.clear_pages()
    }
}



pub trait ObjectBackend {

    fn size(&mut self, _owner: ApplicationId, _object: ObjectId) -> Result<usize, ObjectError> {
        Err(ObjectError::Unsupported)
    }
    fn kind(&mut self, owner: ApplicationId, object: ObjectId) -> Result<ObjectKind, ObjectError>;
    fn read(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError>;
    fn write(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError>;
    fn remove(&mut self, owner: ApplicationId, object: ObjectId) -> Result<(), ObjectError>;
    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError>;
}



pub trait ObjectInventory: ObjectBackend {
    fn visit_objects(
        &mut self,
        owner: ApplicationId,
        visitor: &mut dyn FnMut(ObjectId, ObjectKind),
    ) -> Result<(), ObjectError>;
}

#[cfg(feature = "object-backend-alloc")]
extern crate alloc;

#[cfg(feature = "object-backend-alloc")]
impl<B: ObjectBackend + ?Sized> ObjectBackend for alloc::boxed::Box<B> {
    fn size(&mut self, owner: ApplicationId, object: ObjectId) -> Result<usize, ObjectError> {
        (**self).size(owner, object)
    }
    fn kind(&mut self, owner: ApplicationId, object: ObjectId) -> Result<ObjectKind, ObjectError> {
        (**self).kind(owner, object)
    }

    fn read(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        (**self).read(owner, object, output)
    }

    fn write(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        (**self).write(owner, object, kind, data)
    }

    fn remove(&mut self, owner: ApplicationId, object: ObjectId) -> Result<(), ObjectError> {
        (**self).remove(owner, object)
    }

    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        (**self).reset(owner)
    }
}



pub struct ApplicationObjects<'a, B> {
    backend: &'a mut B,
    owner: ApplicationId,
}

impl<'a, B: ObjectBackend> ApplicationObjects<'a, B> {
    pub fn new(backend: &'a mut B, trusted_owner: ApplicationId) -> Self {
        Self {
            backend,
            owner: trusted_owner,
        }
    }

    pub fn read_public(
        &mut self,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        if self.backend.kind(self.owner, object)? != ObjectKind::PublicData {
            return Err(ObjectError::Denied);
        }
        self.backend.read(self.owner, object, output)
    }


    pub fn read_state(
        &mut self,
        object: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.backend.read(self.owner, object, output)
    }

    pub fn write(
        &mut self,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
    ) -> Result<(), ObjectError> {
        match self.backend.kind(self.owner, object) {
            Ok(existing) if existing != kind => return Err(ObjectError::Denied),
            Ok(_) | Err(ObjectError::Missing) => {}
            Err(error) => return Err(error),
        }
        self.backend.write(self.owner, object, kind, data)
    }

    pub fn remove(&mut self, object: ObjectId) -> Result<(), ObjectError> {
        self.backend.remove(self.owner, object)
    }

    pub fn reset(&mut self) -> Result<(), ObjectError> {
        self.backend.reset(self.owner)
    }

    fn authorize(
        &self,
        grant: crate::authorization::AuthorizationGrant,
        live_scope: crate::authorization::RequestScope,
        operation: crate::authorization::Operation,
        object: Option<ObjectId>,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        crate::authorization::consume_grant(
            grant, live_scope, self.owner, operation, object, now_ms,
        )
        .map_err(|_| ObjectError::Denied)
    }


    pub fn read_authorized(
        &mut self,
        object: ObjectId,
        output: &mut [u8],
        grant: crate::authorization::AuthorizationGrant,
        live_scope: crate::authorization::RequestScope,
        now_ms: u64,
    ) -> Result<usize, ObjectError> {
        self.authorize(
            grant,
            live_scope,
            crate::authorization::Operation::ReadState,
            Some(object),
            now_ms,
        )?;
        self.read_state(object, output)
    }

    pub fn write_authorized(
        &mut self,
        object: ObjectId,
        kind: ObjectKind,
        data: &[u8],
        grant: crate::authorization::AuthorizationGrant,
        live_scope: crate::authorization::RequestScope,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        self.authorize(
            grant,
            live_scope,
            crate::authorization::Operation::Write,
            Some(object),
            now_ms,
        )?;
        self.write(object, kind, data)
    }

    pub fn remove_authorized(
        &mut self,
        object: ObjectId,
        grant: crate::authorization::AuthorizationGrant,
        live_scope: crate::authorization::RequestScope,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        self.authorize(
            grant,
            live_scope,
            crate::authorization::Operation::Delete,
            Some(object),
            now_ms,
        )?;
        self.remove(object)
    }

    pub fn reset_authorized(
        &mut self,
        grant: crate::authorization::AuthorizationGrant,
        live_scope: crate::authorization::RequestScope,
        now_ms: u64,
    ) -> Result<(), ObjectError> {
        self.authorize(
            grant,
            live_scope,
            crate::authorization::Operation::Reset,
            None,
            now_ms,
        )?;
        self.reset()
    }
}
