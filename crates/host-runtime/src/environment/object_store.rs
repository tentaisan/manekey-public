
use manekey::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectId, ObjectKind},
    crypto_service::CryptoError,
    ctaphid::{crypto::hmac_sha256_with_hash, hash::SoftwareSha256},
};
use openssl::{
    rand::rand_bytes,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const LIMIT: usize = 1024 * 1024;
pub(crate) const PUBLIC_LIMIT: usize = 16 * 1024;
pub(crate) const PRIVATE_LIMIT: usize = 8 * 1024;
const MAX_OBJECTS: usize = 32;
type Objects = BTreeMap<u16, (ObjectKind, Zeroizing<Vec<u8>>)>;
fn object_limit(kind: ObjectKind) -> usize {
    match kind {
        ObjectKind::PublicData => PUBLIC_LIMIT,
        ObjectKind::PrivateState => PRIVATE_LIMIT,
        ObjectKind::KeyReference => 32,
    }
}

pub struct HostObjectStore {
    owner: ApplicationId,
    magic: &'static [u8; 8],
    domain: &'static [u8],
    directory: PathBuf,
    pub(crate) root: Zeroizing<[u8; 32]>,
    pub(crate) objects: Objects,
    pub(crate) transaction: Option<Objects>,
    transaction_dirty: bool,
    _lock: File,
    pub(crate) faulted: bool,


}

pub(crate) fn io<T>(result: std::io::Result<T>) -> Result<T, ObjectError> {
    result.map_err(|_| ObjectError::Io)
}
pub(crate) fn crypto<T>(result: Result<T, openssl::error::ErrorStack>) -> Result<T, ObjectError> {
    result.map_err(|_| ObjectError::Io)
}
fn read(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, ObjectError> {
    let metadata = io(fs::symlink_metadata(path))?;
    if metadata.nlink() != 1 {
        return Err(ObjectError::Denied);
    }
    crate::assets::read(path, limit).map_err(|e| match e {
        CryptoError::Corrupt => ObjectError::Corrupt,
        _ => ObjectError::Io,
    })
}

pub fn read_private_input(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, ObjectError> {
    if limit > LIMIT {
        return Err(ObjectError::Full);
    }
    read(path, limit)
}
impl HostObjectStore {











    pub(crate) fn open_owned(
        path: &Path,
        owner: ApplicationId,
        magic: &'static [u8; 8],
        domain: &'static [u8],
    ) -> Result<Self, ObjectError> {
        // geteuid reads process identity and has no pointer preconditions.
        let uid = unsafe { libc::geteuid() };
        match fs::symlink_metadata(path) {
            Ok(m)
                if !m.is_dir()
                    || m.file_type().is_symlink()
                    || m.uid() != uid
                    || m.permissions().mode() & 0o077 != 0 =>
            {
                return Err(ObjectError::Denied);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                io(fs::create_dir(path))?;
                io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
            }
            Err(_) => return Err(ObjectError::Io),
        }
        for entry in io(fs::read_dir(path))? {
            let name = io(entry)?.file_name();
            if ![
                "lock",
                "root",
                "state",
                "state.pending",
                "admin-client-key",
                "ccid.sock",
                "ccid-control.sock",
            ]
            .iter()
            .any(|allowed| name == *allowed)
            {
                return Err(ObjectError::Corrupt);
            }
        }
        let lock = io(OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.join("lock")))?;
        let m = io(lock.metadata())?;
        if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.permissions().mode() & 0o077 != 0 {
            return Err(ObjectError::Denied);
        }
        lock.try_lock().map_err(|_| ObjectError::Denied)?;
        let root_path = path.join("root");
        let new = match fs::symlink_metadata(&root_path) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => return Err(ObjectError::Io),
        };
        let root = if new {
            for entry in io(fs::read_dir(path))? {
                if io(entry)?.file_name() != "lock" {
                    return Err(ObjectError::Corrupt);
                }
            }
            let mut root = Zeroizing::new([0u8; 32]);
            crypto(rand_bytes(&mut root[..]))?;
            let mut file = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&root_path))?;
            io(file.write_all(&root[..]))?;
            io(file.sync_all())?;
            io(io(File::open(path))?.sync_all())?;
            root
        } else {
            let bytes = read(&root_path, 32)?;
            Zeroizing::new(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| ObjectError::Corrupt)?,
            )
        };
        let mut store = Self {
            owner,
            magic,
            domain,
            directory: path.into(),
            root,
            objects: BTreeMap::new(),
            transaction: None,
            transaction_dirty: false,
            _lock: lock,
            faulted: false,


        };
        if new {
            store.commit(BTreeMap::new())?;
        } else {
            let bytes = read(&path.join("state"), LIMIT + 36)?;
            store.objects = store.decode(&bytes)?;
        }
        // A stale temporary file is never promoted to committed state.
        match fs::symlink_metadata(path.join("state.pending")) {
            Ok(m)
                if m.is_file()
                    && !m.file_type().is_symlink()
                    && m.uid() == uid
                    && m.nlink() == 1 =>
            {
                io(fs::remove_file(path.join("state.pending")))?;
                io(io(File::open(path))?.sync_all())?;
            }
            Ok(_) => return Err(ObjectError::Denied),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ObjectError::Io),
        }
        Ok(store)
    }

    pub(crate) fn ensure(&self) -> Result<(), ObjectError> {
        if self.faulted {
            Err(ObjectError::Corrupt)
        } else {
            Ok(())
        }
    }
    pub(crate) fn ensure_owner(&self, owner: ApplicationId) -> Result<(), ObjectError> {
        self.ensure()?;
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        Ok(())
    }

    pub fn begin_transaction(&mut self) -> Result<(), ObjectError> {
        self.ensure()?;
        if self.transaction.is_some() {
            return Err(ObjectError::Denied);
        }
        self.transaction = Some(self.objects.clone());
        self.transaction_dirty = false;
        Ok(())
    }

    pub fn finish_transaction(&mut self, accepted: bool) -> Result<(), ObjectError> {
        self.ensure()?;
        let previous = self.transaction.take().ok_or(ObjectError::Denied)?;
        let staged = std::mem::replace(&mut self.objects, previous);
        let dirty = std::mem::take(&mut self.transaction_dirty);
        if accepted && dirty {
            self.commit(staged)
        } else {
            Ok(())
        }
    }
    pub(crate) fn snapshot_key(&self) -> Result<Zeroizing<[u8; 32]>, ObjectError> {
        hmac_sha256_with_hash(&mut SoftwareSha256, &self.root[..], &[self.domain])
            .map(Zeroizing::new)
            .ok_or(ObjectError::Io)
    }
    pub(crate) fn decode(&self, bytes: &[u8]) -> Result<Objects, ObjectError> {
        if bytes.len() < 36 || &bytes[..8] != self.magic {
            return Err(ObjectError::Corrupt);
        }
        let plain = Zeroizing::new(
            decrypt_aead(
                Cipher::aes_256_gcm(),
                &self.snapshot_key()?[..],
                Some(&bytes[8..20]),
                self.magic,
                &bytes[36..],
                &bytes[20..36],
            )
            .map_err(|_| ObjectError::Corrupt)?,
        );
        if plain.len() < 2 {
            return Err(ObjectError::Corrupt);
        }
        let count = u16::from_be_bytes(plain[..2].try_into().unwrap()) as usize;
        if count > MAX_OBJECTS {
            return Err(ObjectError::Corrupt);
        }
        let mut tail = &plain[2..];
        let mut objects = BTreeMap::new();
        for _ in 0..count {
            if tail.len() < 7 {
                return Err(ObjectError::Corrupt);
            }
            let id = u16::from_be_bytes(tail[..2].try_into().unwrap());
            let kind = match tail[2] {
                0 => ObjectKind::PublicData,
                1 => ObjectKind::PrivateState,
                2 => ObjectKind::KeyReference,
                _ => return Err(ObjectError::Corrupt),
            };
            let length = u32::from_be_bytes(tail[3..7].try_into().unwrap()) as usize;
            if length > object_limit(kind) || length > tail.len() - 7 || objects.contains_key(&id) {
                return Err(ObjectError::Corrupt);
            }
            objects.insert(id, (kind, Zeroizing::new(tail[7..7 + length].to_vec())));
            tail = &tail[7 + length..];
        }
        if !tail.is_empty() {
            return Err(ObjectError::Corrupt);
        }
        Ok(objects)
    }
    pub(crate) fn commit(&mut self, objects: Objects) -> Result<(), ObjectError> {
        self.ensure()?;
        if objects.len() > MAX_OBJECTS {
            return Err(ObjectError::Full);
        }
        let mut plain = Zeroizing::new(Vec::new());
        plain.extend_from_slice(&(objects.len() as u16).to_be_bytes());
        for (id, (kind, value)) in &objects {
            if value.len() > object_limit(*kind)
                || plain
                    .len()
                    .checked_add(7 + value.len())
                    .is_none_or(|n| n > LIMIT)
            {
                return Err(ObjectError::Full);
            }
            plain.extend_from_slice(&id.to_be_bytes());
            plain.push(match kind {
                ObjectKind::PublicData => 0,
                ObjectKind::PrivateState => 1,
                ObjectKind::KeyReference => 2,
            });
            plain.extend_from_slice(&(value.len() as u32).to_be_bytes());
            plain.extend_from_slice(value);
        }
        if self.transaction.is_some() {
            self.objects = objects;
            self.transaction_dirty = true;
            return Ok(());
        }
        let mut nonce = [0u8; 12];
        crypto(rand_bytes(&mut nonce))?;
        let mut tag = [0u8; 16];
        let encrypted = encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.snapshot_key()?[..],
            Some(&nonce),
            self.magic,
            &plain,
            &mut tag,
        )
        .map_err(|_| ObjectError::Io)?;
        let pending = self.directory.join("state.pending");
        let result = (|| {
            let mut file = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&pending))?;
            io(file.write_all(self.magic))?;
            io(file.write_all(&nonce))?;
            io(file.write_all(&tag))?;
            io(file.write_all(&encrypted))?;
            io(file.sync_all())?;




            io(fs::rename(&pending, self.directory.join("state")))?;




            io(io(File::open(&self.directory))?.sync_all())
        })();
        if result.is_err() {
            self.faulted = true;
            // Reopening authenticates the committed snapshot before recovery.
            return result;
        }
        self.objects = objects;
        Ok(())
    }
}
impl ObjectBackend for HostObjectStore {
    fn kind(&mut self, owner: ApplicationId, id: ObjectId) -> Result<ObjectKind, ObjectError> {
        self.ensure()?;
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        self.objects
            .get(&id.0)
            .map(|v| v.0)
            .ok_or(ObjectError::Missing)
    }
    fn read(
        &mut self,
        owner: ApplicationId,
        id: ObjectId,
        output: &mut [u8],
    ) -> Result<usize, ObjectError> {
        self.kind(owner, id)?;
        let value = &self.objects[&id.0].1;
        output
            .get_mut(..value.len())
            .ok_or(ObjectError::BufferTooSmall)?
            .copy_from_slice(value);
        Ok(value.len())
    }
    fn write(
        &mut self,
        owner: ApplicationId,
        id: ObjectId,
        kind: ObjectKind,
        value: &[u8],
    ) -> Result<(), ObjectError> {
        self.ensure()?;
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        if value.len() > object_limit(kind) {
            return Err(ObjectError::Full);
        }
        if self
            .objects
            .get(&id.0)
            .is_some_and(|record| record.0 != kind)
        {
            return Err(ObjectError::Denied);
        }
        let mut objects = self.objects.clone();
        objects.insert(id.0, (kind, Zeroizing::new(value.to_vec())));
        self.commit(objects)
    }
    fn remove(&mut self, owner: ApplicationId, id: ObjectId) -> Result<(), ObjectError> {
        self.kind(owner, id)?;
        let mut objects = self.objects.clone();
        objects.remove(&id.0);
        self.commit(objects)
    }
    fn reset(&mut self, owner: ApplicationId) -> Result<(), ObjectError> {
        self.ensure()?;
        if owner != self.owner {
            return Err(ObjectError::Denied);
        }
        self.commit(BTreeMap::new())
    }
}
