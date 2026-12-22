

use manekey::{
    application::{ApplicationId, ObjectId},
    authorization::{AuthorizationGrant, AuthorizationSession, Operation},
    crypto_service::{
        CryptoError, SignatureAlgorithm, SignatureBackend,
        asset_handle::{self, AssetHeader, owner_tag},
    },
    ctaphid::{crypto::hmac_sha256_with_hash, entropy::EntropySource, hash::SoftwareSha256},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_SECRET: usize = 8192;
const MAX_RECORD: usize = 36 + MAX_SECRET + 64 + 32;
const MAX_TOTAL: u64 = 1024 * 1024;
const SIGN: u8 = 1;

pub struct HostAssets<B> {
    directory: PathBuf,
    root: Zeroizing<[u8; 32]>,
    _lock: File,
    backend: B,


}
struct Asset {
    nonce: [u8; 16],
    bytes: Zeroizing<Vec<u8>>,
    secret_len: usize,
}

impl<B: SignatureBackend> manekey::crypto_service::SignatureAssets for HostAssets<B> {
    fn supports_algorithm(&self, a: SignatureAlgorithm) -> bool {
        self.backend
            .capabilities(a)
            .is_some_and(|c| c.generate && c.sign_message && !c.export_secret)
    }
    fn algorithm_for(
        &self,
        owner: ApplicationId,
        handle: &[u8; 32],
    ) -> Result<SignatureAlgorithm, CryptoError> {
        HostAssets::algorithm_for(self, owner, handle)
    }
    fn public_key_cose(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        HostAssets::public_key_cose(self, owner, a, handle, output)
    }
    fn storage_capabilities(&self) -> manekey::crypto_service::KeyStorageCapabilities {
        self.capabilities()
    }
    fn protection_for(
        &self,
        owner: ApplicationId,
        handle: &[u8; 32],
    ) -> Result<manekey::crypto_service::capabilities::StorageProtection, CryptoError> {
        HostAssets::algorithm_for(self, owner, handle)?;
        Ok(self.capabilities().into())
    }
    fn create(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
    ) -> Result<[u8; 32], CryptoError> {
        HostAssets::create(self, owner, object, a, entropy)
    }
    fn public_key(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        HostAssets::public_key(self, owner, a, handle, output)
    }
    fn sign_request(
        &mut self,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
        request: &manekey::crypto_service::SigningRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        HostAssets::sign_request(self, session, grant, now, request, output)
    }
    fn release(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
    ) -> Result<(), CryptoError> {
        HostAssets::release(self, owner, a, handle)
    }
    fn reset(&mut self, owner: ApplicationId) -> Result<(), CryptoError> {
        HostAssets::reset(self, owner)
    }
    fn collect(
        &mut self,
        owner: ApplicationId,
        references: &[(SignatureAlgorithm, [u8; 32])],
    ) -> Result<(), CryptoError> {
        HostAssets::collect(self, owner, references)
    }
    fn prf(
        &self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        verified: bool,
        input: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        HostAssets::prf(self, owner, a, handle, verified, input)
    }
}

fn io<T>(r: std::io::Result<T>) -> Result<T, CryptoError> {
    r.map_err(|_| CryptoError::Io)
}
fn mac(root: &[u8; 32], parts: &[&[u8]]) -> Result<[u8; 32], CryptoError> {
    hmac_sha256_with_hash(&mut SoftwareSha256, root, parts).ok_or(CryptoError::Backend)
}
fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
}
pub(crate) fn read(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = io(options.open(path))?;
    let meta = io(file.metadata())?;
    // geteuid only reads process identity and has no pointer preconditions.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > limit as u64
    {
        return Err(CryptoError::Corrupt);
    }
    // Keep a single allocation while reading secrets; growth during read is rejected.
    let mut bytes = Zeroizing::new(vec![0; limit + 1]);
    let mut used = 0;
    while used < bytes.len() {
        let count = io(file.read(&mut bytes[used..]))?;
        if count == 0 {
            break;
        }
        used += count;
    }
    if used > limit {
        return Err(CryptoError::Corrupt);
    }
    bytes.truncate(used);
    Ok(bytes)
}

impl<B: SignatureBackend> HostAssets<B> {
    pub fn algorithm_for(
        &self,
        owner: ApplicationId,
        handle: &[u8; 32],
    ) -> Result<SignatureAlgorithm, CryptoError> {
        let header = AssetHeader::decode(handle)?;
        let bytes = read(&self.path(owner, header.object), MAX_RECORD)?;
        if bytes.len() < 36 {
            return Err(CryptoError::Corrupt);
        }
        let a = SignatureAlgorithm::from_storage(
            bytes[10],
            u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
        )
        .ok_or(CryptoError::Corrupt)?;
        self.load(owner, a, handle)?;
        Ok(a)
    }
    pub fn public_key_cose(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let result = (|| {
            let asset = self.load(owner, a, handle)?;
            let mut public = vec![0; a.public_key_max()];
            let len =
                self.backend
                    .public_key(a, &asset.bytes[36..36 + asset.secret_len], &mut public)?;
            self.backend.public_key_cose(a, &public[..len], output)
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }
    pub const fn capabilities(&self) -> manekey::crypto_service::KeyStorageCapabilities {
        manekey::crypto_service::KeyStorageCapabilities {
            private_asset_max: MAX_SECRET,
            public_object_max: 0,
            persistent: true,
            secret_cpu_visible: true,
            hardware_wrap: false,
            export_secret: false,
        }
    }

    pub fn open(
        path: &Path,
        backend: B,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self, CryptoError> {
        // geteuid reads process identity and has no pointer preconditions.
        let uid = unsafe { libc::geteuid() };
        match fs::symlink_metadata(path) {
            Ok(m)
                if !m.is_dir()
                    || m.file_type().is_symlink()
                    || m.uid() != uid
                    || m.permissions().mode() & 0o077 != 0 =>
            {
                return Err(CryptoError::Denied);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                io(fs::create_dir(path))?;
                io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
            }
            Err(_) => return Err(CryptoError::Io),
        }
        let lock = io(OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.join("lock")))?;
        lock.try_lock().map_err(|_| CryptoError::Busy)?;
        let root_path = path.join("root");
        let root = if root_path.try_exists().map_err(|_| CryptoError::Io)? {
            let bytes = read(&root_path, 72)?;
            if bytes.len() != 72 || &bytes[..8] != b"MKROOT01" {
                return Err(CryptoError::Corrupt);
            }
            let root: [u8; 32] = bytes[8..40].try_into().unwrap();
            if !equal(&mac(&root, &[b"root-v1", &bytes[..40]])?, &bytes[40..]) {
                return Err(CryptoError::Corrupt);
            }
            Zeroizing::new(root)
        } else {
            for entry in io(fs::read_dir(path))? {
                if io(entry)?.file_name() != "lock" {
                    return Err(CryptoError::Corrupt);
                }
            }
            let mut root = Zeroizing::new([0; 32]);
            entropy
                .fill_entropy(&mut root[..])
                .map_err(|_| CryptoError::Entropy)?;
            let mut bytes = Zeroizing::new(Vec::with_capacity(72));
            bytes.extend_from_slice(b"MKROOT01");
            bytes.extend_from_slice(&root[..]);
            let tag = mac(&root, &[b"root-v1", &bytes])?;
            bytes.extend_from_slice(&tag);
            let mut f = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&root_path))?;
            io(f.write_all(&bytes))?;
            io(f.sync_all())?;
            io(io(File::open(path))?.sync_all())?;
            root
        };
        Ok(Self {
            directory: path.into(),
            root,
            _lock: lock,
            backend,


        })
    }
    fn path(&self, owner: ApplicationId, object: ObjectId) -> PathBuf {
        self.directory
            .join(format!("{}-{}.asset", owner_tag(owner), object.0))
    }
    fn atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), CryptoError> {
        let temp = path.with_extension("pending");
        let mut created = false;
        let result = (|| {




            let mut f = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temp))?;
            created = true;
            io(f.write_all(bytes))?;
            io(f.sync_all())?;




            io(fs::rename(&temp, path))?;




            io(io(File::open(&self.directory))?.sync_all())
        })();
        if result.is_err() && created {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    pub fn create(
        &mut self,
        owner: ApplicationId,
        object: ObjectId,
        a: SignatureAlgorithm,
        entropy: &mut dyn EntropySource,
    ) -> Result<[u8; 32], CryptoError> {
        let capability = self
            .backend
            .capabilities(a)
            .ok_or(CryptoError::Unsupported)?;
        if !capability.generate || !capability.sign_message || capability.export_secret {
            return Err(CryptoError::Unsupported);
        }
        let path = self.path(owner, object);
        if io(path.try_exists())? || io(path.with_extension("dead").try_exists())? {
            return Err(CryptoError::Busy);
        }
        let mut total = 0u64;
        for e in io(fs::read_dir(&self.directory))? {
            total = total
                .checked_add(io(io(e)?.metadata())?.len())
                .ok_or(CryptoError::Full)?;
        }
        // Reserve one transaction/control record as well as the new asset.
        if total + 2 * MAX_RECORD as u64 > MAX_TOTAL {
            return Err(CryptoError::Full);
        }
        let mut secret = Zeroizing::new(vec![0; MAX_SECRET]);
        let len = self.backend.generate_key(a, entropy, &mut secret)?;
        if len == 0 || len > MAX_SECRET {
            return Err(CryptoError::InvalidKey);
        }
        let mut nonce = [0; 16];
        entropy
            .fill_entropy(&mut nonce)
            .map_err(|_| CryptoError::Entropy)?;
        let mut prf = Zeroizing::new([0; 64]);
        entropy
            .fill_entropy(&mut prf[..32])
            .map_err(|_| CryptoError::Entropy)?;
        entropy
            .fill_entropy(&mut prf[32..])
            .map_err(|_| CryptoError::Entropy)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_RECORD));
        bytes.extend_from_slice(b"MKASSET1");
        bytes.extend_from_slice(&[1, owner_tag(owner), a.storage_tag(), SIGN]);
        bytes.extend_from_slice(&object.0.to_le_bytes());
        bytes.extend_from_slice(&a.parameter().to_le_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&(len as u32).to_le_bytes());
        bytes.extend_from_slice(&secret[..len]);
        bytes.extend_from_slice(&prf[..]);
        let tag = mac(&self.root, &[b"asset-v1", &bytes])?;
        bytes.extend_from_slice(&tag);
        self.atomic(&path, &bytes)?;
        asset_handle::bind(
            &mut SoftwareSha256,
            &self.root,
            owner,
            object,
            a,
            SIGN,
            &nonce,
        )
    }
    fn load(
        &self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
    ) -> Result<Asset, CryptoError> {
        let h = AssetHeader::decode(handle)?;
        let path = self.path(owner, h.object);
        if io(path.with_extension("dead").try_exists())? {
            return Err(CryptoError::Missing);
        }
        let bytes = read(&path, MAX_RECORD)?;
        if bytes.len() < 132
            || &bytes[..8] != b"MKASSET1"
            || bytes[8..12] != [1, owner_tag(owner), a.storage_tag(), SIGN]
            || bytes[12..14] != h.object.0.to_le_bytes()
            || bytes[14..16] != a.parameter().to_le_bytes()
        {
            return Err(CryptoError::Corrupt);
        }
        let len = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_SECRET || bytes.len() != 36 + len + 64 + 32 {
            return Err(CryptoError::Corrupt);
        }
        let end = bytes.len() - 32;
        if !equal(
            &mac(&self.root, &[b"asset-v1", &bytes[..end]])?,
            &bytes[end..],
        ) {
            return Err(CryptoError::Corrupt);
        }
        let nonce = bytes[16..32].try_into().unwrap();
        asset_handle::authenticate(
            &mut SoftwareSha256,
            &self.root,
            owner,
            a,
            SIGN,
            &nonce,
            handle,
        )?;
        Ok(Asset {
            nonce,
            bytes,
            secret_len: len,
        })
    }
    pub fn public_key(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let result = (|| {
            let asset = self.load(owner, a, handle)?;
            self.backend
                .public_key(a, &asset.bytes[36..36 + asset.secret_len], output)
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }
    pub fn sign(
        &mut self,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        message: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let request = manekey::crypto_service::SigningRequest::new(session, a, *handle, message);
        match request {
            Ok(request) => self.sign_request(session, grant, now, &request, output),
            Err(e) => {
                output.zeroize();
                Err(e)
            }
        }
    }
    pub fn sign_request(
        &mut self,
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
        request: &manekey::crypto_service::SigningRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let result = (|| {
            let scope = session.current().ok_or(CryptoError::Denied)?;
            if scope != request.scope() {
                return Err(CryptoError::Denied);
            }
            let a = request.algorithm();
            let handle = request.handle();
            let message = request.message();
            let h = AssetHeader::decode(handle)?;
            if scope.operation != Operation::Sign || scope.object != Some(h.object) {
                return Err(CryptoError::Denied);
            }
            let asset = self.load(scope.application, a, handle)?;
            grant.consume(scope, now).map_err(|_| CryptoError::Denied)?;
            self.backend
                .sign(a, &asset.bytes[36..36 + asset.secret_len], message, output)
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }

    pub fn release(
        &mut self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
    ) -> Result<(), CryptoError> {
        let asset = self.load(owner, a, handle)?;
        let path = self.path(owner, AssetHeader::decode(handle)?.object);
        let mut dead = Vec::from(&b"MKDEAD01"[..]);
        dead.extend_from_slice(&asset.nonce);
        dead.extend_from_slice(&mac(&self.root, &[b"dead-v1", &dead])?);
        self.atomic(&path.with_extension("dead"), &dead)?;
        io(fs::remove_file(&path))?;
        io(io(File::open(&self.directory))?.sync_all())?;
        // Retain invalidation until secret removal is durable; a crash before cleanup stays denied.
        io(fs::remove_file(path.with_extension("dead")))?;
        io(io(File::open(&self.directory))?.sync_all())
    }
    pub fn prf(
        &self,
        owner: ApplicationId,
        a: SignatureAlgorithm,
        handle: &[u8; 32],
        verified: bool,
        input: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let asset = self.load(owner, a, handle)?;
        let start = 36 + asset.secret_len + usize::from(verified) * 32;
        mac(asset.bytes[start..start + 32].try_into().unwrap(), &[input])
    }
    pub(crate) fn inventory(
        &self,
    ) -> Result<Vec<(ApplicationId, SignatureAlgorithm, [u8; 32])>, CryptoError> {
        let mut assets = Vec::new();
        for entry in io(fs::read_dir(&self.directory))? {
            let path = io(entry)?.path();
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(CryptoError::Corrupt)?;
            if name == "root" || name == "lock" {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("asset") {
                return Err(CryptoError::Corrupt);
            }
            let bytes = read(&path, MAX_RECORD)?;
            if bytes.len() < 36 {
                return Err(CryptoError::Corrupt);
            }
            let owner = ApplicationId::from_storage_code(bytes[9]).ok_or(CryptoError::Corrupt)?;
            let a = SignatureAlgorithm::from_storage(
                bytes[10],
                u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
            )
            .ok_or(CryptoError::Corrupt)?;
            let object = ObjectId(u16::from_le_bytes(bytes[12..14].try_into().unwrap()));
            if path != self.path(owner, object) {
                return Err(CryptoError::Corrupt);
            }
            let nonce = bytes[16..32].try_into().unwrap();
            let handle = asset_handle::bind(
                &mut SoftwareSha256,
                &self.root,
                owner,
                object,
                a,
                SIGN,
                &nonce,
            )?;
            self.load(owner, a, &handle).map_err(|e| {
                if e == CryptoError::Missing {
                    CryptoError::Corrupt
                } else {
                    e
                }
            })?;
            assets.push((owner, a, handle));
        }
        Ok(assets)
    }

    pub fn collect(
        &mut self,
        owner: ApplicationId,
        references: &[(SignatureAlgorithm, [u8; 32])],
    ) -> Result<(), CryptoError> {
        for (a, handle) in references {
            self.load(owner, *a, handle)?;
        }
        let inventory = self.inventory()?;
        for (o, a, h) in inventory {
            if o == owner && !references.contains(&(a, h)) {
                self.release(o, a, &h)?;
            }
        }
        Ok(())
    }

    pub fn reset(&mut self, owner: ApplicationId) -> Result<(), CryptoError> {
        self.collect(owner, &[])
    }
}
