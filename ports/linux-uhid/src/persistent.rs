// SPDX-License-Identifier: AGPL-3.0-only




use crate::backend::FileStorage;
use manekey::ctaphid::pin_uv_auth::{PersistentPinUvAuthTokenStorage, PinStorageError};
use manekey::ctaphid::storage::{FLASH_SECTOR_SIZE, StorageBackend};
use openssl::{
    rand::rand_bytes,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const ROOT_MAGIC: &[u8; 8] = b"MKPUROOT";
const STATE_MAGIC: &[u8; 8] = b"MKPUAT01";
const HEADER: usize = 32;
const END: usize = HEADER + 64 + 16;

pub struct FilePersistentTokens {
    pages: FileStorage,
    directory: PathBuf,
    owner: u32,
    root: Zeroizing<[u8; 32]>,
    failed: bool,


}

fn invalid() -> io::Error {
    io::Error::other("invalid persistent PUAT storage")
}

fn entry(path: &Path, owner: u32, directory: bool, required: bool) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.uid() == owner
                && m.mode() & 0o7777 == if directory { 0o700 } else { 0o600 }
                && if directory {
                    m.is_dir()
                } else {
                    m.is_file() && m.nlink() == 1
                } =>
        {
            Ok(())
        }
        Err(e) if !required && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        _ => Err(invalid()),
    }
}

impl FilePersistentTokens {

    pub fn open(parent: &Path) -> io::Result<Self> {
        let directory = parent.join("persistent-auth");
        // Linux procfs exposes the effective owner of this process.
        let owner = fs::metadata("/proc/self")?.uid();
        entry(&directory, owner, true, false)?;
        for name in ["lock", "page-0", "page-1", "next-0", "next-1"] {
            entry(&directory.join(name), owner, false, false)?;
        }
        let exists = [
            directory.join("page-0").try_exists()?,
            directory.join("page-1").try_exists()?,
        ];
        if exists[0] != exists[1] || (!exists[0] && directory.join("lock").try_exists()?) {
            return Err(invalid());
        }
        let pages = FileStorage::open(&directory)?;
        let mut this = Self {
            pages,
            directory,
            owner,
            root: Zeroizing::new([0; 32]),
            failed: false,


        };
        this.audit(exists[0])?;
        let mut root = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        let mut state = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        this.pages.read_page(0, &mut root).map_err(|_| invalid())?;
        this.pages.read_page(1, &mut state).map_err(|_| invalid())?;
        if root.iter().all(|b| *b == 0xff) && state.iter().all(|b| *b == 0xff) {
            rand_bytes(&mut this.root[..]).map_err(|_| invalid())?;
            root.fill(0);
            root[..8].copy_from_slice(ROOT_MAGIC);
            root[8] = 1;
            root[32..64].copy_from_slice(&this.root[..]);
            this.pages.write_page(0, &root).map_err(|_| invalid())?;
            this.write_snapshot(&[None, None]).map_err(|_| invalid())?;
        } else {
            Self::validate_root(&root)?;
            this.root.copy_from_slice(&root[32..64]);
            let _validated = Zeroizing::new(this.decode(&state)?);
        }
        this.audit(true)?;
        Ok(this)
    }

    fn audit(&self, required: bool) -> io::Result<()> {
        entry(&self.directory, self.owner, true, true)?;
        for name in ["lock", "page-0", "page-1", "next-0", "next-1"] {
            entry(
                &self.directory.join(name),
                self.owner,
                false,
                required && !name.starts_with("next-"),
            )?;
        }
        Ok(())
    }

    fn validate_root(page: &[u8; FLASH_SECTOR_SIZE]) -> io::Result<()> {
        if &page[..8] != ROOT_MAGIC
            || page[8] != 1
            || page[9..32].iter().chain(page[64..].iter()).any(|b| *b != 0)
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn decode(&self, page: &[u8; FLASH_SECTOR_SIZE]) -> io::Result<[Option<[u8; 32]>; 2]> {
        if &page[..8] != STATE_MAGIC
            || page[8] != 1
            || page[9] & !3 != 0
            || page[10..12]
                .iter()
                .chain(page[24..32].iter())
                .chain(page[END..].iter())
                .any(|b| *b != 0)
        {
            return Err(invalid());
        }
        let plaintext = Zeroizing::new(
            decrypt_aead(
                Cipher::aes_256_gcm(),
                &self.root[..],
                Some(&page[12..24]),
                &page[..HEADER],
                &page[HEADER..HEADER + 64],
                &page[HEADER + 64..END],
            )
            .map_err(|_| invalid())?,
        );
        if plaintext.len() != 64 {
            return Err(invalid());
        }
        let mut tokens = Zeroizing::new([None, None]);
        for (i, token) in tokens.iter_mut().enumerate() {
            let bytes = &plaintext[i * 32..(i + 1) * 32];
            if page[9] & (1 << i) != 0 {
                *token = Some(bytes.try_into().map_err(|_| invalid())?);
            } else if bytes.iter().any(|b| *b != 0) {
                return Err(invalid());
            }
        }
        Ok(*tokens)
    }

    fn read_snapshot(&mut self) -> Result<[Option<[u8; 32]>; 2], PinStorageError> {
        self.audit(true).map_err(|_| PinStorageError::ReadFailed)?;
        let mut page = Zeroizing::new([0; FLASH_SECTOR_SIZE]);
        self.pages
            .read_page(0, &mut page)
            .map_err(|_| PinStorageError::ReadFailed)?;
        Self::validate_root(&page).map_err(|_| PinStorageError::ReadFailed)?;
        if page[32..64] != self.root[..] {
            return Err(PinStorageError::ReadFailed);
        }
        self.pages
            .read_page(1, &mut page)
            .map_err(|_| PinStorageError::ReadFailed)?;
        self.decode(&page).map_err(|_| PinStorageError::ReadFailed)
    }

    fn write_snapshot(&mut self, tokens: &[Option<[u8; 32]>; 2]) -> Result<(), PinStorageError> {
        self.audit(false)
            .map_err(|_| PinStorageError::WriteFailed)?;
        let mut page = [0; FLASH_SECTOR_SIZE];
        page[..8].copy_from_slice(STATE_MAGIC);
        page[8] = 1;
        rand_bytes(&mut page[12..24]).map_err(|_| PinStorageError::WriteFailed)?;
        let mut plaintext = Zeroizing::new([0; 64]);
        for (i, token) in tokens.iter().enumerate() {
            if let Some(token) = token {
                page[9] |= 1 << i;
                plaintext[i * 32..(i + 1) * 32].copy_from_slice(token);
            }
        }
        let mut tag = [0; 16];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.root[..],
            Some(&page[12..24]),
            &page[..HEADER],
            &plaintext[..],
            &mut tag,
        )
        .map_err(|_| PinStorageError::WriteFailed)?;
        if ciphertext.len() != 64 {
            return Err(PinStorageError::WriteFailed);
        }
        page[HEADER..HEADER + 64].copy_from_slice(&ciphertext);
        page[HEADER + 64..END].copy_from_slice(&tag);
        self.pages
            .write_page(1, &page)
            .map_err(|_| PinStorageError::WriteFailed)?;




        self.audit(true).map_err(|_| PinStorageError::WriteFailed)
    }

    fn operation<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, PinStorageError>,
    ) -> Result<T, PinStorageError> {
        if self.failed {
            return Err(PinStorageError::ReadFailed);
        }
        let result = f(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn index(protocol: u8) -> Result<usize, PinStorageError> {
        match protocol {
            1 => Ok(0),
            2 => Ok(1),
            _ => Err(PinStorageError::Unsupported),
        }
    }
}

impl PersistentPinUvAuthTokenStorage for FilePersistentTokens {
    fn load_persistent_token(&mut self, protocol: u8) -> Result<Option<[u8; 32]>, PinStorageError> {
        let index = Self::index(protocol)?;
        self.operation(|s| Ok(Zeroizing::new(s.read_snapshot()?)[index]))
    }

    fn store_persistent_token(
        &mut self,
        protocol: u8,
        token: &[u8; 32],
    ) -> Result<(), PinStorageError> {
        let index = Self::index(protocol)?;
        self.operation(|s| {
            let mut tokens = Zeroizing::new(s.read_snapshot()?);
            tokens[index] = Some(*token);
            s.write_snapshot(&tokens)
        })
    }

    fn invalidate_persistent_tokens(&mut self) -> Result<(), PinStorageError> {
        self.operation(|s| {
            let _validated = Zeroizing::new(s.read_snapshot()?);
            s.write_snapshot(&[None, None])
        })
    }
}
