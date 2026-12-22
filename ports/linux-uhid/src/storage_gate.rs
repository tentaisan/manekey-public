// SPDX-License-Identifier: AGPL-3.0-only

use manekey::ctaphid::storage::{FLASH_SECTOR_SIZE, check_page_schema};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};


pub fn check_fido(directory: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let name = entry?.file_name();
        if !["lock", "credentials", "pin", "assets", "persistent-auth"]
            .iter()
            .any(|allowed| name == *allowed)
        {
            return Err(io::Error::other("incompatible FIDO namespace"));
        }
    }
    for index in 0..2 {
        let path = directory.join("credentials").join(format!("page-{index}"));
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() != FLASH_SECTOR_SIZE as u64
        {
            return Err(io::Error::other("incompatible credential geometry"));
        }
        let mut file = fs::File::open(&path)?;
        let mut page = [0; FLASH_SECTOR_SIZE];
        file.read_exact(&mut page)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::other("credential geometry changed"));
        }
        check_page_schema(&page).map_err(|_| io::Error::other("unsupported credential schema"))?;
    }
    Ok(())
}
fn absolute(path: &Path) -> io::Result<std::path::PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(fs::canonicalize(parent)?.join(
        path.file_name()
            .ok_or_else(|| io::Error::other("missing storage name"))?,
    ))
}

pub fn check_disjoint(first: &Path, second: &Path) -> io::Result<()> {
    let first = absolute(first)?;
    let second = absolute(second)?;
    if first.starts_with(&second) || second.starts_with(&first) {
        return Err(io::Error::other("application storage namespaces overlap"));
    }
    Ok(())
}
