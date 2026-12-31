//! Account-scoped advisory OS lock, held independently of SQLite transactions.
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io,
    path::{Component, Path, PathBuf},
};

#[derive(Debug)]
pub enum Error {
    InvalidPath,
    Busy,
    Io(io::ErrorKind),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account lock error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Owns exactly one opened handle; it cannot be cloned, unlocked early or used
/// for data IO. Dropping the owner explicitly releases the advisory lock; process
/// exit also closes its handle.
/// Never remove the lock file, which would let another inode acquire a lock.
pub struct AccountLock {
    _file: File,
    directory: PathBuf,
}

impl Drop for AccountLock {
    fn drop(&mut self) {
        // A spawned process may temporarily inherit this open-file description
        // until exec closes its CLOEXEC handle. Closing only our handle lets
        // that duplicate prolong the lock past this owner's lifetime. Unlock
        // the shared description now; File close remains the fallback on error.
        let _ = fs2::FileExt::unlock(&self._file);
    }
}

impl AccountLock {
    /// The host must supply its private, stable per-account control directory.
    /// No directories are created; missing paths and symbolic-link components
    /// are refused. Protecting directories from hostile replacement and choosing
    /// supported local filesystems remain host/platform requirements.
    pub fn acquire(directory: &Path) -> Result<Self, Error> {
        validate_path(directory, false)?;
        if !fs::symlink_metadata(directory)?.is_dir() {
            return Err(Error::InvalidPath);
        }
        let path = directory.join("account.lock");
        validate_path(&path, true)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(Error::InvalidPath);
        }
        // Explicit trait call avoids the newer std method and keeps Rust 1.85.
        fs2::FileExt::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock
                || error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
            {
                Error::Busy
            } else {
                Error::from(error)
            }
        })?;
        Ok(Self {
            _file: file,
            directory: directory.to_owned(),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

pub(crate) fn validate_path(path: &Path, allow_missing_leaf: bool) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::InvalidPath);
    }
    let mut prefix = PathBuf::new();
    for part in path.components() {
        if matches!(part, Component::ParentDir | Component::CurDir) {
            return Err(Error::InvalidPath);
        }
        prefix.push(part.as_os_str());
        // A Windows drive prefix is not a filesystem entry until RootDir
        // follows it. In particular symlink_metadata(r"\\?\C:") fails.
        #[cfg(windows)]
        if let Component::Prefix(value) = part {
            if !matches!(
                value.kind(),
                std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
            ) {
                return Err(Error::InvalidPath);
            }
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() => return Err(Error::InvalidPath),
            #[cfg(windows)]
            Ok(metadata)
                if std::os::windows::fs::MetadataExt::file_attributes(&metadata) & 0x400 != 0 =>
            {
                return Err(Error::InvalidPath);
            }
            Ok(_) => {}
            Err(error)
                if allow_missing_leaf
                    && prefix == path
                    && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_owner_release_is_not_delayed_by_an_inherited_file_description() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("phi-lock-inheritance-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Directory(dir.clone());
        let owner = AccountLock::acquire(&dir).unwrap();
        // A fork temporarily duplicates the same open-file description before
        // exec closes CLOEXEC descriptors. A duplicate keeps that lifetime
        // deterministic here, without unsafe fork code or timing assumptions.
        let inherited = owner._file.try_clone().unwrap();
        assert!(matches!(AccountLock::acquire(&dir), Err(Error::Busy)));
        drop(owner);
        let successor = AccountLock::acquire(&dir).unwrap();
        drop(inherited);
        assert!(matches!(AccountLock::acquire(&dir), Err(Error::Busy)));
        drop(successor);
        drop(AccountLock::acquire(&dir).unwrap());
    }
}
