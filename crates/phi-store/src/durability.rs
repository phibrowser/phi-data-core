//! Directory persistence for the account's journaled file transitions.
//! Never treat unsupported directory flush as success. Callers hold the
//! account lock and validate the account paths before creating/replacing files.
use std::{fs::OpenOptions, io, path::Path};
pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // FlushFileBuffers needs write access, and CreateFile needs backup
        // semantics for a directory. OPEN_REPARSE_POINT avoids following a
        // replacement junction. These flags do not enable backup privilege.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x02000000 | 0x00200000)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "plain directory required",
            ));
        }
        file.sync_all()
    }
    #[cfg(not(windows))]
    {
        let file = OpenOptions::new().read(true).open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory required",
            ));
        }
        file.sync_all()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flushes_directory_and_refuses_file_or_missing_path() {
        let dir = std::env::temp_dir().join(format!(
            "phi-durability-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        sync_directory(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"test").unwrap();
        assert!(sync_directory(&file).is_err());
        assert!(sync_directory(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
