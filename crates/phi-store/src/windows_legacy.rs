//! Read a fenced Windows backup without opening SQLite on the original.
//! The account lock exclusively owns the reserved recovery workspace.
use rusqlite::{Connection, OpenFlags, types::Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub converted_cells: u64,
    pub tables: BTreeMap<String, Table>,
}
#[derive(Debug)]
pub enum Error {
    Sqlite(rusqlite::Error),
    UnsupportedSchema,
    Integrity,
    Io(io::Error),
}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
struct ReadCopy {
    directory: PathBuf,
}
const SIDECARS: [&str; 4] = ["-wal", "-shm", "-journal", ""];
impl Drop for ReadCopy {
    fn drop(&mut self) {
        let _ = self.clean();
    }
}
impl ReadCopy {
    fn clean(&self) -> io::Result<()> {
        for suffix in SIDECARS {
            let file = self.directory.join(format!("source.sqlite{suffix}"));
            match fs::remove_file(file) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        fs::remove_dir(&self.directory)
    }
    fn create(lock: &crate::locking::AccountLock) -> Result<Self, Error> {
        let directory = lock.directory().join("windows-read-v1");
        crate::locking::validate_path(&directory, true).map_err(|_| Error::Integrity)?;
        let workspace = Self { directory };
        if workspace.directory.try_exists()? {
            workspace.clean()?;
        }
        #[cfg(unix)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&workspace.directory)?;
        Ok(workspace)
    }
    fn copy(&self, source: &Path, suffix: &str, hash: &mut Sha256) -> Result<(), Error> {
        let mut name = source.as_os_str().to_os_string();
        name.push(suffix);
        let path = PathBuf::from(name);
        crate::locking::validate_path(&path, true).map_err(|_| Error::Integrity)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if !suffix.is_empty() && e.kind() == io::ErrorKind::NotFound => {
                hash.update([0]);
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() {
            return Err(Error::Integrity);
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1).custom_flags(0x00200000);
        }
        let mut input = options.open(&path)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if input.metadata()?.file_attributes() & 0x400 != 0 {
                return Err(Error::Integrity);
            }
        }
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.directory.join(format!("source.sqlite{suffix}")))?;
        use std::io::{Read, Write};
        hash.update([1]);
        hash.update(meta.len().to_le_bytes());
        let mut buf = [0; 65536];
        let mut copied = 0;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            output.write_all(&buf[..n])?;
            copied += n as u64;
        }
        if copied != meta.len() || input.metadata()?.len() != meta.len() {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}
fn quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn read_cell(
    row: &rusqlite::Row<'_>,
    i: usize,
    name: &str,
    key: &str,
    integer: &mut rusqlite::Statement<'_>,
    text: &mut rusqlite::Statement<'_>,
    converted_cells: &mut u64,
) -> rusqlite::Result<Value> {
    use rusqlite::types::ValueRef;
    let raw = row.get_ref(i)?;

    // Match LocalStore's ColInt, ColText and optional variants.
    let optional_int = matches!(
        key,
        "lastSeen"
            | "contentUpdatedDate"
            | "locationUpdatedDate"
            | "targetUpdatedDate"
            | "deletedDate"
    ) || (name == "profile" && key == "createdDate");
    let flag = matches!(
        key,
        "isOpenned"
            | "isCreatedByChromium"
            | "needUpdateMetaData"
            | "isPinnedTabDormant"
            | "askBeforeRouting"
            | "pendingLocalEdit"
    );
    if optional_int && raw == ValueRef::Null {
        return Ok(Value::Null);
    }
    if optional_int
        || flag
        || matches!(
            key,
            "type"
                | "idx"
                | "createdDate"
                | "updatedDate"
                | "source"
                | "sortOrder"
                | "faviconWidth"
                | "faviconHeight"
                | "secondaryFaviconWidth"
                | "secondaryFaviconHeight"
        )
    {
        if let ValueRef::Integer(n) = raw {
            if flag && n != 0 && n != 1 {
                *converted_cells += 1;
            }
            return Ok(Value::Integer(n));
        }
        *converted_cells += 1;
        return integer.query_row([rusqlite::types::ToSqlOutput::Borrowed(raw)], |r| {
            Ok(Value::Integer(
                r.get::<_, Option<i64>>(0)?.unwrap_or_default(),
            ))
        });
    }
    let required = matches!(
        key,
        "guid"
            | "title"
            | "url"
            | "icon"
            | "name"
            | "colorHex"
            | "iconName"
            | "id"
            | "host"
            | "pinnedTabScopeRawValue"
    ) || (name != "tab" && matches!(key, "profileId" | "spaceId"));
    let decode = |bytes: &[u8]| Value::Text(String::from_utf8_lossy(bytes).into_owned());
    match raw {
        ValueRef::Text(bytes) => {
            if std::str::from_utf8(bytes).is_err() {
                *converted_cells += 1;
            }
            Ok(decode(bytes))
        }
        ValueRef::Null if required => {
            *converted_cells += 1;
            Ok(Value::Text(String::new()))
        }
        ValueRef::Null => Ok(Value::Null),
        _ if required
            || matches!(
                key,
                "displayName"
                    | "syncId"
                    | "bookmarkRootGuid"
                    | "overrideTitle"
                    | "spaceId"
                    | "profileId"
                    | "secondaryUrl"
                    | "secondaryTitle"
                    | "splitPartnerGuid"
                    | "layout"
                    | "pinLineageId"
                    | "splitExtraPanes"
                    | "parentGuid"
                    | "pathPrefix"
                    | "mergePartnerSyncId"
            ) =>
        {
            *converted_cells += 1;
            text.query_row([rusqlite::types::ToSqlOutput::Borrowed(raw)], |r| {
                Ok(decode(r.get_ref(0)?.as_bytes()?))
            })
        }
        _ => row.get(i),
    }
}

/// Read the legacy Windows columns using the client’s SQLite conversions.
/// Uses one read transaction including committed WAL pages. SQLite NEVER opens
/// the original: even READONLY can mutate its shared-memory WAL index. Copy the
/// database, WAL and rollback journal into a fresh private read workspace, then
/// let SQLite rebuild its own SHM there. The original SHM stays opaque backup
/// evidence. After a kill, the next locked read cleans the reserved files.
pub fn capture(
    lock: &crate::locking::AccountLock,
    path: &Path,
    hash: &mut Sha256,
) -> Result<Source, Error> {
    let scratch = ReadCopy::create(lock)?;
    for suffix in ["", "-wal", "-journal"] {
        scratch.copy(path, suffix, hash)?;
    }
    let mut db = Connection::open_with_flags(
        scratch.directory.join("source.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = db.transaction()?;
    // Check the effective database, including committed WAL pages.
    if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 13 {
        return Err(Error::UnsupportedSchema);
    }
    // Read the five base tables directly, including committed WAL rows.
    // Broken secondary indexes and unrelated tables do not prevent import.
    let mut tables = BTreeMap::new();
    let mut converted_cells = 0;
    let mut integer = tx.prepare("SELECT CAST(? AS INTEGER)")?;
    let mut text = tx.prepare("SELECT CAST(? AS TEXT)")?;
    for name in [
        "profile",
        "space",
        "tab",
        "space_url_rule",
        "browser_data_settings",
    ] {
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
            [name],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::UnsupportedSchema);
        }
        let mut statement = tx.prepare(&format!("SELECT * FROM {} NOT INDEXED", quoted(name)))?;
        let columns: Vec<String> = statement
            .column_names()
            .iter()
            .map(|n| n.to_string())
            .collect();
        let rows = statement
            .query_map([], |row| {
                (0..columns.len())
                    .map(|i| {
                        read_cell(
                            row,
                            i,
                            name,
                            &columns[i],
                            &mut integer,
                            &mut text,
                            &mut converted_cells,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()
            })?
            .collect::<Result<Vec<_>, _>>()?;
        tables.insert(name.to_owned(), Table { columns, rows });
    }
    drop((integer, text));
    tx.commit()?;
    drop(db);
    scratch.clean()?;
    Ok(Source {
        tables,
        converted_cells,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[test]
    fn captures_wal_types_unknown_columns_and_leaves_source_intact() {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-win-source-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("source.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA user_version=13;
            CREATE TABLE profile(id TEXT); CREATE TABLE space(id TEXT);
            CREATE TABLE space_url_rule(id TEXT); CREATE TABLE browser_data_settings(id TEXT);
            CREATE TABLE tab(guid TEXT, createdDate INTEGER, favicon BLOB, optional TEXT, splitExtraPanes TEXT, future REAL);
            INSERT INTO tab VALUES('非ASCII',1700000000123,x'00ff',NULL,'[{\"url\":\"https://example.test\"}]',1.25);
            CREATE TABLE unknown_family(value TEXT); INSERT INTO unknown_family VALUES(CAST(x'ff' AS TEXT)); INSERT INTO space VALUES(CAST(x'ff' AS TEXT));
        ").unwrap();
        assert!(path.with_extension("sqlite-wal").exists());
        // A closed backup left with committed WAL, like a process interruption.
        // No connection may hold write access to the fenced source itself.
        let backup = dir.join("backup.sqlite");
        for suffix in ["", "-wal", "-shm"] {
            let mut from = path.as_os_str().to_os_string();
            from.push(suffix);
            let mut to = backup.as_os_str().to_os_string();
            to.push(suffix);
            std::fs::copy(from, to).unwrap();
        }
        let path = backup;
        let bytes = |suffix: &str| {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            std::fs::read(p).unwrap()
        };
        let before = [bytes(""), bytes("-wal"), bytes("-shm")];
        let lock = crate::locking::AccountLock::acquire(&dir).unwrap();
        let read = || capture(&lock, &path, &mut Sha256::new()).unwrap();
        let stale = dir.join("windows-read-v1");
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join("source.sqlite"), b"partial").unwrap();
        let first = read();
        assert!(!stale.exists());
        assert_eq!(before, [bytes(""), bytes("-wal"), bytes("-shm")]);
        let row = &first.tables["tab"].rows[0];
        assert_eq!(row[0], Value::Text("非ASCII".into()));
        assert_eq!(row[1], Value::Integer(1700000000123));
        assert_eq!(row[2], Value::Blob(vec![0, 255]));
        assert_eq!(row[3], Value::Null);
        assert_eq!(row[5], Value::Real(1.25));
        assert!(!first.tables.contains_key("unknown_family"));
        assert_eq!(first.tables["space"].rows[0][0], Value::Text("�".into()));
        assert_eq!(first, read());
        assert_eq!(before, [bytes(""), bytes("-wal"), bytes("-shm")]);

        drop(db);
        assert_eq!(first, read());
        drop(lock);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
