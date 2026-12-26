//! Lossless read boundary for Windows LocalStore migration.
//!
//! This is source capture, not authority to activate a target. The host must
//! quiesce writers and verify its rollback backup first. The future Windows
//! planner must classify every captured column; unknown data is never dropped.
use rusqlite::{Connection, OpenFlags, types::Value};
use std::{collections::BTreeMap, path::{Path,PathBuf}, fs, io};

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Source {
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
impl From<io::Error> for Error { fn from(e:io::Error)->Self {Self::Io(e)} }
struct ReadCopy { directory:PathBuf }
impl Drop for ReadCopy {fn drop(&mut self){let _=fs::remove_dir_all(&self.directory);}}
impl ReadCopy {
    fn create() -> Result<Self,Error> {
        use std::sync::atomic::{AtomicU64,Ordering};
        static NEXT:AtomicU64=AtomicU64::new(0);
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|Error::Integrity)?.as_nanos();
        let directory=std::env::temp_dir().join(format!("phi-source-read-{}-{now}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        let mut builder=fs::DirBuilder::new();
        #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;builder.mode(0o700);}
        builder.create(&directory)?;Ok(Self{directory})
    }
    fn copy(&self,source:&Path,suffix:&str) -> Result<(),Error> {
        let mut name=source.as_os_str().to_os_string();name.push(suffix);let path=PathBuf::from(name);
        crate::locking::validate_path(&path,true).map_err(|_|Error::Integrity)?;
        let meta=match fs::symlink_metadata(&path) {Ok(m)=>m,Err(e)if !suffix.is_empty() && e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
        if !meta.is_file() || meta.len()>256*1024*1024 {return Err(Error::Integrity);}
        let mut options=fs::OpenOptions::new();options.read(true);
        #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;options.share_mode(1).custom_flags(0x00200000);}
        let mut input=options.open(&path)?;
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if input.metadata()?.file_attributes()&0x400!=0{return Err(Error::Integrity);}}
        let mut output=fs::OpenOptions::new().write(true).create_new(true).open(self.directory.join(format!("source.sqlite{suffix}")))?;
        use std::io::Read;
        let copied=io::copy(&mut (&mut input).take(256*1024*1024+1),&mut output)?;
        if copied!=meta.len() || input.metadata()?.len()!=meta.len(){return Err(Error::Integrity);}
        Ok(())
    }
}
fn quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// Read actual SQLite storage classes, not the Mac's date/plist encoding.
/// Uses one read transaction including committed WAL pages. SQLite NEVER opens
/// the original: even READONLY can mutate its shared-memory WAL index. Copy the
/// database, WAL and rollback journal into a fresh private read workspace, then
/// let SQLite rebuild its own SHM there. The original SHM stays opaque backup
/// evidence. Workspace deletion is best effort; interrupted copies are never
/// reused. The caller holds all source writers quiesced through the capture.
/// `format` comes from the host's validated LocalStore compatibility manifest.
pub fn capture(path: &Path, format: u32) -> Result<Source, Error> {
    if format != 13 {
        return Err(Error::UnsupportedSchema);
    }
    let scratch=ReadCopy::create()?;
    for suffix in ["","-wal","-journal"] {scratch.copy(path,suffix)?;}
    let mut db = Connection::open_with_flags(
        scratch.directory.join("source.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = db.transaction()?;
    let mut integrity = tx.prepare("PRAGMA integrity_check")?;
    let checks: Vec<String> = integrity
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    drop(integrity);
    if checks != ["ok"] {
        return Err(Error::Integrity);
    }
    let names: Vec<String> = tx.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND substr(name,1,7) != 'sqlite_' ORDER BY name")?
        .query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for required in [
        "profile",
        "space",
        "tab",
        "space_url_rule",
        "browser_data_settings",
    ] {
        if !names.iter().any(|n| n == required) {
            return Err(Error::UnsupportedSchema);
        }
    }
    let mut tables = BTreeMap::new();
    for name in names {
        let mut statement = tx.prepare(&format!("SELECT * FROM {}", quoted(&name)))?;
        let columns: Vec<String> = statement
            .column_names()
            .iter()
            .map(|n| n.to_string())
            .collect();
        let rows = statement
            .query_map([], |row| {
                (0..columns.len())
                    .map(|i| row.get::<_, Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })?
            .collect::<Result<Vec<_>, _>>()?;
        tables.insert(name, Table { columns, rows });
    }
    tx.commit()?;
    Ok(Source { tables })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[test]
    fn captures_wal_types_unknown_columns_and_leaves_source_intact() {
        let dir = std::env::temp_dir().join(format!(
            "phi-win-source-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("source.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
            CREATE TABLE profile(id TEXT); CREATE TABLE space(id TEXT);
            CREATE TABLE space_url_rule(id TEXT); CREATE TABLE browser_data_settings(id TEXT);
            CREATE TABLE tab(guid TEXT, createdDate INTEGER, favicon BLOB, optional TEXT, splitExtraPanes TEXT, future REAL);
            INSERT INTO tab VALUES('非ASCII',1700000000123,x'00ff',NULL,'[{\"url\":\"https://example.test\"}]',1.25);
            CREATE TABLE unknown_family(value TEXT); INSERT INTO unknown_family VALUES('preserve');
        ").unwrap();
        assert!(path.with_extension("sqlite-wal").exists());
        // A closed backup left with committed WAL, like a process interruption.
        // No connection may hold write access to the fenced source itself.
        let backup=dir.join("backup.sqlite");
        for suffix in ["","-wal","-shm"] {
            let mut from=path.as_os_str().to_os_string();from.push(suffix);
            let mut to=backup.as_os_str().to_os_string();to.push(suffix);
            std::fs::copy(from,to).unwrap();
        }
        let path=backup;
        let bytes=|suffix:&str|{let mut p=path.as_os_str().to_os_string();p.push(suffix);std::fs::read(p).unwrap()};
        let before=[bytes(""),bytes("-wal"),bytes("-shm")];
        let first = capture(&path, 13).unwrap();
        assert_eq!(before,[bytes(""),bytes("-wal"),bytes("-shm")]);
        let row = &first.tables["tab"].rows[0];
        assert_eq!(row[0], Value::Text("非ASCII".into()));
        assert_eq!(row[1], Value::Integer(1700000000123));
        assert_eq!(row[2], Value::Blob(vec![0, 255]));
        assert_eq!(row[3], Value::Null);
        assert_eq!(row[5], Value::Real(1.25));
        assert!(first.tables.contains_key("unknown_family"));
        assert_eq!(first, capture(&path, 13).unwrap());
        assert_eq!(before,[bytes(""),bytes("-wal"),bytes("-shm")]);
        assert!(matches!(capture(&path, 14), Err(Error::UnsupportedSchema)));
        drop(db);
        assert_eq!(first, capture(&path, 13).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn missing_source_is_never_created() {
        let path = std::env::temp_dir().join(format!("phi-win-missing-{}", std::process::id()));
        assert!(!path.exists());
        assert!(capture(&path, 13).is_err());
        assert!(!path.exists());
    }
}
