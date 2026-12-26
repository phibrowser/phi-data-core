//! Private Windows staging format, NOT LegacyExportManifest or activation.
//! SQLite FULL transactions seal a complete, typed source inventory. The host
//! holds its writer lease and verified rollback backup throughout capture.
//! Interrupted unsealed artifacts are retained and refused, never overwritten.
use crate::windows_legacy::{self, Source};
use rusqlite::{Connection, OpenFlags, params, types::Value};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, path::Path};

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    Source(windows_legacy::Error),
    Invalid,
    Interrupted,
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}
impl From<windows_legacy::Error> for Error {
    fn from(e: windows_legacy::Error) -> Self {
        Self::Source(e)
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    Created,
    Schema,
    Chunk,
    BeforeSeal,
    Committed,
}

fn cell(value: &Value) -> Json {
    match value {
        Value::Null => json!(["null"]),
        Value::Integer(n) => json!(["integer", n.to_string()]),
        Value::Real(n) => json!(["real_bits", n.to_bits().to_string()]),
        Value::Text(s) => json!(["text", s]),
        Value::Blob(b) => json!(["blob", b]),
    }
}
fn hash(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}
fn add(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}
fn halted(step: Step, stop: Option<Step>) -> Result<(), Error> {
    if stop == Some(step) {
        Err(Error::Interrupted)
    } else {
        Ok(())
    }
}

/// Account binding and attempt ID are supplied by the journal, never inferred
/// from a filename. The same sealed artifact is reusable only for exactly the
/// same captured content and identity. This returns no migration authority.
pub fn seal(
    source: &Source,
    destination: &Path,
    account: &str,
    attempt: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    run(source, destination, account, attempt, None)
}
fn run(
    source: &Source,
    destination: &Path,
    account: &str,
    attempt: &[u8; 16],
    stop: Option<Step>,
) -> Result<Vec<u8>, Error> {
    if account.is_empty() || *attempt == [0; 16] || source.tables.is_empty() {
        return Err(Error::Invalid);
    }
    crate::locking::validate_path(destination, true).map_err(|_| Error::Invalid)?;
    // create_new, not exists-then-truncate. Existing and interrupted artifacts
    // go through the independent reader and are never repaired in place.
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
    {
        Ok(file) => {
            file.sync_all()?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let digest = verify(source, destination, account, attempt)?;
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(destination)?
                .sync_all()?;
            crate::durability::sync_directory(destination.parent().ok_or(Error::Invalid)?)?;
            return Ok(digest);
        }
        Err(e) => return Err(e.into()),
    }
    halted(Step::Created, stop)?;
    let mut db = Connection::open_with_flags(
        destination,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;",
    )?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE chunks(name TEXT PRIMARY KEY, body BLOB NOT NULL, digest BLOB NOT NULL);
        CREATE TABLE seal(id INTEGER PRIMARY KEY CHECK(id=1), format INTEGER NOT NULL, account TEXT NOT NULL, attempt BLOB NOT NULL, digest BLOB NOT NULL);")?;
    halted(Step::Schema, stop)?;
    let mut root = Sha256::new();
    add(&mut root, b"phi-windows-source-v1");
    add(&mut root, account.as_bytes());
    add(&mut root, attempt);
    for (name, table) in &source.tables {
        // Sort encoded rows, retaining duplicates; physical row order is not
        // source semantics. Local ordering fields themselves remain untouched.
        let mut rows: Vec<Json> = table
            .rows
            .iter()
            .map(|r| Json::Array(r.iter().map(cell).collect()))
            .collect();
        rows.sort_by_cached_key(|r| r.to_string());
        let body = serde_json::to_vec(&json!({"columns":table.columns,"rows":rows}))
            .map_err(|_| Error::Invalid)?;
        let digest = hash(&body);
        tx.execute(
            "INSERT INTO chunks VALUES(?,?,?)",
            params![name, body, digest],
        )?;
        add(&mut root, name.as_bytes());
        add(&mut root, &digest);
        halted(Step::Chunk, stop)?;
    }
    halted(Step::BeforeSeal, stop)?;
    let digest = root.finalize().to_vec();
    tx.execute(
        "INSERT INTO seal VALUES(1,1,?,?,?)",
        params![account, &attempt[..], digest],
    )?;
    tx.commit()?;
    db.close().map_err(|(_, e)| Error::Sqlite(e))?;
    // Windows requires write access for FlushFileBuffers; never truncate.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(destination)?
        .sync_all()?;
    crate::durability::sync_directory(destination.parent().ok_or(Error::Invalid)?)?;
    halted(Step::Committed, stop)?;
    verify(source, destination, account, attempt)
}

// Intentionally compares decoded values directly against the source, not by
// reusing the exporter: a writer that drops a value cannot validate itself.
fn same_cell(expected: &Value, got: &Json) -> bool {
    let Some(a) = got.as_array() else {
        return false;
    };
    match expected {
        Value::Null => a.len() == 1 && a[0] == "null",
        Value::Integer(n) => {
            a.len() == 2
                && a[0] == "integer"
                && a[1].as_str().and_then(|s| s.parse::<i64>().ok()) == Some(*n)
        }
        Value::Real(n) => {
            a.len() == 2
                && a[0] == "real_bits"
                && a[1].as_str().and_then(|s| s.parse::<u64>().ok()) == Some(n.to_bits())
        }
        Value::Text(s) => a.len() == 2 && a[0] == "text" && a[1].as_str() == Some(s.as_str()),
        Value::Blob(b) => {
            a.len() == 2
                && a[0] == "blob"
                && a[1].as_array().is_some_and(|v| {
                    v.len() == b.len()
                        && v.iter()
                            .zip(b)
                            .all(|(x, y)| x.as_u64() == Some(u64::from(*y)))
                })
        }
    }
}
/// Opens staging read-only, checks SQLite integrity, identity, exact table/
/// column/row inventory and hashes, and separately compares every typed value.
/// Unknown, partial, corrupt or wrong-account artifacts fail closed.
pub fn verify(
    source: &Source,
    path: &Path,
    account: &str,
    attempt: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    crate::locking::validate_path(path, false).map_err(|_| Error::Invalid)?;
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = db.transaction()?;
    let checks: Vec<String> = tx
        .prepare("PRAGMA integrity_check")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if checks != ["ok"] {
        return Err(Error::Invalid);
    }
    let tables: Vec<String>=tx.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND substr(name,1,7) != 'sqlite_' ORDER BY name")?.query_map([],|r|r.get(0))?.collect::<Result<_,_>>()?;
    if tables != ["chunks", "seal"] {
        return Err(Error::Invalid);
    }
    let (format, owner, id, digest): (i64, String, Vec<u8>, Vec<u8>) = tx.query_row(
        "SELECT format,account,attempt,digest FROM seal WHERE id=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    if format != 1
        || owner != account
        || id != attempt
        || tx.query_row("SELECT count(*) FROM seal", [], |r| r.get::<_, i64>(0))? != 1
    {
        return Err(Error::Invalid);
    }
    let entries: Vec<(String, Vec<u8>, Vec<u8>)> = tx
        .prepare("SELECT name,body,digest FROM chunks ORDER BY name")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    if entries.len() != source.tables.len() {
        return Err(Error::Invalid);
    }
    let mut root = Sha256::new();
    add(&mut root, b"phi-windows-source-v1");
    add(&mut root, account.as_bytes());
    add(&mut root, attempt);
    for (name, body, stored) in entries {
        if hash(&body) != stored {
            return Err(Error::Invalid);
        }
        add(&mut root, name.as_bytes());
        add(&mut root, &stored);
        let table = source.tables.get(&name).ok_or(Error::Invalid)?;
        let json: Json = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
        if json.as_object().map(|o| o.len()) != Some(2) {
            return Err(Error::Invalid);
        }
        let columns = json["columns"].as_array().ok_or(Error::Invalid)?;
        if columns.len() != table.columns.len()
            || !columns
                .iter()
                .zip(&table.columns)
                .all(|(a, b)| a.as_str() == Some(b.as_str()))
        {
            return Err(Error::Invalid);
        }
        let rows = json["rows"].as_array().ok_or(Error::Invalid)?;
        if rows.len() != table.rows.len() {
            return Err(Error::Invalid);
        }
        let mut used = vec![false; rows.len()];
        for expected in &table.rows {
            let i = rows
                .iter()
                .enumerate()
                .position(|(i, row)| {
                    !used[i]
                        && row.as_array().is_some_and(|r| {
                            r.len() == expected.len()
                                && expected.iter().zip(r).all(|(a, b)| same_cell(a, b))
                        })
                })
                .ok_or(Error::Invalid)?;
            used[i] = true;
        }
    }
    if root.finalize().as_slice() != digest {
        return Err(Error::Invalid);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_legacy::Table;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "phi-windows-export-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn source() -> Source {
        Source {
            tables: [(
                "tab".into(),
                Table {
                    columns: vec![
                        "id".into(),
                        "ms".into(),
                        "blob".into(),
                        "nil".into(),
                        "real".into(),
                    ],
                    rows: vec![vec![
                        Value::Text("标签".into()),
                        Value::Integer(i64::MAX),
                        Value::Blob(vec![0, 255]),
                        Value::Null,
                        Value::Real(-0.0),
                    ]],
                },
            )]
            .into(),
        }
    }
    #[test]
    fn seal_reopen_identity_and_value_verification() {
        let dir = Dir::new();
        let path = dir.0.join("export.sqlite");
        let src = source();
        let digest = seal(&src, &path, "guest", &[1; 16]).unwrap();
        assert_eq!(digest, seal(&src, &path, "guest", &[1; 16]).unwrap());
        assert!(verify(&src, &path, "other", &[1; 16]).is_err());
        assert!(verify(&src, &path, "guest", &[2; 16]).is_err());
        let mut changed = source();
        changed.tables.get_mut("tab").unwrap().rows[0][1] = Value::Integer(3);
        assert!(verify(&changed, &path, "guest", &[1; 16]).is_err());
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE chunks SET body=x'00'", []).unwrap();
        drop(db);
        assert!(verify(&src, &path, "guest", &[1; 16]).is_err());
    }
    #[test]
    fn independent_comparison_rejects_a_self_consistent_wrong_export() {
        let dir = Dir::new();
        let path = dir.0.join("export.sqlite");
        let src = source();
        seal(&src, &path, "guest", &[1; 16]).unwrap();
        let db = Connection::open(&path).unwrap();
        let bytes: Vec<u8> = db
            .query_row("SELECT body FROM chunks WHERE name='tab'", [], |r| r.get(0))
            .unwrap();
        let mut value: Json = serde_json::from_slice(&bytes).unwrap();
        value["rows"][0][1] = json!(["integer", "7"]);
        let body = serde_json::to_vec(&value).unwrap();
        let digest = hash(&body);
        db.execute(
            "UPDATE chunks SET body=?,digest=? WHERE name='tab'",
            params![body, digest],
        )
        .unwrap();
        let mut root = Sha256::new();
        add(&mut root, b"phi-windows-source-v1");
        add(&mut root, b"guest");
        add(&mut root, &[1; 16]);
        add(&mut root, b"tab");
        add(&mut root, &digest);
        db.execute(
            "UPDATE seal SET digest=?",
            params![root.finalize().to_vec()],
        )
        .unwrap();
        drop(db);
        assert!(verify(&src, &path, "guest", &[1; 16]).is_err());
    }
    #[test]
    fn interrupted_exports_never_become_a_false_seal() {
        for step in [
            Step::Created,
            Step::Schema,
            Step::Chunk,
            Step::BeforeSeal,
            Step::Committed,
        ] {
            let dir = Dir::new();
            let path = dir.0.join("export.sqlite");
            let src = source();
            assert!(matches!(
                run(&src, &path, "guest", &[1; 16], Some(step)),
                Err(Error::Interrupted)
            ));
            assert_eq!(
                verify(&src, &path, "guest", &[1; 16]).is_ok(),
                step == Step::Committed
            );
            assert_eq!(
                seal(&src, &path, "guest", &[1; 16]).is_ok(),
                step == Step::Committed
            );
            assert!(path.exists());
        }
    }
    #[test]
    fn missing_extra_or_duplicated_rows_are_not_accepted() {
        for sql in [
            "DELETE FROM chunks",
            "INSERT INTO chunks VALUES('extra',x'00',x'00')",
            "CREATE TABLE extra(value TEXT)",
        ] {
            let dir = Dir::new();
            let path = dir.0.join("export.sqlite");
            let src = source();
            seal(&src, &path, "guest", &[1; 16]).unwrap();
            let db = Connection::open(&path).unwrap();
            db.execute_batch(sql).unwrap();
            drop(db);
            assert!(verify(&src, &path, "guest", &[1; 16]).is_err());
        }
    }
}
