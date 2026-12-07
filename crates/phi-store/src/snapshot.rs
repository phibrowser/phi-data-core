//! Read-only logical-state scans against a supplied, immutable schema manifest.
//!
//! This is a storage component, not mount admission or an authoritative production
//! registry. It checks UTF-8 encoding, table/column coverage, STRICT types,
//! nullability, primary keys and layout, but not CHECK/foreign-key/default/index
//! definitions.
//! `schema` defines the authoritative DDL/registry; the store must validate those
//! contracts and extract store identity and
//! sequence in this transaction before wiring a checkpoint. No host SQL API is
//! exposed. A successful scan is never permission to admit a writer.

use crate::digest::{self, Cell, Encoder, Registry, ValueType};
#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
use rusqlite::{
    Connection, ErrorCode, OpenFlags, Transaction,
    functions::FunctionFlags,
    params_from_iter,
    types::{ToSqlOutput, ValueRef},
};
use std::{
    collections::BTreeSet,
    fmt,
    io::{self, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct Column {
    pub id: u32,
    pub name: String,
    pub kind: ValueType,
    pub nullable: bool,
}

impl Column {
    fn definition(&self) -> digest::Column {
        digest::Column {
            id: self.id,
            kind: self.kind,
            nullable: self.nullable,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Table {
    pub id: u32,
    pub name: String,
    pub columns: Vec<Column>,
    pub primary_key: Vec<u32>,
    pub without_rowid: bool,
}

impl Table {
    fn definition(&self) -> digest::Table {
        digest::Table {
            id: self.id,
            columns: self.columns.iter().map(Column::definition).collect(),
            primary_key: self.primary_key.clone(),
        }
    }

    fn keys(&self) -> Vec<&Column> {
        self.columns
            .iter()
            .filter(|c| self.primary_key.contains(&c.id))
            .collect()
    }
}

/// Names are restricted to lower-case ASCII identifiers and never come from SQL.
/// This manifest is immutable after validation. Production callers must use the
/// authoritative definition from `schema`, rather than a caller-selected subset.
#[derive(Debug)]
pub struct Manifest {
    schema_version: u32,
    tables: Vec<Table>,
    registry: Registry,
}

impl Manifest {
    pub fn new(schema_version: u32, mut tables: Vec<Table>) -> Result<Self, Error> {
        if schema_version > i32::MAX as u32 {
            return Err(Error::InvalidManifest(
                "schema version exceeds SQLite user_version",
            ));
        }
        let mut names = BTreeSet::new();
        for table in &mut tables {
            if !identifier(&table.name) || !names.insert(table.name.clone()) {
                return Err(Error::InvalidManifest("invalid or duplicate table name"));
            }
            let mut columns = BTreeSet::new();
            for column in &table.columns {
                if !identifier(&column.name) || !columns.insert(column.name.clone()) {
                    return Err(Error::InvalidManifest("invalid or duplicate column name"));
                }
            }
            table.columns.sort_by_key(|c| c.id);
        }
        tables.sort_by_key(|t| t.id);
        let registry = Registry::new(
            schema_version,
            tables.iter().map(Table::definition).collect(),
        )?;
        Ok(Self {
            schema_version,
            tables,
            registry,
        })
    }
}

fn identifier(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with("sqlite_")
}

/// Sticky cancellation shared with the account worker. A retry gets a new control.
/// Deadlines use monotonic time. Callbacks, filesystem open and an individual
/// SQLite/VFS operation are not hard real-time preemptible.
#[derive(Clone, Debug, Default)]
pub struct Control {
    cancelled: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl Control {
    pub fn with_deadline(deadline: Instant) -> Self {
        Self {
            deadline: Some(deadline),
            ..Self::default()
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(Error::Incomplete(Incomplete::Cancelled))
        } else if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Err(Error::Incomplete(Incomplete::Deadline))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Incomplete {
    Cancelled,
    Deadline,
    Busy,
    Read,
    Interrupted,
}

/// No values, object names, SQL text or filesystem paths are included in errors.
#[derive(Debug)]
pub enum Error {
    InvalidManifest(&'static str),
    InvalidPath,
    SchemaMismatch {
        table: Option<u32>,
        column: Option<u32>,
    },
    InvalidText {
        table: u32,
        column: u32,
    },
    InvalidDatabase {
        extended_code: i32,
    },
    InvalidRecord {
        table: u32,
        column: Option<u32>,
    },
    Incomplete(Incomplete),
    Digest(digest::Error),
    /// An unclassified SQLite failure. Do not infer corruption from this alone.
    Sqlite {
        extended_code: Option<i32>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "snapshot scan error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<digest::Error> for Error {
    fn from(error: digest::Error) -> Self {
        Self::Digest(error)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(error, _) = error {
            match error.code {
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                    Self::Incomplete(Incomplete::Busy)
                }
                ErrorCode::OperationInterrupted => Self::Incomplete(Incomplete::Interrupted),
                ErrorCode::SystemIoFailure
                | ErrorCode::CannotOpen
                | ErrorCode::OutOfMemory
                | ErrorCode::DiskFull
                | ErrorCode::PermissionDenied
                | ErrorCode::ReadOnly => Self::Incomplete(Incomplete::Read),
                ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => Self::InvalidDatabase {
                    extended_code: error.extended_code,
                },
                _ => Self::Sqlite {
                    extended_code: Some(error.extended_code),
                },
            }
        } else {
            Self::Sqlite {
                extended_code: None,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    SchemaValidated,
    TableStarted { table: u32, rows: u64 },
    RowScanned { table: u32, rows: u64 },
}

/// Content hash only: no account identity, admission token or persisted checkpoint.
#[derive(Debug, Eq, PartialEq)]
pub struct SnapshotDigest {
    pub sha256: [u8; 32],
    pub byte_count: u64,
}

/// Open a dedicated READONLY, private-cache connection and hash one transaction.
/// Run off the UI thread. Progress contains counts/IDs only; the callback must
/// return promptly without host/network awaits or changing account admission.
///
/// No original data is written. SQLite can use WAL coordination sidecars and
/// private temporary files for key sorting: this is not a byte-for-byte no-touch
/// filesystem capture API. The future P3 importer must supply a sealed copy.
/// Supply an absolute path without symbolic-link components. A missing file is
/// never created, and URI/immutable modes are not enabled. Path/account ownership
/// and protection against directory replacement remain runtime responsibilities.
/// Errors/cancellation discard the whole scan; retry opens a fresh transaction.
pub fn scan(
    path: &Path,
    manifest: &Manifest,
    control: &Control,
    progress: impl FnMut(Progress),
) -> Result<SnapshotDigest, Error> {
    scan_observed(path, manifest, control, progress, |_| Ok(())).map(|(digest, ())| digest)
}

/// Internal metadata extraction runs in the same snapshot as every hashed row.
/// It cannot escape the transaction or dispatch an external effect.
pub(crate) fn scan_observed<T>(
    path: &Path,
    manifest: &Manifest,
    control: &Control,
    mut progress: impl FnMut(Progress),
    observe: impl FnOnce(&Transaction<'_>) -> Result<T, Error>,
) -> Result<(SnapshotDigest, T), Error> {
    control.check()?;
    if !path.is_absolute() {
        return Err(Error::InvalidPath);
    }
    let failures = FunctionFailure::default();
    let result = (|| {
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        configure(&db, control)?;
        install_key_functions(&db, manifest, &failures, control)?;
        let transaction = db.transaction()?;
        // The first schema read establishes the snapshot. Counts, key scans and
        // payload lookups all use this same transaction, including in WAL mode.
        validate_schema(&transaction, manifest, control)?;
        let observed = observe(&transaction)?;
        progress(Progress::SchemaValidated);
        let digest = scan_tables(&transaction, manifest, control, &mut progress)?;
        control.check()?;
        transaction.commit()?;
        control.check()?;
        Ok((digest, observed))
    })();
    // A scalar-function error is reported by SQLite as a generic SQL error.
    // Retain the typed cause separately, without leaking values via its message.
    control.check()?;
    if let Some(error) = failures.take() {
        return Err(error);
    }
    result
}

fn configure(db: &Connection, control: &Control) -> Result<(), Error> {
    // No busy sleep: return a retryable result rather than hiding a long wait
    // from the cancellation/deadline checks.
    db.busy_timeout(Duration::ZERO)?;
    let hook_control = control.clone();
    db.progress_handler(1000, Some(move || hook_control.check().is_err()))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=FILE; PRAGMA cache_size=-2048; PRAGMA temp.cache_size=-2048; PRAGMA threads=0;")?;
    control.check()
}

fn mismatch(table: Option<u32>, column: Option<u32>) -> Error {
    Error::SchemaMismatch { table, column }
}

fn validate_schema(
    db: &Transaction<'_>,
    manifest: &Manifest,
    control: &Control,
) -> Result<(), Error> {
    let version: i64 = db.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
    if version != i64::from(manifest.schema_version) {
        return Err(mismatch(None, None));
    }
    let encoding: String = db.query_row("PRAGMA main.encoding", [], |r| r.get(0))?;
    if encoding != "UTF-8" {
        return Err(mismatch(None, None));
    }
    let mut objects =
        db.prepare("SELECT name,type FROM main.sqlite_schema WHERE type <> 'index'")?;
    let mut rows = objects.query([])?;
    let mut tables = BTreeSet::new();
    while let Some(row) = rows.next()? {
        control.check()?;
        let name: String = row.get(0)?;
        let kind: String = row.get(1)?;
        // Optimizer statistics are physical auxiliary data. sqlite_sequence is
        // deliberately NOT exempt: future allocator state must be explicit.
        if kind == "table" && matches!(name.as_str(), "sqlite_stat1" | "sqlite_stat4") {
            continue;
        }
        if kind != "table" || !manifest.tables.iter().any(|t| t.name == name) {
            return Err(mismatch(None, None));
        }
        tables.insert(name);
    }
    for table in &manifest.tables {
        control.check()?;
        if !tables.contains(&table.name) {
            return Err(mismatch(Some(table.id), None));
        }
        let (kind, count, without_rowid, strict): (String, i64, bool, bool) = db.query_row(
            "SELECT type,ncol,wr,strict FROM pragma_table_list WHERE schema='main' AND name=?",
            [&table.name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        if kind != "table"
            || !strict
            || without_rowid != table.without_rowid
            || count != table.columns.len() as i64
        {
            return Err(mismatch(Some(table.id), None));
        }
        let mut columns =
            db.prepare("SELECT name,type,\"notnull\",pk,hidden FROM pragma_table_xinfo(?,'main')")?;
        let mut rows = columns.query([&table.name])?;
        let mut seen = BTreeSet::new();
        while let Some(row) = rows.next()? {
            control.check()?;
            let name: String = row.get(0)?;
            let column = table
                .columns
                .iter()
                .find(|c| c.name == name)
                .ok_or_else(|| mismatch(Some(table.id), None))?;
            let declared: String = row.get(1)?;
            let not_null: bool = row.get(2)?;
            let key_position: i64 = row.get(3)?;
            let hidden: i64 = row.get(4)?;
            let expected_position = table
                .primary_key
                .iter()
                .position(|id| *id == column.id)
                .map_or(0, |i| (i + 1) as i64);
            let type_matches = match column.kind {
                ValueType::Integer => {
                    declared.eq_ignore_ascii_case("INTEGER") || declared.eq_ignore_ascii_case("INT")
                }
                ValueType::Real => declared.eq_ignore_ascii_case("REAL"),
                ValueType::Text => declared.eq_ignore_ascii_case("TEXT"),
                ValueType::Blob => declared.eq_ignore_ascii_case("BLOB"),
            };
            // STRICT primary keys are non-null even when notnull reports zero
            // for an INTEGER PRIMARY KEY rowid alias.
            if !type_matches
                || hidden != 0
                || key_position != expected_position
                || (not_null || key_position > 0) == column.nullable
                || !seen.insert(column.id)
            {
                return Err(mismatch(Some(table.id), Some(column.id)));
            }
        }
        if seen.len() != table.columns.len() {
            return Err(mismatch(Some(table.id), None));
        }
    }
    Ok(())
}

fn cell(value: ValueRef<'_>, table: u32, column: u32) -> Result<Cell<'_>, Error> {
    Ok(match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(value) => Cell::Integer(value),
        ValueRef::Real(value) => Cell::Real(value),
        ValueRef::Text(value) => Cell::Text(
            std::str::from_utf8(value).map_err(|_| Error::InvalidText { table, column })?,
        ),
        ValueRef::Blob(value) => Cell::Blob(value),
    })
}

#[derive(Clone, Default)]
struct FunctionFailure(Arc<Mutex<Option<Error>>>);
impl FunctionFailure {
    fn record(&self, error: Error) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(error);
    }
    fn take(&self) -> Option<Error> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

fn install_key_functions(
    db: &Connection,
    manifest: &Manifest,
    failures: &FunctionFailure,
    control: &Control,
) -> Result<(), Error> {
    for table in &manifest.tables {
        let key_columns: Vec<_> = table.keys().into_iter().cloned().collect();
        let key_registry = Registry::new(
            manifest.schema_version,
            vec![digest::Table {
                id: table.id,
                columns: key_columns.iter().map(Column::definition).collect(),
                primary_key: table.primary_key.clone(),
            }],
        )?;
        let id = table.id;
        let failures = failures.clone();
        let control = control.clone();
        db.create_scalar_function(
            format!("phi_digest_key_{id}").as_str(),
            key_columns.len() as i32,
            FunctionFlags::SQLITE_UTF8
                | FunctionFlags::SQLITE_DETERMINISTIC
                | FunctionFlags::SQLITE_DIRECTONLY,
            move |ctx| {
                let result = (|| {
                    control.check()?;
                    let cells = key_columns
                        .iter()
                        .enumerate()
                        .map(|(i, c)| cell(ctx.get_raw(i), id, c.id))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(key_registry.key(id, &cells)?)
                })();
                result.map_err(|error| {
                    failures.record(error);
                    rusqlite::Error::UserFunctionError(Box::new(io::Error::other(
                        "canonical key rejected",
                    )))
                })
            },
        )?;
    }
    Ok(())
}

// Names have already passed the identifier allowlist. Quoting also supports
// otherwise-valid names that happen to be SQL keywords.
fn names(columns: &[&Column]) -> String {
    columns
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(",")
}

fn scan_tables(
    db: &Transaction<'_>,
    manifest: &Manifest,
    control: &Control,
    progress: &mut impl FnMut(Progress),
) -> Result<SnapshotDigest, Error> {
    let mut encoder = Encoder::new(&manifest.registry, CancellableSink(control))?;
    for table in &manifest.tables {
        control.check()?;
        let count: i64 = db.query_row(
            &format!("SELECT count(*) FROM main.\"{}\" NOT INDEXED", table.name),
            [],
            |r| r.get(0),
        )?;
        let count = u64::try_from(count).map_err(|_| mismatch(Some(table.id), None))?;
        encoder.begin_table(table.id, count)?;
        progress(Progress::TableStarted {
            table: table.id,
            rows: count,
        });
        control.check()?;
        let keys = table.keys();
        let key_names = names(&keys);
        // Only keys enter the sorter. Fetch payloads individually by primary key
        // from the same transaction; do not copy asset bytes into sorting runs.
        let mut ordered = db.prepare(&format!("SELECT {key_names} FROM main.\"{}\" NOT INDEXED ORDER BY phi_digest_key_{}({key_names})", table.name,table.id))?;
        let predicate = keys
            .iter()
            .map(|c| format!("\"{}\" = ?", c.name))
            .collect::<Vec<_>>()
            .join(" AND ");
        let all_names = names(&table.columns.iter().collect::<Vec<_>>());
        let mut lookup = db.prepare(&format!(
            "SELECT {all_names} FROM main.\"{}\" WHERE {predicate}",
            table.name
        ))?;
        let mut ordered_rows = ordered.query([])?;
        let mut scanned = 0;
        while let Some(key_row) = ordered_rows.next()? {
            control.check()?;
            let values = (0..keys.len())
                .map(|i| key_row.get_ref(i))
                .collect::<Result<Vec<_>, _>>()?;
            let mut payload_rows = lookup.query(params_from_iter(
                values.iter().copied().map(ToSqlOutput::Borrowed),
            ))?;
            let row = payload_rows
                .next()?
                .ok_or_else(|| mismatch(Some(table.id), None))?;
            // A collating PK/index must not select some different logical key.
            for (key, value) in keys.iter().zip(&values) {
                let index = table
                    .columns
                    .binary_search_by_key(&key.id, |c| c.id)
                    .expect("validated key column");
                if row.get_ref(index)? != *value {
                    return Err(mismatch(Some(table.id), Some(key.id)));
                }
            }
            let cells = table
                .columns
                .iter()
                .enumerate()
                .map(|(i, c)| cell(row.get_ref(i)?, table.id, c.id))
                .collect::<Result<Vec<_>, Error>>()?;
            encoder.row(&cells)?;
            if payload_rows.next()?.is_some() {
                return Err(mismatch(Some(table.id), None));
            }
            scanned += 1;
            progress(Progress::RowScanned {
                table: table.id,
                rows: scanned,
            });
        }
    }
    control.check()?;
    let encoded = encoder.finish()?;
    Ok(SnapshotDigest {
        sha256: encoded.sha256,
        byte_count: encoded.byte_count,
    })
}

struct CancellableSink<'a>(&'a Control);
impl Write for CancellableSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .check()
            .map_err(|_| io::Error::other("scan interrupted"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0
            .check()
            .map_err(|_| io::Error::other("scan interrupted"))
    }
}
