//! Activation of an account that has no legacy source: the empty subset of the
//! migration state machine. Importing a legacy source is not implemented here.
//!
//! Durable order: control (`Legacy`, empty-source digest) first, then a target
//! built under a reserved name and renamed once complete, then one control
//! transaction that sets `Core` authority and the first checkpoint. The first
//! `Store::open` marks the prepared header active. Every step is resumable by
//! calling [`activate_empty_account`] again under the account lock.
#[cfg(test)]
#[path = "activation_tests.rs"]
mod tests;
use crate::{
    control::{self, Authority, ControlStore, Identity},
    locking::{self, AccountLock},
    schema, snapshot,
    verification::{self, DataState, StoreSnapshot},
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
};

/// Storage sequence of the creating commit, and the first activation number.
pub(crate) const INITIAL_SEQUENCE: i64 = 1;
const BUILDING_SUFFIX: &str = ".building";
pub(crate) const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// The host's discovery result: this account has no legacy store, sidecar or
/// preference source anywhere. The core cannot enumerate host-chosen legacy
/// locations, so this is an attestation; it is recorded in control as the
/// empty-source digest. A host that finds any legacy source must not build it.
#[derive(Debug)]
pub struct NoLegacySource(());
impl NoLegacySource {
    pub fn attested_by_host_discovery() -> Self {
        Self(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activation {
    pub store_uuid: [u8; 16],
    pub activation_sequence: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// This call committed the authority change.
    Activated(Activation),
    /// Control already names a core store. Nothing was read from or written to
    /// the data file; `Store::open` decides whether it can mount.
    AlreadyActive(Activation),
}

#[derive(Debug)]
pub enum Error {
    InvalidPath,
    InvalidStoreId,
    /// Control records a real legacy source. Only the import journal may activate it.
    LegacySource,
    /// Core artifacts exist that this protocol cannot explain. Nothing was changed.
    RecoveryRequired,
    Control(control::Error),
    Verification(snapshot::Error),
    Io(io::ErrorKind),
    Storage(Option<i32>),
    #[cfg(test)]
    Halted,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "activation error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<control::Error> for Error {
    fn from(error: control::Error) -> Self {
        Self::Control(error)
    }
}
impl From<snapshot::Error> for Error {
    fn from(error: snapshot::Error) -> Self {
        Self::Verification(error)
    }
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}
impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::SqliteFailure(e, _) => Self::Storage(Some(e.extended_code)),
            _ => Self::Storage(None),
        }
    }
}
impl From<schema::Error> for Error {
    fn from(error: schema::Error) -> Self {
        match error {
            schema::Error::Sqlite(error) => error.into(),
            _ => Self::RecoveryRequired,
        }
    }
}

/// Interruption points. Production passes `None`; tests stop after one step and
/// then resume, which leaves the same files a process exit would leave.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Control,
    BuildingFile,
    Schema,
    Header,
    Rename,
    Scan,
}

#[cfg(test)]
fn interruption() -> Error {
    Error::Halted
}
/// Unreachable in production: no caller passes an interruption point.
#[cfg(not(test))]
fn interruption() -> Error {
    Error::RecoveryRequired
}

/// Create and activate the first core store of an empty account at `path`, a
/// file directly inside the locked control directory. `store_uuid` is fresh
/// caller entropy; it is used only when this call builds the target, and the
/// outcome names the store that is actually active.
///
/// Refusals change nothing: a legacy source in control, a data file without
/// control, an active or populated target under `Legacy` control, another
/// account's files. No existing file at `path` is ever overwritten or removed.
pub fn activate_empty_account(
    lock: &mut AccountLock,
    identity: &Identity,
    path: &Path,
    store_uuid: [u8; 16],
    evidence: NoLegacySource,
    verification_control: &snapshot::Control,
) -> Result<Outcome, Error> {
    run(
        lock,
        identity,
        path,
        store_uuid,
        evidence,
        verification_control,
        None,
    )
}

fn run(
    lock: &mut AccountLock,
    identity: &Identity,
    path: &Path,
    store_uuid: [u8; 16],
    _evidence: NoLegacySource,
    verification_control: &snapshot::Control,
    halt: Option<Step>,
) -> Result<Outcome, Error> {
    let halted = |step: Step| -> Result<(), Error> {
        if halt == Some(step) {
            return Err(interruption());
        }
        Ok(())
    };
    if store_uuid == [0; 16] {
        return Err(Error::InvalidStoreId);
    }
    let directory = lock.directory().to_owned();
    let building = target_paths(&directory, path)?;
    let control_missing = match fs::symlink_metadata(directory.join("control.sqlite")) {
        Ok(_) => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.into()),
    };
    let mut control = if control_missing {
        // Without control, any target or build artifact is unexplained evidence.
        if exists(path)? || exists(&building)? || any_sidecar(path)? || any_sidecar(&building)? {
            return Err(Error::RecoveryRequired);
        }
        ControlStore::bootstrap_legacy(lock, identity, control::empty_source_digest(), 0).map_err(
            |error| match error {
                control::Error::AlreadyExists => Error::RecoveryRequired,
                error => error.into(),
            },
        )?
    } else {
        ControlStore::open(lock, identity)?
    };
    halted(Step::Control)?;
    match control.state()?.authority {
        Authority::Core {
            store_uuid,
            activation_sequence,
            ..
        } => {
            return Ok(Outcome::AlreadyActive(Activation {
                store_uuid,
                activation_sequence,
            }));
        }
        Authority::Legacy => {}
    }
    if control.source_digest()? != control::empty_source_digest() {
        return Err(Error::LegacySource);
    }
    if !exists(path)? {
        if any_sidecar(path)? {
            return Err(Error::RecoveryRequired);
        }
        build(
            &directory,
            path,
            &building,
            identity,
            store_uuid,
            verification_control,
            &halted,
        )?;
    }
    halted(Step::Rename)?;
    let observed = verification::scan(path, verification_control, |_| {})?;
    validate_prepared(path, identity, &observed)?;
    halted(Step::Scan)?;
    control.activate_empty(&observed)?;
    Ok(Outcome::Activated(Activation {
        store_uuid: observed.store_uuid(),
        activation_sequence: observed.activation_sequence(),
    }))
}

/// Validate the final path and return the reserved build path beside it.
pub(crate) fn target_paths(directory: &Path, path: &Path) -> Result<PathBuf, Error> {
    if path.parent() != Some(directory) {
        return Err(Error::InvalidPath);
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.ends_with(BUILDING_SUFFIX))
        .ok_or(Error::InvalidPath)?;
    if matches!(name, "control.sqlite" | "account.lock") {
        return Err(Error::InvalidPath);
    }
    let building = path.with_file_name(format!("{name}{BUILDING_SUFFIX}"));
    for candidate in [path, building.as_path()] {
        locking::validate_path(candidate, true).map_err(|_| Error::InvalidPath)?;
        for suffix in SIDECARS {
            locking::validate_path(&sidecar(candidate, suffix), true)
                .map_err(|_| Error::InvalidPath)?;
        }
    }
    Ok(building)
}

pub(crate) fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

/// A present entry must be a regular file; anything else is not ours to touch.
pub(crate) fn exists(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(Error::InvalidPath),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn any_sidecar(path: &Path) -> Result<bool, Error> {
    for suffix in SIDECARS {
        if exists(&sidecar(path, suffix))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Build under the reserved name and rename only a complete, closed, flushed
/// file. A leftover build file is therefore never complete and is discarded.
fn build(
    directory: &Path,
    path: &Path,
    building: &Path,
    identity: &Identity,
    store_uuid: [u8; 16],
    verification_control: &snapshot::Control,
    halted: &dyn Fn(Step) -> Result<(), Error>,
) -> Result<(), Error> {
    for stale in SIDECARS
        .iter()
        .map(|suffix| sidecar(building, suffix))
        .chain([building.to_owned()])
    {
        if exists(&stale)? {
            fs::remove_file(&stale)?;
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(building)?;
    file.sync_all()?;
    drop(file);
    halted(Step::BuildingFile)?;
    let mut db = Connection::open_with_flags(
        building,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    // A rollback journal keeps the finished build in one file for the rename.
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
    )?;
    #[cfg(target_vendor = "apple")]
    db.execute_batch("PRAGMA fullfsync=ON;")?;
    schema::create_data(&mut db)?;
    halted(Step::Schema)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO store_meta VALUES(1,?,?,?,?,?,NULL,0,?,NULL,1,?,0)",
        params![
            &store_uuid[..],
            identity.backend(),
            identity.storage(),
            schema::DATA_VERSION,
            schema::DATA_VERSION,
            INITIAL_SEQUENCE,
            INITIAL_SEQUENCE
        ],
    )?;
    tx.execute(
        "INSERT INTO schema_history VALUES(?,?,0)",
        params![schema::DATA_VERSION, &schema::definition_digest()[..]],
    )?;
    tx.commit()?;
    db.close().map_err(|(_, error)| Error::from(error))?;
    if any_sidecar(building)? {
        return Err(Error::Storage(None));
    }
    // FlushFileBuffers on Windows requires a writable handle.
    // Do not truncate or create: only flush the verified, closed target.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(building)?
        .sync_all()?;
    halted(Step::Header)?;
    // The complete build must verify before it may take the final name.
    validate_prepared(
        building,
        identity,
        &verification::scan(building, verification_control, |_| {})?,
    )?;
    if exists(path)? {
        return Err(Error::RecoveryRequired);
    }
    fs::rename(building, path)?;
    // Directory durability is separately verified by platform acceptance.
    crate::durability::sync_directory(directory)?;
    let _ = directory;
    Ok(())
}

/// The only target this protocol activates: this account's own, never mounted,
/// first-sequence store without a single domain row.
fn validate_prepared(
    path: &Path,
    identity: &Identity,
    observed: &StoreSnapshot,
) -> Result<(), Error> {
    if observed.backend_identity() != identity.backend()
        || observed.account_storage_id() != identity.storage()
        || observed.state() != DataState::Prepared
        || observed.view_revision() != 0
        || observed.storage_commit_sequence() != INITIAL_SEQUENCE
        || observed.activation_sequence() != INITIAL_SEQUENCE
        || observed.store_uuid() == [0; 16]
    {
        return Err(Error::RecoveryRequired);
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    for table in schema::data_tables() {
        // Table names are trusted registry constants, never caller input.
        if !matches!(table.name.as_str(), "store_meta" | "schema_history")
            && db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {})", table.name),
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}
