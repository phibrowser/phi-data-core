//! Per-account durable clock/checkpoint state outside replaceable data backups.
//! Bootstrap is a storage primitive: discovery/activation remain lifecycle work.
#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
use crate::{
    locking::{self, AccountLock},
    verification::{Checkpoint, DataState, StoreSnapshot},
};
use phi_core::clock;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io,
    path::Path,
    time::Duration,
};

const APPLICATION_ID: i32 = 0x50484943;
const DDL:&str="CREATE TABLE control_meta(singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), backend_identity TEXT NOT NULL, account_storage_id TEXT NOT NULL, format_version INTEGER NOT NULL CHECK(format_version>0), minimum_reader INTEGER NOT NULL CHECK(minimum_reader>0), legacy_source_digest BLOB NOT NULL CHECK(length(legacy_source_digest)=32), authority_kind INTEGER NOT NULL, store_uuid BLOB, data_schema INTEGER, activation_sequence INTEGER, mount_generation INTEGER NOT NULL CHECK(mount_generation>=0), security_generation INTEGER NOT NULL CHECK(security_generation>=0), high_water INTEGER NOT NULL, wall_offset INTEGER NOT NULL, measured_server INTEGER, measured_local INTEGER, control_sequence INTEGER NOT NULL CHECK(control_sequence>=0), CHECK((authority_kind=0 AND store_uuid IS NULL AND data_schema IS NULL AND activation_sequence IS NULL) OR (authority_kind=1 AND store_uuid IS NOT NULL AND length(store_uuid)=16 AND data_schema IS NOT NULL AND data_schema>0 AND activation_sequence IS NOT NULL AND activation_sequence>=0)), CHECK((measured_server IS NULL)=(measured_local IS NULL))) STRICT, WITHOUT ROWID;
CREATE TABLE verified_checkpoint(singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), store_uuid BLOB NOT NULL CHECK(length(store_uuid)=16), activation_sequence INTEGER NOT NULL CHECK(activation_sequence>=0), storage_commit_sequence INTEGER NOT NULL CHECK(storage_commit_sequence>=0), hash_format INTEGER NOT NULL CHECK(hash_format>0), digest BLOB NOT NULL CHECK(length(digest)=32), FOREIGN KEY(singleton) REFERENCES control_meta(singleton)) STRICT, WITHOUT ROWID;";

/// The migration journal (M6-1, 2026-12-02): created on demand by the first
/// `migration::begin` of an account with a legacy source, in the same control
/// transaction as its first attempt. A control file without it is the format
/// that empty accounts and core-owned stores have, and stays valid; a build
/// before M6-1 refuses a file that has it (`InvalidControl`). One row per
/// attempt; at most one is not abandoned. Stages: 1 Quiescing, 2 Sealed,
/// 3 Building, 4 Verified, 5 MigrationBlocked, 6 CoreActive, 7 Retained.
/// Stages 2 to 4, 6 and 7 and the columns `export_digest`, `target_uuid` and
/// `verification_digest` are written by later slices (M6-2 to M6-5); they are
/// in the table now so that those slices need no second format change.
/// M6-3 replaced this DDL in place (the M6-1 form never reached a device):
/// reason 2 (refused) and the table `migration_refusals`, the count of each
/// refusal class of a refused build.
const JOURNAL_DDL: &str = "CREATE TABLE migration_journal(migration_uuid BLOB NOT NULL PRIMARY KEY CHECK(length(migration_uuid)=16), ordinal INTEGER NOT NULL UNIQUE CHECK(ordinal>0), source_digest BLOB NOT NULL CHECK(length(source_digest)=32), source_kind INTEGER NOT NULL CHECK(source_kind IN (1,2)), source_schema INTEGER NOT NULL CHECK(source_schema>0), stage INTEGER NOT NULL CHECK(stage BETWEEN 1 AND 7), prior_stage INTEGER CHECK(prior_stage BETWEEN 1 AND 4), blocked_reason INTEGER CHECK(blocked_reason IN (1,2)), abandoned INTEGER NOT NULL CHECK(abandoned IN (0,1)), export_digest BLOB CHECK(export_digest IS NULL OR length(export_digest)=32), target_uuid BLOB CHECK(target_uuid IS NULL OR length(target_uuid)=16), verification_digest BLOB CHECK(verification_digest IS NULL OR length(verification_digest)=32), begun_sequence INTEGER NOT NULL CHECK(begun_sequence>0), changed_sequence INTEGER NOT NULL CHECK(changed_sequence>=begun_sequence), CHECK((stage=5)=(prior_stage IS NOT NULL AND blocked_reason IS NOT NULL)), CHECK(abandoned=0 OR stage=5)) STRICT, WITHOUT ROWID; CREATE TABLE migration_refusals(migration_uuid BLOB NOT NULL CHECK(length(migration_uuid)=16), class INTEGER NOT NULL CHECK(class>0), count INTEGER NOT NULL CHECK(count>0), PRIMARY KEY(migration_uuid,class), FOREIGN KEY(migration_uuid) REFERENCES migration_journal(migration_uuid)) STRICT, WITHOUT ROWID;";

/// The mark of a guest's store whose data was moved into an account's store
/// (`docs/guest-transfer.md`, "Retirement"): created on demand by the finish
/// of the transfer. A control file without it stays valid; one with it names
/// a store that is never mounted again, and a build before the guest transfer
/// refuses the file (`InvalidControl`), so no build opens it. It names the
/// transfer, the account's store, and the snapshot that was moved.
const RETIREMENT_DDL: &str = "CREATE TABLE guest_retirement(singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), transfer_uuid BLOB NOT NULL CHECK(length(transfer_uuid)=16), target_uuid BLOB NOT NULL CHECK(length(target_uuid)=16), storage_commit_sequence INTEGER NOT NULL CHECK(storage_commit_sequence>=0), digest BLOB NOT NULL CHECK(length(digest)=32)) STRICT, WITHOUT ROWID;";

/// What [`RETIREMENT_DDL`] holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Retirement {
    pub transfer: [u8; 16],
    pub target: [u8; 16],
    pub storage_commit_sequence: i64,
    pub digest: [u8; 32],
}

/// A control file as a reader that never writes it sees it.
pub(crate) struct View {
    pub state: State,
    pub checkpoint: Option<Checkpoint>,
    pub retirement: Option<Retirement>,
}

/// Reads the control file of a store that this process does not mount. The
/// caller holds the store's account lock; nothing is written, and a file of a
/// newer format is told from a damaged one (`UnsupportedFormat`).
pub(crate) fn inspect(lock: &AccountLock, identity: &Identity) -> Result<View, Error> {
    let path = lock.directory().join("control.sqlite");
    validate_path(&path, false)?;
    validate_sidecars(lock.directory(), false)?;
    let mut reader = open(&path, true)?;
    let tx = reader.transaction()?;
    match verify(&tx, identity) {
        Ok(()) => {}
        Err(Error::UnsupportedFormat) => {
            let own = tx.pragma_query_value(None, "application_id", |r| r.get::<_, i32>(0))?
                == APPLICATION_ID;
            return Err(if own {
                Error::UnsupportedFormat
            } else {
                Error::InvalidControl
            });
        }
        Err(error) => return Err(error),
    }
    let view = View {
        state: read_state(&tx)?,
        checkpoint: read_checkpoint(&tx, identity)?,
        retirement: read_retirement(&tx)?,
    };
    tx.commit()?;
    Ok(view)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    backend: String,
    storage: String,
}
impl Identity {
    pub fn new(backend: String, storage: String) -> Result<Self, Error> {
        if backend.is_empty() || storage.is_empty() {
            return Err(Error::InvalidIdentity);
        }
        Ok(Self { backend, storage })
    }
    pub fn backend(&self) -> &str {
        &self.backend
    }
    pub fn storage(&self) -> &str {
        &self.storage
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Authority {
    Legacy,
    Core {
        store_uuid: [u8; 16],
        schema: u32,
        activation_sequence: i64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub high_water: i64,
    pub wall_offset: i64,
    pub measurement: Option<(i64, i64)>,
    pub mount_generation: i64,
    pub security_generation: i64,
    pub control_sequence: i64,
    pub authority: Authority,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentity,
    InvalidPath,
    Missing,
    AlreadyExists,
    AccountMismatch,
    UnsupportedFormat,
    InvalidControl,
    NotCoreAuthority,
    CheckpointConflict,
    Exhausted,
    Busy,
    Fenced,
    /// A migration journal write whose precondition no longer holds. Nothing
    /// was written.
    JournalConflict,
    CommitOutcomeUnknown,
    Io(io::ErrorKind),
    Storage(Option<i32>),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "control store error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::SqliteFailure(e, _)
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                Self::Busy
            }
            rusqlite::Error::SqliteFailure(e, _) => Self::Storage(Some(e.extended_code)),
            _ => Self::Storage(None),
        }
    }
}

/// Inspect a locked peer without opening a writer or creating a control file.
pub(crate) fn inspect_locked(lock: &AccountLock, identity: &Identity) -> Result<State, Error> {
    let path = lock.directory().join("control.sqlite");
    validate_path(&path, false)?;
    validate_sidecars(lock.directory(), false)?;
    let mut reader = open(&path, true)?;
    let tx = reader.transaction()?;
    verify(&tx, identity)?;
    let state = read_state(&tx)?;
    tx.commit()?;
    Ok(state)
}

/// Source digest recorded when host discovery proved that the account has no
/// legacy source at all. It is the durable intent of an empty-account
/// activation; any other digest names a real legacy source, which only the
/// import journal may activate.
pub fn empty_source_digest() -> [u8; 32] {
    Sha256::digest(b"phi-empty-legacy-source-v1\0").into()
}

/// Exclusively borrowing the OS lock keeps it held and prevents two control
/// owners from using the same lock. No SQL, connection, authority setter or
/// host/network callback is publicly exposed. The only authority transition in
/// this crate is `activation::activate_empty_account`.
/// ```compile_fail
/// use phi_store::{control::{ControlStore, Identity}, locking::AccountLock};
/// fn duplicate(lock: &mut AccountLock, identity: &Identity) {
///     let first = ControlStore::open(lock, identity).unwrap();
///     let second = ControlStore::open(lock, identity).unwrap();
///     drop(first);
/// }
/// ```
pub struct ControlStore<'lock> {
    db: Connection,
    identity: Identity,
    _lock: &'lock mut AccountLock,
    fenced: bool,
}

impl<'lock> ControlStore<'lock> {
    pub(crate) fn directory(&self) -> &Path {
        self._lock.directory()
    }
    pub(crate) fn identity(&self) -> &Identity {
        &self.identity
    }

    pub(crate) fn begin_mount(&mut self) -> Result<State, Error> {
        self.write(|tx| {
            let generation = read_state(tx)?
                .mount_generation
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            tx.execute(
                "UPDATE control_meta SET mount_generation=? WHERE singleton=1",
                [generation],
            )?;
            read_state(tx)
        })
    }
    /// Only after discovery proves legacy-only/truly empty. This function cannot
    /// discover data directories chosen by the host, and never creates Core
    /// authority. An existing/partial file is evidence, not permission to retry
    /// initialization over it. No live legacy/profile state is read here.
    pub fn bootstrap_legacy(
        lock: &'lock mut AccountLock,
        identity: &Identity,
        source_digest: [u8; 32],
        high_water: i64,
    ) -> Result<Self, Error> {
        let path = lock.directory().join("control.sqlite");
        validate_path(&path, true)?;
        validate_sidecars(lock.directory(), true)?;
        if path.exists() {
            return Err(Error::AlreadyExists);
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    Error::AlreadyExists
                } else {
                    e.into()
                }
            })?;
        file.sync_all()?;
        drop(file);
        let mut db = open(&path, false)?;
        configure_writer(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(DDL)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.execute(
            "INSERT INTO control_meta VALUES(1,?,?,1,1,?,0,NULL,NULL,NULL,0,0,?,0,NULL,NULL,0)",
            params![
                identity.backend,
                identity.storage,
                &source_digest[..],
                high_water
            ],
        )?;
        // A failed/unknown creation commit leaves the file for explicit recovery.
        tx.commit().map_err(|_| Error::CommitOutcomeUnknown)?;
        // Directory durability is separately verified by platform acceptance.
        crate::durability::sync_directory(lock.directory())?;
        verify(&db, identity)?;
        Ok(Self {
            db,
            identity: identity.clone(),
            _lock: lock,
            fenced: false,
        })
    }

    /// Missing/corrupt/future control never creates a replacement or chooses a
    /// data store. Validate read-only before changing connection durability mode.
    pub fn open(lock: &'lock mut AccountLock, identity: &Identity) -> Result<Self, Error> {
        let path = lock.directory().join("control.sqlite");
        validate_path(&path, false)?;
        validate_sidecars(lock.directory(), false)?;
        {
            let mut reader = open(&path, true)?;
            let tx = reader.transaction()?;
            verify(&tx, identity)?;
            tx.commit()?;
        }
        let db = open(&path, false)?;
        configure_writer(&db)?;
        verify(&db, identity)?;
        Ok(Self {
            db,
            identity: identity.clone(),
            _lock: lock,
            fenced: false,
        })
    }

    fn ready(&self) -> Result<(), Error> {
        if self.fenced {
            Err(Error::Fenced)
        } else {
            Ok(())
        }
    }
    pub fn state(&self) -> Result<State, Error> {
        self.ready()?;
        read_state(&self.db)
    }

    /// Reserve durably before exposing a logical stamp in the data transaction.
    /// A failed subsequent data write leaves a safe gap. No leases or raw dates.
    pub fn reserve(&mut self, wall_ms: i64, overwritten: i64) -> Result<i64, Error> {
        self.write(|tx| {
            let state = read_state(tx)?;
            let issued = clock::corrected(wall_ms, state.wall_offset)
                .max(state.high_water.saturating_add(1))
                .max(overwritten.saturating_add(1));
            tx.execute(
                "UPDATE control_meta SET high_water=? WHERE singleton=1",
                [issued],
            )?;
            Ok(issued)
        })
    }

    /// Remote observations and mount reseeding never lower the high-water mark.
    pub fn observe(&mut self, stamp: i64) -> Result<i64, Error> {
        self.write(|tx| {
            let next = read_state(tx)?.high_water.max(stamp);
            tx.execute(
                "UPDATE control_meta SET high_water=? WHERE singleton=1",
                [next],
            )?;
            Ok(next)
        })
    }

    pub fn set_measurement(&mut self, server_ms: i64, local_ms: i64) -> Result<(), Error> {
        self.write(|tx| {
            tx.execute("UPDATE control_meta SET wall_offset=?,measured_server=?,measured_local=? WHERE singleton=1",params![clock::wall_clock_correction(server_ms,local_ms),server_ms,local_ms])?;Ok(())
        })
    }

    pub fn checkpoint(&self) -> Result<Option<Checkpoint>, Error> {
        self.ready()?;
        read_checkpoint(&self.db, &self.identity)
    }

    pub(crate) fn source_digest(&self) -> Result<[u8; 32], Error> {
        self.ready()?;
        legacy_source(&self.db)
    }

    /// The sole activation commit of an empty account: authority and the first
    /// checkpoint change together. The caller has built, renamed and scanned the
    /// prepared target under this lock. A legacy source, an existing checkpoint
    /// or a snapshot that is not this account's first prepared target is refused.
    pub(crate) fn activate_empty(&mut self, snapshot: &StoreSnapshot) -> Result<(), Error> {
        self.ready()?;
        if snapshot.backend_identity() != self.identity.backend
            || snapshot.account_storage_id() != self.identity.storage
        {
            return Err(Error::AccountMismatch);
        }
        if snapshot.state() != DataState::Prepared
            || snapshot.hash_format() != 1
            || snapshot.storage_commit_sequence() < 0
            || snapshot.activation_sequence() < 0
        {
            return Err(Error::CheckpointConflict);
        }
        let identity = self.identity.clone();
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy {
                return Err(Error::CheckpointConflict);
            }
            let source: Vec<u8> = tx.query_row(
                "SELECT legacy_source_digest FROM control_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            if source != empty_source_digest() || read_checkpoint(tx, &identity)?.is_some() {
                return Err(Error::CheckpointConflict);
            }
            tx.execute(
                "UPDATE control_meta SET authority_kind=1,store_uuid=?,data_schema=?,activation_sequence=? WHERE singleton=1",
                params![
                    &snapshot.store_uuid()[..],
                    crate::schema::DATA_VERSION,
                    snapshot.activation_sequence()
                ],
            )?;
            tx.execute(
                "INSERT INTO verified_checkpoint VALUES(1,?,?,?,?,?)",
                params![
                    &snapshot.store_uuid()[..],
                    snapshot.activation_sequence(),
                    snapshot.storage_commit_sequence(),
                    snapshot.hash_format(),
                    &snapshot.digest()[..]
                ],
            )?;
            Ok(())
        })
    }

    /// Caller keeps the account write fence from the coherent scan through this
    /// commit. This does not switch authority or establish a writable mount.
    pub fn save_checkpoint(&mut self, snapshot: &StoreSnapshot) -> Result<(), Error> {
        self.ready()?;
        if snapshot.backend_identity() != self.identity.backend
            || snapshot.account_storage_id() != self.identity.storage
        {
            return Err(Error::AccountMismatch);
        }
        if snapshot.state() == DataState::Abandoned
            || snapshot.hash_format() != 1
            || snapshot.storage_commit_sequence() < 0
        {
            return Err(Error::CheckpointConflict);
        }
        let identity = self.identity.clone();
        self.write(|tx| {
            let Authority::Core{store_uuid,schema,activation_sequence}=read_state(tx)?.authority else{return Err(Error::NotCoreAuthority)};
            if schema!=crate::schema::DATA_VERSION || store_uuid!=snapshot.store_uuid() || activation_sequence!=snapshot.activation_sequence() {return Err(Error::CheckpointConflict);}
            if let Some(previous)=read_checkpoint(tx,&identity)?
                && (previous.store_uuid!=snapshot.store_uuid() || previous.activation_sequence!=snapshot.activation_sequence() || previous.hash_format!=1 || previous.storage_commit_sequence>snapshot.storage_commit_sequence() || (previous.storage_commit_sequence==snapshot.storage_commit_sequence() && previous.digest!=snapshot.digest())) {return Err(Error::CheckpointConflict);}
            tx.execute("INSERT INTO verified_checkpoint VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET store_uuid=excluded.store_uuid,activation_sequence=excluded.activation_sequence,storage_commit_sequence=excluded.storage_commit_sequence,hash_format=excluded.hash_format,digest=excluded.digest",params![&snapshot.store_uuid()[..],snapshot.activation_sequence(),snapshot.storage_commit_sequence(),snapshot.hash_format(),&snapshot.digest()[..]])?;
            Ok(())
        })
    }

    /// The control half of the in-place migration of a data file
    /// (`migration_v13`): the core authority's data schema steps from `from`
    /// to `to` in one control transaction. Nothing else changes; a control
    /// that does not name `from` is refused unchanged.
    pub(crate) fn step_data_schema(&mut self, from: u32, to: u32) -> Result<(), Error> {
        self.ready()?;
        self.write(|tx| {
            if tx.execute(
                "UPDATE control_meta SET data_schema=? WHERE singleton=1 AND authority_kind=1 AND data_schema=?",
                params![to, from],
            )? != 1
            {
                return Err(Error::CheckpointConflict);
            }
            Ok(())
        })
    }

    /// The mark of a guest's store that was moved into an account.
    pub(crate) fn retirement(&self) -> Result<Option<Retirement>, Error> {
        self.ready()?;
        read_retirement(&self.db)
    }

    /// Marks a guest's store as moved, so that no mount opens it again. The
    /// caller has scanned the store under this lock and found the snapshot
    /// that was moved. The same mark again changes nothing; another one is
    /// refused.
    pub(crate) fn retire_guest(&mut self, mark: &Retirement) -> Result<(), Error> {
        self.write(|tx| {
            if !matches!(read_state(tx)?.authority, Authority::Core { .. }) {
                return Err(Error::NotCoreAuthority);
            }
            if let Some(present) = read_retirement(tx)? {
                return if present == *mark {
                    Ok(())
                } else {
                    Err(Error::JournalConflict)
                };
            }
            tx.execute_batch(RETIREMENT_DDL)?;
            tx.execute(
                "INSERT INTO guest_retirement VALUES(1,?,?,?,?)",
                params![
                    &mark.transfer[..],
                    &mark.target[..],
                    mark.storage_commit_sequence,
                    &mark.digest[..]
                ],
            )?;
            Ok(())
        })
    }

    /// Every attempt of the migration journal in order; empty when the
    /// journal's table does not exist.
    pub(crate) fn attempts(&self) -> Result<Vec<crate::migration::Attempt>, Error> {
        self.ready()?;
        crate::migration::read_attempts(&self.db)
    }

    /// Records a new attempt at `Quiescing`, creating the journal's table in
    /// the same transaction when it is absent. The checks of
    /// `migration::begin` are repeated inside the write: `Legacy` authority, a
    /// legacy source, a fresh migration UUID and no attempt that is not
    /// abandoned.
    ///
    /// In the same write the control records the attempt's source digest as
    /// the account's legacy source (M6, the coordinator's ruling of
    /// 2026-12-02): before any activation the legacy client may go on writing
    /// its store, and the host then aborts and begins again from a fresh
    /// snapshot, so the control names the source of the current attempt and
    /// the activation's comparison with it stays meaningful. Each attempt
    /// keeps its own digest in the journal. Nothing else changes the recorded
    /// digest, and never once an attempt has reached `CoreActive`.
    pub(crate) fn begin_attempt(
        &mut self,
        migration: [u8; 16],
        source: &crate::migration::Source,
    ) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy
                || legacy_source(tx)? == empty_source_digest()
            {
                return Err(Error::JournalConflict);
            }
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='migration_journal')",
                [],
                |r| r.get(0),
            )?;
            if !exists {
                tx.execute_batch(JOURNAL_DDL)?;
            }
            let attempts = crate::migration::read_attempts(tx)?;
            if attempts
                .iter()
                .any(|a| a.migration == migration || !a.abandoned)
            {
                return Err(Error::JournalConflict);
            }
            if attempts
                .iter()
                .any(|a| matches!(a.stage, crate::migration::Stage::CoreActive | crate::migration::Stage::Retained))
            {
                return Err(Error::JournalConflict);
            }
            let ordinal = attempts.last().map_or(0, |a| a.ordinal) + 1;
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            tx.execute(
                "INSERT INTO migration_journal VALUES(?,?,?,?,?,1,NULL,NULL,0,NULL,NULL,NULL,?,?)",
                params![
                    &migration[..],
                    ordinal,
                    &source.digest[..],
                    source.kind.code(),
                    source.schema_version,
                    sequence,
                    sequence
                ],
            )?;
            if tx.execute(
                "UPDATE control_meta SET legacy_source_digest=? WHERE singleton=1 AND authority_kind=0",
                [&source.digest[..]],
            )? != 1
            {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    /// Seals the current attempt `migration` (M6-2): `Quiescing` becomes
    /// `Sealed` and the export digest is bound. Only an attempt that is not
    /// abandoned, is at `Quiescing` and was begun for `source_digest` may be
    /// sealed; authority must still be `Legacy`.
    pub(crate) fn seal_attempt(
        &mut self,
        migration: [u8; 16],
        source_digest: &[u8; 32],
        export_digest: &[u8; 32],
    ) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy {
                return Err(Error::JournalConflict);
            }
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=2, export_digest=?, changed_sequence=? WHERE migration_uuid=? AND source_digest=? AND abandoned=0 AND stage=1 AND export_digest IS NULL",
                params![&export_digest[..], sequence, &migration[..], &source_digest[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    /// Starts the build of the current attempt `migration` (M6-3): `Sealed`
    /// becomes `Building` and the target's store UUID is recorded, before the
    /// target file exists. Only an attempt that is not abandoned, is at
    /// `Sealed` with `export_digest` and has no target may start; authority
    /// must still be `Legacy`.
    pub(crate) fn start_build(
        &mut self,
        migration: [u8; 16],
        export_digest: &[u8; 32],
        target: [u8; 16],
    ) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy {
                return Err(Error::JournalConflict);
            }
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=3, target_uuid=?, changed_sequence=? WHERE migration_uuid=? AND export_digest=? AND abandoned=0 AND stage=2 AND target_uuid IS NULL",
                params![&target[..], sequence, &migration[..], &export_digest[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    /// Blocks the current attempt `migration` at `Sealed` because its export
    /// cannot be imported without a repair (M6-3): `MigrationBlocked` with the
    /// reason "refused", the prior stage `Sealed`, and the count of each
    /// refusal class, in one transaction. The attempt is not abandoned: it
    /// stays current until an abort.
    /// Verifies the build of the current attempt `migration` (M6-5):
    /// `Building` becomes `Verified` and the target's logical digest is
    /// bound. Only an attempt that is not abandoned, is at `Building` and
    /// names `target` may be verified; authority must still be `Legacy`.
    pub(crate) fn verify_build(
        &mut self,
        migration: [u8; 16],
        target: [u8; 16],
        digest: &[u8; 32],
    ) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy {
                return Err(Error::JournalConflict);
            }
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=4, verification_digest=?, changed_sequence=? WHERE migration_uuid=? AND target_uuid=? AND abandoned=0 AND stage=3 AND verification_digest IS NULL",
                params![&digest[..], sequence, &migration[..], &target[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    /// Activates the verified target of attempt `migration` (M6-5): the sole
    /// point of activation. In one transaction authority becomes `Core` with
    /// the target, the first checkpoint is the target's scan, and the attempt
    /// becomes `CoreActive`. The scan must be the verified target: its store
    /// UUID is the attempt's target, its digest the verification digest; the
    /// attempt must have been begun for the source that control records, and
    /// authority must still be `Legacy` with no checkpoint.
    pub(crate) fn activate_import(
        &mut self,
        migration: [u8; 16],
        snapshot: &StoreSnapshot,
    ) -> Result<(), Error> {
        self.ready()?;
        if snapshot.backend_identity() != self.identity.backend
            || snapshot.account_storage_id() != self.identity.storage
        {
            return Err(Error::AccountMismatch);
        }
        if snapshot.state() != DataState::Prepared
            || snapshot.hash_format() != 1
            || snapshot.storage_commit_sequence() < 0
            || snapshot.activation_sequence() < 0
        {
            return Err(Error::CheckpointConflict);
        }
        let identity = self.identity.clone();
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy
                || read_checkpoint(tx, &identity)?.is_some()
            {
                return Err(Error::CheckpointConflict);
            }
            let source = legacy_source(tx)?;
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=6, changed_sequence=? WHERE migration_uuid=? AND target_uuid=? AND verification_digest=? AND source_digest=? AND abandoned=0 AND stage=4",
                params![
                    sequence,
                    &migration[..],
                    &snapshot.store_uuid()[..],
                    &snapshot.digest()[..],
                    &source[..]
                ],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            tx.execute(
                "UPDATE control_meta SET authority_kind=1,store_uuid=?,data_schema=?,activation_sequence=? WHERE singleton=1",
                params![
                    &snapshot.store_uuid()[..],
                    crate::schema::DATA_VERSION,
                    snapshot.activation_sequence()
                ],
            )?;
            tx.execute(
                "INSERT INTO verified_checkpoint VALUES(1,?,?,?,?,?)",
                params![
                    &snapshot.store_uuid()[..],
                    snapshot.activation_sequence(),
                    snapshot.storage_commit_sequence(),
                    snapshot.hash_format(),
                    &snapshot.digest()[..]
                ],
            )?;
            Ok(())
        })
    }

    /// Retains the activated attempt `migration` (M6-5): `CoreActive`
    /// becomes `Retained`, with its source, export, target and verification
    /// digests kept as the evidence of the import. Authority must be `Core`
    /// with the attempt's target.
    pub(crate) fn retain_import(&mut self, migration: [u8; 16]) -> Result<(), Error> {
        self.write(|tx| {
            let Authority::Core { store_uuid, .. } = read_state(tx)?.authority else {
                return Err(Error::JournalConflict);
            };
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=7, changed_sequence=? WHERE migration_uuid=? AND target_uuid=? AND abandoned=0 AND stage=6",
                params![sequence, &migration[..], &store_uuid[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    pub(crate) fn refuse_build(
        &mut self,
        migration: [u8; 16],
        export_digest: &[u8; 32],
        classes: &[(i64, i64)],
    ) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy || classes.is_empty() {
                return Err(Error::JournalConflict);
            }
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET stage=5, prior_stage=2, blocked_reason=2, changed_sequence=? WHERE migration_uuid=? AND export_digest=? AND abandoned=0 AND stage=2 AND target_uuid IS NULL",
                params![sequence, &migration[..], &export_digest[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            for (class, count) in classes {
                tx.execute(
                    "INSERT INTO migration_refusals VALUES(?,?,?)",
                    params![&migration[..], class, count],
                )?;
            }
            Ok(())
        })
    }

    /// Abandons the current attempt `migration` before activation: it enters
    /// `MigrationBlocked(cancelled)` with the stage that it had, and it can
    /// never resume. Only an attempt that is not abandoned and is at
    /// `Quiescing` to `Verified`, or blocked, may be abandoned; authority must
    /// still be `Legacy`.
    pub(crate) fn abandon_attempt(&mut self, migration: [u8; 16]) -> Result<(), Error> {
        self.write(|tx| {
            if read_state(tx)?.authority != Authority::Legacy {
                return Err(Error::JournalConflict);
            }
            let sequence = read_state(tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let changed = tx.execute(
                "UPDATE migration_journal SET prior_stage=CASE WHEN stage=5 THEN prior_stage ELSE stage END, blocked_reason=CASE WHEN stage=5 THEN blocked_reason ELSE 1 END, stage=5, abandoned=1, changed_sequence=? WHERE migration_uuid=? AND abandoned=0 AND stage BETWEEN 1 AND 5",
                params![sequence, &migration[..]],
            )?;
            if changed != 1 {
                return Err(Error::JournalConflict);
            }
            Ok(())
        })
    }

    fn write<T>(
        &mut self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.ready()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = (|| {
            let sequence = read_state(&tx)?
                .control_sequence
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            let value = operation(&tx)?;
            tx.execute(
                "UPDATE control_meta SET control_sequence=? WHERE singleton=1",
                [sequence],
            )?;
            Ok(value)
        })();
        match outcome {
            Ok(value) => match tx.commit() {
                Ok(()) => Ok(value),
                Err(_) => {
                    self.fenced = true;
                    Err(Error::CommitOutcomeUnknown)
                }
            },
            Err(error) => match tx.rollback() {
                Ok(()) => Err(error),
                Err(_) => {
                    self.fenced = true;
                    Err(Error::CommitOutcomeUnknown)
                }
            },
        }
    }
}

fn validate_path(path: &Path, missing_leaf: bool) -> Result<(), Error> {
    locking::validate_path(path, missing_leaf).map_err(|error| match error {
        locking::Error::InvalidPath => Error::InvalidPath,
        locking::Error::Io(io::ErrorKind::NotFound) => Error::Missing,
        locking::Error::Io(kind) => Error::Io(kind),
        locking::Error::Busy => Error::Busy,
    })?;
    if !missing_leaf && !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

fn validate_sidecars(directory: &Path, creating: bool) -> Result<(), Error> {
    for name in [
        "control.sqlite-wal",
        "control.sqlite-shm",
        "control.sqlite-journal",
    ] {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(Error::InvalidPath);
            }
            Ok(_) if creating => return Err(Error::AlreadyExists),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
fn open(path: &Path, readonly: bool) -> Result<Connection, Error> {
    let mode = if readonly {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let db = Connection::open_with_flags(
        path,
        mode | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    if readonly {
        db.execute_batch("PRAGMA query_only=ON;")?;
    }
    Ok(db)
}
pub(crate) fn configure_writer(db: &Connection) -> Result<(), Error> {
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=0;")?;
    #[cfg(target_vendor = "apple")]
    db.execute_batch("PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;")?;
    let journal: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    let sync: i64 = db.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let foreign: i64 = db.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    if journal != "wal" || sync != 2 || foreign != 1 {
        return Err(Error::InvalidControl);
    }
    #[cfg(target_vendor = "apple")]
    for pragma in ["fullfsync", "checkpoint_fullfsync"] {
        if db.pragma_query_value(None, pragma, |r| r.get::<_, i64>(0))? != 1 {
            return Err(Error::InvalidControl);
        }
    }
    Ok(())
}
fn read_state(db: &Connection) -> Result<State, Error> {
    let mut query=db.prepare("SELECT authority_kind,store_uuid,data_schema,activation_sequence,mount_generation,security_generation,high_water,wall_offset,measured_server,measured_local,control_sequence FROM control_meta WHERE singleton=1")?;
    let mut rows = query.query([])?;
    let row = rows.next()?.ok_or(Error::InvalidControl)?;
    let authority = match row.get::<_, i64>(0)? {
        0 => Authority::Legacy,
        1 => Authority::Core {
            store_uuid: row
                .get::<_, Vec<u8>>(1)?
                .try_into()
                .map_err(|_| Error::InvalidControl)?,
            schema: row.get(2)?,
            activation_sequence: row.get(3)?,
        },
        _ => return Err(Error::InvalidControl),
    };
    let server: Option<i64> = row.get(8)?;
    let local: Option<i64> = row.get(9)?;
    let offset: i64 = row.get(7)?;
    let measurement = match (server, local) {
        (Some(server), Some(local)) if clock::wall_clock_correction(server, local) == offset => {
            Some((server, local))
        }
        (None, None) if offset == 0 => None,
        _ => return Err(Error::InvalidControl),
    };
    Ok(State {
        authority,
        mount_generation: row.get(4)?,
        security_generation: row.get(5)?,
        high_water: row.get(6)?,
        wall_offset: offset,
        measurement,
        control_sequence: row.get(10)?,
    })
}
fn legacy_source(db: &Connection) -> Result<[u8; 32], Error> {
    db.query_row(
        "SELECT legacy_source_digest FROM control_meta WHERE singleton=1",
        [],
        |r| r.get::<_, Vec<u8>>(0),
    )?
    .try_into()
    .map_err(|_| Error::InvalidControl)
}
fn read_checkpoint(db: &Connection, identity: &Identity) -> Result<Option<Checkpoint>, Error> {
    type Row = (Vec<u8>, i64, i64, u32, Vec<u8>);
    let value:Option<Row>=db.query_row("SELECT store_uuid,activation_sequence,storage_commit_sequence,hash_format,digest FROM verified_checkpoint WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    value
        .map(
            |(id, activation_sequence, storage_commit_sequence, hash_format, digest)| {
                Ok(Checkpoint {
                    backend_identity: identity.backend.clone(),
                    account_storage_id: identity.storage.clone(),
                    store_uuid: id.try_into().map_err(|_| Error::InvalidControl)?,
                    activation_sequence,
                    storage_commit_sequence,
                    hash_format,
                    digest: digest.try_into().map_err(|_| Error::InvalidControl)?,
                })
            },
        )
        .transpose()
}
fn has_table(db: &Connection, name: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}
fn read_retirement(db: &Connection) -> Result<Option<Retirement>, Error> {
    if !has_table(db, "guest_retirement")? {
        return Ok(None);
    }
    type Row = (Vec<u8>, Vec<u8>, i64, Vec<u8>);
    let (transfer, target, storage_commit_sequence, digest): Row = db
        .query_row(
            "SELECT transfer_uuid,target_uuid,storage_commit_sequence,digest FROM guest_retirement WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or(Error::InvalidControl)?;
    let id = |bytes: Vec<u8>| bytes.try_into().map_err(|_| Error::InvalidControl);
    Ok(Some(Retirement {
        transfer: id(transfer)?,
        target: id(target)?,
        storage_commit_sequence,
        digest: digest.try_into().map_err(|_| Error::InvalidControl)?,
    }))
}
fn verify(db: &Connection, identity: &Identity) -> Result<(), Error> {
    if db.pragma_query_value(None, "application_id", |r| r.get::<_, i32>(0))? != APPLICATION_ID
        || db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? != 1
        || db.pragma_query_value(None, "encoding", |r| r.get::<_, String>(0))? != "UTF-8"
    {
        return Err(Error::UnsupportedFormat);
    }
    fn objects(db: &Connection) -> Result<Vec<(String, String, Option<String>)>, Error> {
        Ok(db
            .prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?)
    }
    // The format without additions, or with exactly the tables of the ones
    // that it has: the journal and its refusal counts (M6-3), and the mark of
    // a retired guest.
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(DDL)?;
    let journal = has_table(db, "migration_journal")?;
    if journal {
        reference.execute_batch(JOURNAL_DDL)?;
    }
    let retired = has_table(db, "guest_retirement")?;
    if retired {
        reference.execute_batch(RETIREMENT_DDL)?;
    }
    if objects(db)? != objects(&reference)? {
        return Err(Error::InvalidControl);
    }
    if journal {
        crate::migration::validate_journal(db)?;
    }
    if retired {
        read_retirement(db)?;
    }
    if db.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? != "ok" {
        return Err(Error::InvalidControl);
    }
    let (backend,storage,format,reader):(String,String,i64,i64)=db.query_row("SELECT backend_identity,account_storage_id,format_version,minimum_reader FROM control_meta WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if format != 1 || reader != 1 {
        return Err(Error::UnsupportedFormat);
    }
    if backend != identity.backend || storage != identity.storage {
        return Err(Error::AccountMismatch);
    }
    let state = read_state(db)?;
    if let Some(checkpoint) = read_checkpoint(db, identity)? {
        if checkpoint.hash_format != 1 {
            return Err(Error::UnsupportedFormat);
        }
        match state.authority {
            Authority::Core {
                store_uuid,
                activation_sequence,
                ..
            } if store_uuid == checkpoint.store_uuid
                && activation_sequence == checkpoint.activation_sequence => {}
            _ => return Err(Error::InvalidControl),
        }
    }
    Ok(())
}
