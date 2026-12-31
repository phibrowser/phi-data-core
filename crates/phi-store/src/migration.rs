//! The migration journal of an account with a legacy source (M6-1).
//!
//! This is the start of the import state machine of the
//! [migration design](../../../docs/migration-design.md), section 3: an
//! attempt is begun at `Quiescing`, its status is read, and an attempt that has
//! not activated is abandoned into `MigrationBlocked(cancelled)`. Sealing,
//! building, verification and activation are later slices; nothing here reads
//! or writes a legacy source or a data file, and authority stays `Legacy`.
//!
//! Durable order of a begin: control (`Legacy`, the attempt's source digest)
//! when it is absent, then one control transaction that records the attempt.
//! Each step is resumed by the same call: a begin repeated with the same
//! migration UUID and source answers the current stage, and a lost answer is
//! read back with [`status`]. The migration UUID is the attempt's capability:
//! it names one attempt of one account's journal, and an abandoned attempt's
//! UUID is never accepted again.
#[cfg(test)]
#[path = "migration_tests.rs"]
pub(crate) mod tests;
use crate::{
    activation,
    control::{self, Authority, ControlStore, Identity},
    locking::AccountLock,
};
use phi_core::legacy_export::Invalid;
use rusqlite::Connection;
use std::{fmt, fs, io, path::Path};

/// The legacy client that wrote the source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    Mac,
    Windows,
}
impl SourceKind {
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Mac => 1,
            Self::Windows => 2,
        }
    }
    fn from_code(code: i64) -> Result<Self, control::Error> {
        match code {
            1 => Ok(Self::Mac),
            2 => Ok(Self::Windows),
            _ => Err(control::Error::InvalidControl),
        }
    }
}

/// What the host found: the digest that identifies the legacy source as
/// discovered (the host's choice of what it covers, recorded and compared,
/// never interpreted), the client that wrote it and its schema version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    pub digest: [u8; 32],
    pub kind: SourceKind,
    pub schema_version: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Quiescing,
    Sealed,
    Building,
    Verified,
    Blocked,
    CoreActive,
    Retained,
}
impl Stage {
    fn from_code(code: i64) -> Result<Self, control::Error> {
        Ok(match code {
            1 => Self::Quiescing,
            2 => Self::Sealed,
            3 => Self::Building,
            4 => Self::Verified,
            5 => Self::Blocked,
            6 => Self::CoreActive,
            7 => Self::Retained,
            _ => return Err(control::Error::InvalidControl),
        })
    }
}

/// Why an attempt is blocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockedReason {
    /// The host aborted the attempt before activation.
    Cancelled,
    /// The build refused the export (M6-3): it cannot be imported without a
    /// repair. The attempt's `refusals` say why, by class and count.
    Refused,
}

/// Why a build refuses an export, by class (M6-3): the planner's classes,
/// stored in the journal by their codes.
pub use phi_core::legacy_import::RefusalClass;
/// The detail of a refusal (ABI 1.69): reason, record kind and count.
pub use phi_core::legacy_import::{RefusalDetail, RefusalReason, RefusedRecordKind};
fn refusal_class(code: i64) -> Result<RefusalClass, control::Error> {
    RefusalClass::from_code(code).ok_or(control::Error::InvalidControl)
}

/// One attempt of the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub migration: [u8; 16],
    /// 1 for the account's first attempt, then one more for each.
    pub ordinal: i64,
    pub source: Source,
    pub stage: Stage,
    /// With `Blocked`: the stage that the attempt had reached.
    pub prior_stage: Option<Stage>,
    pub blocked: Option<BlockedReason>,
    /// An abandoned attempt never resumes; a new attempt needs a new UUID.
    pub abandoned: bool,
    /// From `Sealed` on: the SHA-256 of the submitted manifest's bytes.
    pub export_digest: Option<[u8; 32]>,
    /// From `Building` on: the target store's UUID (M6-3).
    pub target_uuid: Option<[u8; 16]>,
    /// From `Verified` on: the target's logical digest when it was verified
    /// (M6-5); activation requires the same digest.
    pub verification_digest: Option<[u8; 32]>,
    /// With `Refused`: each refusal class and its count, in class order.
    pub refusals: Vec<(RefusalClass, u64)>,
    /// Only in the status that the build which refused the export answers
    /// (ABI 1.69): which rule refused which kind of record, by count (see
    /// [`phi_core::legacy_import::Refusals`]). It is not stored, so a status
    /// read from the journal has none; `refusals` stays the durable record.
    pub refusal_detail: Vec<RefusalDetail>,
    /// Only in the status that the build which ran answers (ABI 1.70): what
    /// the normalization of the export did (import as shown), by reason,
    /// record kind and action (see [`phi_core::legacy_normalize`]). Like
    /// `refusal_detail` it is not stored; the normalization is a pure
    /// function of the sealed export, so it can be computed again.
    pub dispositions: Vec<phi_core::legacy_normalize::Disposition>,
    /// Only in the status that the verification which ran answers (ABI 1.70):
    /// how what the target shows differs from what the legacy client showed
    /// (see [`crate::migration_shown`]); `None` when the comparison could not
    /// be completed. Not stored, and never a reason to refuse.
    pub shown: Option<Box<phi_core::legacy_shown::compare::Differences>>,
}

/// What a host can learn of an account's migration under its lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    /// `None` when the account has no control database.
    pub authority: Option<AuthorityKind>,
    /// Control records a legacy source (not the empty-account digest).
    pub legacy_source: bool,
    /// The latest attempt, if any.
    pub attempt: Option<Attempt>,
    /// The latest attempt's staged export, while it is `Sealed`.
    pub export: Option<ExportProgress>,
    /// The latest attempt's target, while it is `Building` (M6-3).
    pub build: Option<BuildProgress>,
}

/// The target of a building attempt (M6-3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildProgress {
    /// The target store's UUID, recorded before its file existed.
    pub target: [u8; 16],
    /// The build file holds the complete import of the bound export.
    pub complete: bool,
}

/// What of a sealed export is staged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportProgress {
    /// The indexes of the staged chunks, ascending.
    pub staged: Vec<u32>,
    /// Every chunk is staged and the whole export passed its checks.
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityKind {
    Legacy,
    Core,
}

/// Typed refusals. Each leaves every file as it was.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Control records the empty-account digest: the host attested that the
    /// account has no legacy source, and only the empty activation applies.
    EmptyAccount,
    /// The core already owns the account.
    AlreadyCore,
    /// The attempt with this UUID was begun for another source.
    SourceMismatch,
    /// Another attempt is in progress; abort it or read its status.
    AttemptInProgress,
    /// The UUID names no attempt of this account that may go on: an abandoned
    /// attempt, or none at all.
    Stale,
    /// The attempt is sealed with another manifest, or a chunk names another
    /// export digest.
    ExportMismatch,
    /// The step does not apply at the attempt's stage: a chunk before the
    /// manifest, a manifest after `Sealed`, or a build before `Sealed` or
    /// after `Building`.
    WrongStage,
    /// A build of a sealed attempt whose staged export is not complete.
    ExportIncomplete,
    /// A verification before the target is completely built (M6-5).
    BuildIncomplete,
    /// The attempt is verified with another digest (M6-5).
    VerificationMismatch,
}

/// Why a verified-looking target would not mount (M6-5): the class of the
/// mount's domain refusal, never its content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MountRefusal {
    /// A row or relation that the mount refuses as invalid.
    InvalidData,
    /// State that the mount does not admit yet, such as a sync identity
    /// without its cursor or a deleted rule without its deletion stamp.
    UnsupportedState,
    /// Any other refusal of the mount's validation.
    Other,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Refused(Refusal),
    /// A migration UUID of zeros, a zero or empty-account digest, or schema
    /// version zero.
    InvalidRequest,
    /// Core files exist that no control database explains. Nothing changed.
    RecoveryRequired,
    /// A manifest or chunk that is not a valid export of format 1, or that
    /// disagrees with its manifest. Nothing changed.
    InvalidExport(Invalid),
    /// A staged file of the export is missing, changed or not a file.
    StagingCorrupt,
    /// The target's SQLite file could not be written (M6-3). The journal
    /// stays at `Building`; the next build removes the file and starts again.
    Target,
    /// The target does not hold the export as the import's contract says
    /// (M6-5): each mismatch by entity, property and count. The attempt stays
    /// `Building`; nothing was written.
    Unverified(Vec<phi_core::legacy_verify::Mismatch>),
    /// The target would not pass the mount's domain validation (M6-5). The
    /// attempt stays `Building`; nothing was written.
    NotMountable(MountRefusal),
    InvalidPath,
    Control(control::Error),
    Io(io::ErrorKind),
    #[cfg(test)]
    Halted,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "migration error: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<control::Error> for Error {
    fn from(error: control::Error) -> Self {
        Self::Control(error)
    }
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}
impl From<activation::Error> for Error {
    fn from(error: activation::Error) -> Self {
        match error {
            activation::Error::InvalidPath => Self::InvalidPath,
            activation::Error::Io(kind) => Self::Io(kind),
            activation::Error::Control(error) => Self::Control(error),
            _ => Self::RecoveryRequired,
        }
    }
}

/// Interruption points of a begin. Production passes `None`.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Step {
    /// Control was created, the attempt not yet recorded.
    Control,
    /// The attempt was recorded; the answer is lost.
    Journal,
    /// An abort recorded the abandonment; its staged export is not removed.
    Abandoned,
    /// The manifest is staged; the attempt is not sealed.
    Manifest,
    /// The attempt is sealed; the answer is lost.
    Sealed,
    /// A chunk is written under its temporary name, not yet renamed.
    ChunkWritten,
    /// The last chunk is staged; the completion is not recorded.
    ChunkStaged,
    /// The journal records `Building` and the target UUID; no target file.
    BuildJournal,
    /// The target file has its schema and header; no row is written.
    TargetFile,
    /// The rows are committed; the target is not accepted, so not complete.
    TargetRows,
    /// The target is complete and flushed; the answer is lost.
    TargetBuilt,
    /// An abort recorded the abandonment; its target is not removed.
    AbandonedTarget,
    /// An activation renamed the verified target to the data path.
    ActivationRenamed,
    /// An activation scanned the renamed target; control is unchanged.
    ActivationScanned,
    /// The activation committed; the retention is not done.
    Activated,
    /// The staged chunks are removed; `Retained` is not recorded.
    ExportRetained,
}
#[cfg(test)]
pub(crate) fn interruption() -> Error {
    Error::Halted
}
/// Unreachable in production: no caller passes an interruption point.
#[cfg(not(test))]
pub(crate) fn interruption() -> Error {
    Error::RecoveryRequired
}

/// Begin attempt `migration` of the account whose control directory `lock`
/// holds, for `source`. `data_path` is the account's data file inside that
/// directory; without control, a file there (or its build file or a sidecar)
/// is unexplained and refused, as the empty activation refuses it.
///
/// A begin repeated with the same UUID and source answers the current
/// status; with another source it is `SourceMismatch`. The UUID of an
/// abandoned attempt is `Stale`. While another attempt is not abandoned a
/// begin is `AttemptInProgress`.
pub fn begin(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    source: Source,
) -> Result<Status, Error> {
    run_begin(lock, identity, data_path, migration, source, None)
}

fn run_begin(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    source: Source,
    halt: Option<Step>,
) -> Result<Status, Error> {
    let halted = |step: Step| -> Result<(), Error> {
        if halt == Some(step) {
            return Err(interruption());
        }
        Ok(())
    };
    if migration == [0; 16]
        || source.digest == [0; 32]
        || source.digest == control::empty_source_digest()
        || source.schema_version == 0
    {
        return Err(Error::InvalidRequest);
    }
    let directory = lock.directory().to_owned();
    let building = activation::target_paths(&directory, data_path)?;
    let mut control = if control_missing(&directory)? {
        if activation::exists(data_path)?
            || activation::exists(&building)?
            || activation::any_sidecar(data_path)?
            || activation::any_sidecar(&building)?
        {
            return Err(Error::RecoveryRequired);
        }
        ControlStore::bootstrap_legacy(lock, identity, source.digest, 0).map_err(|error| {
            match error {
                control::Error::AlreadyExists => Error::RecoveryRequired,
                error => error.into(),
            }
        })?
    } else {
        ControlStore::open(lock, identity)?
    };
    halted(Step::Control)?;
    if matches!(control.state()?.authority, Authority::Core { .. }) {
        return Err(Error::Refused(Refusal::AlreadyCore));
    }
    if control.source_digest()? == control::empty_source_digest() {
        return Err(Error::Refused(Refusal::EmptyAccount));
    }
    let attempts = control.attempts()?;
    if let Some(known) = attempts.iter().find(|a| a.migration == migration) {
        if known.source != source {
            return Err(Error::Refused(Refusal::SourceMismatch));
        }
        if known.abandoned {
            return Err(Error::Refused(Refusal::Stale));
        }
        return read_status(&control, &directory, Some(data_path));
    }
    if attempts.iter().any(|a| !a.abandoned) {
        return Err(Error::Refused(Refusal::AttemptInProgress));
    }
    control.begin_attempt(migration, &source)?;
    halted(Step::Journal)?;
    read_status(&control, &directory, Some(data_path))
}

/// The account's migration status. It writes nothing and creates no file.
/// `data_path` is the account's data file, beside which a build writes its
/// target (M6-3).
pub fn status(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
) -> Result<Status, Error> {
    if control_missing(lock.directory())? {
        return Ok(Status {
            authority: None,
            legacy_source: false,
            attempt: None,
            export: None,
            build: None,
        });
    }
    let directory = lock.directory().to_owned();
    read_status(
        &ControlStore::open(lock, identity)?,
        &directory,
        Some(data_path),
    )
}

/// Abandon attempt `migration` before activation. It enters
/// `MigrationBlocked(cancelled)` (or stays blocked as refused, now
/// abandoned), and then its staged export (M6-2) and its target file beside
/// `data_path` with any sidecar (M6-3) are removed; authority, the source
/// digest, the clock, the generations and the checkpoint stay as they were,
/// and no legacy file or data file is touched. An abort repeated for the same
/// attempt removes what is left and answers the status. An unknown UUID is
/// `Stale`.
pub fn abort(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
) -> Result<Status, Error> {
    run_abort(lock, identity, data_path, migration, None)
}

pub(crate) fn run_abort(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    halt: Option<Step>,
) -> Result<Status, Error> {
    let directory = lock.directory().to_owned();
    let building = activation::target_paths(&directory, data_path)?;
    if control_missing(&directory)? {
        return Err(Error::Refused(Refusal::Stale));
    }
    let mut control = ControlStore::open(lock, identity)?;
    if matches!(control.state()?.authority, Authority::Core { .. }) {
        return Err(Error::Refused(Refusal::AlreadyCore));
    }
    let attempts = control.attempts()?;
    let Some(known) = attempts.iter().find(|a| a.migration == migration) else {
        return Err(Error::Refused(Refusal::Stale));
    };
    if !known.abandoned {
        control.abandon_attempt(migration)?;
    }
    if halt == Some(Step::Abandoned) {
        return Err(interruption());
    }
    crate::migration_export::remove(&directory, migration)?;
    if halt == Some(Step::AbandonedTarget) {
        return Err(interruption());
    }
    // The target is the core's own artifact of this attempt.
    if known.target_uuid.is_some() {
        crate::migration_import::remove_target(&directory, &building)?;
        // An activation interrupted after its rename left the verified target
        // at the data path while control is still `Legacy`: it is this
        // attempt's file (its header names the attempt and the target).
        if crate::migration_import::complete(data_path, control.identity(), known)? {
            crate::migration_import::remove_target(&directory, data_path)?;
        }
    }
    read_status(&control, &directory, Some(data_path))
}

/// The status that a mount reports with `MigrationRequired`: present when
/// control is `Legacy` and records a legacy source. `directory` is the
/// account's control directory and `data_path` its data file.
pub fn legacy_status(
    control: &ControlStore<'_>,
    directory: &Path,
    data_path: &Path,
) -> Result<Option<Status>, Error> {
    let status = read_status(control, directory, Some(data_path))?;
    Ok((status.authority == Some(AuthorityKind::Legacy) && status.legacy_source).then_some(status))
}

/// The status. With `data_path`, a building attempt's target is inspected
/// (read only); the export's steps answer only at `Sealed`, so they pass
/// none.
pub(crate) fn read_status(
    control: &ControlStore<'_>,
    directory: &Path,
    data_path: Option<&Path>,
) -> Result<Status, Error> {
    let authority = match control.state()?.authority {
        Authority::Legacy => AuthorityKind::Legacy,
        Authority::Core { .. } => AuthorityKind::Core,
    };
    let attempt = control.attempts()?.pop();
    let export = match &attempt {
        // Windows seals the immutable backup digest directly in control.
        Some(attempt)
            if attempt.stage == Stage::Sealed
                && !attempt.abandoned
                && attempt.source.kind == SourceKind::Mac =>
        {
            Some(crate::migration_export::progress(
                directory,
                attempt.migration,
            )?)
        }
        _ => None,
    };
    let build = match (&attempt, data_path) {
        (Some(attempt), Some(data_path))
            if attempt.stage == Stage::Building && !attempt.abandoned =>
        {
            let target = attempt.target_uuid.ok_or(Error::RecoveryRequired)?;
            let building = activation::target_paths(directory, data_path)?;
            Some(BuildProgress {
                target,
                complete: crate::migration_import::complete(
                    &building,
                    control.identity(),
                    attempt,
                )?,
            })
        }
        _ => None,
    };
    Ok(Status {
        authority: Some(authority),
        legacy_source: control.source_digest()? != control::empty_source_digest(),
        attempt,
        export,
        build,
    })
}

pub(crate) fn control_missing(directory: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(directory.join("control.sqlite")) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// Every attempt in order; empty when the journal's table does not exist.
pub(crate) fn read_attempts(db: &Connection) -> Result<Vec<Attempt>, control::Error> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='migration_journal')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    let mut query = db.prepare(
        "SELECT migration_uuid,ordinal,source_digest,source_kind,source_schema,stage,prior_stage,blocked_reason,abandoned,export_digest,target_uuid,verification_digest FROM migration_journal ORDER BY ordinal",
    )?;
    let mut rows = query.query([])?;
    let mut attempts = Vec::new();
    while let Some(row) = rows.next()? {
        let invalid = |_| control::Error::InvalidControl;
        let source_schema: i64 = row.get(4)?;
        attempts.push(Attempt {
            migration: row.get::<_, Vec<u8>>(0)?.try_into().map_err(invalid)?,
            ordinal: row.get(1)?,
            source: Source {
                digest: row.get::<_, Vec<u8>>(2)?.try_into().map_err(invalid)?,
                kind: SourceKind::from_code(row.get(3)?)?,
                schema_version: u32::try_from(source_schema)
                    .map_err(|_| control::Error::InvalidControl)?,
            },
            stage: Stage::from_code(row.get(5)?)?,
            prior_stage: row
                .get::<_, Option<i64>>(6)?
                .map(Stage::from_code)
                .transpose()?,
            blocked: match row.get::<_, Option<i64>>(7)? {
                None => None,
                Some(1) => Some(BlockedReason::Cancelled),
                Some(2) => Some(BlockedReason::Refused),
                Some(_) => return Err(control::Error::InvalidControl),
            },
            abandoned: row.get::<_, i64>(8)? == 1,
            export_digest: row
                .get::<_, Option<Vec<u8>>>(9)?
                .map(|digest| digest.try_into().map_err(invalid))
                .transpose()?,
            target_uuid: row
                .get::<_, Option<Vec<u8>>>(10)?
                .map(|uuid| uuid.try_into().map_err(invalid))
                .transpose()?,
            verification_digest: row
                .get::<_, Option<Vec<u8>>>(11)?
                .map(|digest| digest.try_into().map_err(invalid))
                .transpose()?,
            refusals: Vec::new(),
            refusal_detail: Vec::new(),
            dispositions: Vec::new(),
            shown: None,
        });
    }
    let mut query = db.prepare(
        "SELECT migration_uuid,class,count FROM migration_refusals ORDER BY migration_uuid,class",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let migration: Vec<u8> = row.get(0)?;
        let attempt = attempts
            .iter_mut()
            .find(|a| a.migration[..] == migration[..])
            .ok_or(control::Error::InvalidControl)?;
        let count =
            u64::try_from(row.get::<_, i64>(2)?).map_err(|_| control::Error::InvalidControl)?;
        attempt.refusals.push((refusal_class(row.get(1)?)?, count));
    }
    for attempt in &mut attempts {
        attempt.refusals.sort();
    }
    Ok(attempts)
}

fn stage_code(stage: Stage) -> i64 {
    match stage {
        Stage::Quiescing => 1,
        Stage::Sealed => 2,
        Stage::Building => 3,
        Stage::Verified => 4,
        Stage::Blocked => 5,
        Stage::CoreActive => 6,
        Stage::Retained => 7,
    }
}

/// The journal's own rules beyond its table checks: an attempt has an export
/// digest exactly when it reached `Sealed` and a target exactly when it
/// reached `Building`, refusal counts exactly when it was blocked as refused,
/// at most one attempt is not abandoned, and it is the latest.
pub(crate) fn validate_journal(db: &Connection) -> Result<(), control::Error> {
    let attempts = read_attempts(db)?;
    for attempt in &attempts {
        let reached = stage_code(attempt.prior_stage.unwrap_or(attempt.stage));
        if attempt.export_digest.is_some() != (reached != 1)
            || attempt.target_uuid.is_some() != (reached >= 3)
            || attempt.verification_digest.is_some() != (reached == 4 || reached >= 6)
            || attempt.refusals.is_empty() != (attempt.blocked != Some(BlockedReason::Refused))
        {
            return Err(control::Error::InvalidControl);
        }
    }
    let current: Vec<_> = attempts.iter().filter(|a| !a.abandoned).collect();
    match current.as_slice() {
        [] => Ok(()),
        [only] if Some(only.ordinal) == attempts.last().map(|a| a.ordinal) => Ok(()),
        _ => Err(control::Error::InvalidControl),
    }
}
