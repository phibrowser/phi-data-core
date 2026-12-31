//! The build of an import's target (M6-3): `Sealed` to `Building`.
//!
//! From a completely staged export of a sealed attempt, the build plans the
//! target ([`phi_core::legacy_import::plan`]) and either refuses the export or
//! writes a fresh data store beside the account's data file, under the
//! reserved name `<data>.building` that no mount opens. Authority stays
//! `Legacy`; verification and activation are later slices (M6-5).
//!
//! Durable order:
//!
//! 1. A refused plan: one control transaction blocks the attempt as refused
//!    with the count of each class (`MigrationBlocked`, prior stage `Sealed`).
//!    No target file is created.
//! 2. Otherwise one control transaction records `Building` and the target's
//!    UUID, before the file exists.
//! 3. The build file: created, flushed, then the schema, and one transaction
//!    with the header (`prepared`, the migration UUID, no manifest digest) and
//!    the schema history.
//! 4. One transaction with every row, whose last write sets
//!    `store_meta.imported_manifest_digest` to the export digest. The file is
//!    closed. It is not a complete build yet.
//! 5. The check that the store mounts with its sync state (below). A target
//!    that passes is accepted: its `storage_commit_sequence` is raised to
//!    the rows' commit, which marks a complete build. The file closed and
//!    flushed, and its directory flushed.
//!
//! A build repeated at `Building` takes the recorded target UUID, not the
//! caller's. A build file whose header names this account, the recorded target,
//! the attempt's migration UUID and export digest, and which passes SQLite's
//! integrity check, is complete and answers the status; anything else at that
//! name (and any sidecar) is removed and built again from the staged export,
//! which is read and checked again every time. The planner is deterministic,
//! so every build of one export writes the same rows.
//!
//! Sync state that the target would not mount with is left out and the target
//! written again, in the fixed order of `SyncKept`; the recorded build and its
//! target UUID stay. A target is complete only once it is accepted, so a crash
//! in between leaves an incomplete build: the status says so, no host verifies
//! it, and the next build starts again.
//!
//! The target holds no logical stamp, rank, cursor, mapping, setting
//! register, receipt, journal or host effect: the sync state is M6-4. A target
//! with a bookmark's or rule's sync identity, or a deleted rule, is therefore
//! not mountable until M6-4 adds its cursor and deletion stamp
//! (`docs/migration-design.md`, the import's build).
use crate::{
    activation,
    control::Identity,
    data,
    locking::AccountLock,
    migration::{
        Attempt, Error, Refusal, Stage, Status, Step, control_missing, interruption, read_status,
    },
    migration_export, schema,
    values::{
        ContentIntentValue, MetadataIntentValue, MetadataSeedValue, RankValue, RawNumberValue,
        TimestampValue,
    },
};
use phi_core::legacy_export::Decoder;
use phi_core::legacy_import::{self, BUILD_REVISION, Plan, PreferenceValue};
use phi_core::legacy_normalize::{SyncKept, normalize_keeping};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::{
    fs::{self, OpenOptions},
    path::Path,
};

#[cfg(test)]
#[path = "migration_import_tests.rs"]
pub(crate) mod tests;

/// The target's header before its rows: the empty activation's prepared
/// header with the migration UUID.
const HEADER_SEQUENCE: i64 = activation::INITIAL_SEQUENCE;
/// The rows' commit: the second data commit, at the build revision.
const ROWS_SEQUENCE: i64 = HEADER_SEQUENCE + 1;

/// Build the target of attempt `migration`, sealed with `export_digest`,
/// beside the account's data file `data_path`. `target` is fresh caller
/// entropy, used only when this call records the build.
///
/// At `Sealed` the staged export must be complete (`ExportIncomplete`
/// otherwise). A refused export blocks the attempt and answers the status
/// with the refusal counts and, in this answer only, their detail (ABI 1.69);
/// no target is written. At `Building` the build
/// resumes. Any other stage is `WrongStage`; another export digest is
/// `ExportMismatch`; an abandoned or unknown attempt is `Stale`.
pub fn build(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    export_digest: [u8; 32],
    target: [u8; 16],
    decoder: &dyn Decoder,
) -> Result<Status, Error> {
    run_build(
        lock,
        identity,
        data_path,
        migration,
        export_digest,
        target,
        decoder,
        None,
    )
}

#[cfg(test)]
thread_local! {
    /// Tests of the planner's refusal behind the normalization (the
    /// backstop): the build plans the sealed export as it is.
    pub(crate) static RAW_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_build(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    export_digest: [u8; 32],
    target: [u8; 16],
    decoder: &dyn Decoder,
    halt: Option<Step>,
) -> Result<Status, Error> {
    if target == [0; 16] {
        return Err(Error::InvalidRequest);
    }
    let directory = lock.directory().to_owned();
    let building = activation::target_paths(&directory, data_path)?;
    if control_missing(&directory)? {
        return Err(Error::Refused(Refusal::Stale));
    }
    let mut control = migration_export::open(lock, identity)?;
    let attempt = migration_export::current(&control, migration)?;
    if !matches!(attempt.stage, Stage::Sealed | Stage::Building) {
        return Err(Error::Refused(Refusal::WrongStage));
    }
    if attempt.export_digest != Some(export_digest) {
        return Err(Error::Refused(Refusal::ExportMismatch));
    }
    // Before activation nothing may be at the data file's final name.
    if activation::exists(data_path)? || activation::any_sidecar(data_path)? {
        return Err(Error::RecoveryRequired);
    }
    let target = match attempt.stage {
        Stage::Building => {
            let target = attempt.target_uuid.ok_or(Error::RecoveryRequired)?;
            if complete(&building, identity, &attempt)? {
                return read_status(&control, &directory, Some(data_path));
            }
            target
        }
        _ => {
            if !migration_export::progress(&directory, migration)?.complete {
                return Err(Error::Refused(Refusal::ExportIncomplete));
            }
            target
        }
    };
    let (sealed_manifest, sealed) =
        migration_export::staged_records(&directory, &attempt, decoder)?;
    // Import as shown: the build plans the normalized copy of the sealed
    // export, which stays unchanged (`phi_core::legacy_normalize`). Sync state
    // that the target would not mount with is left out step by step, so that
    // it never costs the user the rows (`SyncKept`).
    let synced = |records: &[phi_core::legacy_export::Record]| {
        phi_core::legacy_sync::read(records).is_ok_and(|s| s.any())
    };
    let mut recorded = attempt.stage == Stage::Building;
    let mut now = 0;
    let mut dispositions = Vec::new();
    for kept in SyncKept::ALL {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut normalized =
            normalize_keeping(&sealed_manifest, &sealed, Some(identity.storage()), kept);
        #[cfg(test)]
        if RAW_BUILD.with(std::cell::Cell::get) {
            normalized.manifest = sealed_manifest.clone();
            normalized.records = sealed.clone();
            normalized.dispositions.clear();
        }
        let (manifest, records) = (&normalized.manifest, &normalized.records);
        // The declared stamp `t` of ruling R6 (M6-4): the core clock, drawn
        // once for this build and raised above every stamp the control has
        // seen. Only an export with legacy sync state has fields that take it.
        let carries = synced(records);
        if carries && now == 0 {
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            now = control.reserve(wall, 0)?;
        }
        let context = legacy_import::Context {
            now: if carries { now } else { 0 },
            account: Some(identity.storage()),
        };
        let plan = match legacy_import::plan_at(manifest, records, context) {
            Ok(plan) => plan,
            Err(_) if kept != SyncKept::All => continue,
            // A recorded build was planned from these checked bytes before.
            Err(_) if recorded => return Err(Error::StagingCorrupt),
            Err(refusals) => {
                let counts: Vec<(i64, i64)> = refusals
                    .classes
                    .iter()
                    .map(|(class, count)| (class.code(), i64::try_from(*count).unwrap_or(i64::MAX)))
                    .collect();
                control.refuse_build(migration, &export_digest, &counts)?;
                // The journal keeps the class counts; the detail (ABI 1.69) is
                // answered once, with the status of this build, and not stored.
                let mut status = read_status(&control, &directory, Some(data_path))?;
                if let Some(attempt) = status.attempt.as_mut()
                    && attempt.migration == migration
                {
                    attempt.refusal_detail = refusals.detail;
                    attempt.dispositions = normalized.dispositions;
                }
                return Ok(status);
            }
        };
        // The legacy HLC maximum of a proven account raises the high water.
        if let Some(high) = plan.settings.high_water {
            control.observe(high)?;
        }
        if !recorded {
            control.start_build(migration, &export_digest, target)?;
            recorded = true;
            if halt == Some(Step::BuildJournal) {
                return Err(interruption());
            }
        }
        remove_target(&directory, &building)?;
        let security = control.state()?.security_generation;
        let last = !carries || kept == SyncKept::Nothing;
        let written = write(
            &building,
            identity,
            target,
            migration,
            &export_digest,
            &plan,
            security,
            halt,
        )?;
        if !written {
            if last {
                return Err(Error::Target);
            }
            continue;
        }
        if !last && sync_refused(&building, records, security)? {
            continue;
        }
        accept(&directory, &building)?;
        let attempt = migration_export::current(&control, migration)?;
        if !complete(&building, identity, &attempt)? {
            return Err(Error::RecoveryRequired);
        }
        dispositions = normalized.dispositions;
        break;
    }
    if halt == Some(Step::TargetBuilt) {
        return Err(interruption());
    }
    let mut status = read_status(&control, &directory, Some(data_path))?;
    if let Some(attempt) = status.attempt.as_mut()
        && attempt.migration == migration
    {
        attempt.dispositions = dispositions;
    }
    Ok(status)
}

/// Whether the mount, or the publication of a visible item, would refuse the
/// complete target `building` of `records` for the values that it holds. A
/// check that could not run is no refusal: the verification names its error.
pub(crate) fn sync_refused(
    building: &Path,
    records: &[phi_core::legacy_export::Record],
    security: i64,
) -> Result<bool, Error> {
    let refused = |error: &data::Error| {
        matches!(
            error,
            data::Error::InvalidData | data::Error::UnsupportedState
        )
    };
    let db = crate::migration_activate::read_only(building)?;
    if let Err(error) = data::validate_domain(&db, security) {
        return Ok(refused(&error));
    }
    drop(db);
    let withheld = phi_core::legacy_verify::withheld_spaces(records);
    Ok(
        match data::import_gate::unpublishable(building, &withheld) {
            Ok(counts) => counts.iter().any(|c| *c > 0),
            Err(error) => refused(&error),
        },
    )
}

/// Whether the build file `building` holds the complete target of `attempt`
/// for this account. Read only; a file that is not a store is incomplete.
pub(crate) fn complete(
    building: &Path,
    identity: &Identity,
    attempt: &Attempt,
) -> Result<bool, Error> {
    let (Some(target), Some(digest)) = (attempt.target_uuid, attempt.export_digest) else {
        return Ok(false);
    };
    if !activation::exists(building)? || activation::any_sidecar(building)? {
        return Ok(false);
    }
    let Ok(db) = Connection::open_with_flags(
        building,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    ) else {
        return Ok(false);
    };
    let checked = (|| -> rusqlite::Result<bool> {
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        if db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? != "ok"
            || schema::verify_data(&db).is_err()
        {
            return Ok(false);
        }
        type Header = (
            Vec<u8>,
            String,
            String,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            i64,
            i64,
            i64,
        );
        let header: Option<Header> = db
            .query_row(
                "SELECT store_uuid,backend_identity,account_storage_id,migration_uuid,imported_manifest_digest,state,activation_sequence,storage_commit_sequence FROM store_meta WHERE singleton=1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;
        Ok(header.is_some_and(|h| {
            h.0 == target
                && h.1 == identity.backend()
                && h.2 == identity.storage()
                && h.3.as_deref() == Some(&attempt.migration[..])
                && h.4.as_deref() == Some(&digest[..])
                && h.5 == 0
                && h.6 == activation::INITIAL_SEQUENCE
                && h.7 == ROWS_SEQUENCE
        }))
    })();
    Ok(checked.unwrap_or(false))
}

/// Removes the build file `building` and its sidecars, if any, and flushes
/// the directory.
pub(crate) fn remove_target(directory: &Path, building: &Path) -> Result<(), Error> {
    let mut removed = false;
    for path in activation::SIDECARS
        .iter()
        .map(|suffix| activation::sidecar(building, suffix))
        .chain([building.to_owned()])
    {
        if activation::exists(&path)? {
            fs::remove_file(&path)?;
            removed = true;
        }
    }
    if removed {
        crate::durability::sync_directory(directory)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write(
    building: &Path,
    identity: &Identity,
    target: [u8; 16],
    migration: [u8; 16],
    export_digest: &[u8; 32],
    plan: &Plan,
    security: i64,
    halt: Option<Step>,
) -> Result<bool, Error> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(building)?;
    file.sync_all()?;
    drop(file);
    let mut db = writable(building)?;
    schema::create_data(&mut db).map_err(|e| match e {
        schema::Error::Sqlite(e)
            if matches!(
                e.sqlite_error_code(),
                Some(
                    rusqlite::ErrorCode::DiskFull
                        | rusqlite::ErrorCode::SystemIoFailure
                        | rusqlite::ErrorCode::CannotOpen
                )
            ) =>
        {
            sqlite(e)
        }
        _ => Error::RecoveryRequired,
    })?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite)?;
    tx.execute(
        "INSERT INTO store_meta VALUES(1,?,?,?,?,?,?,0,?,NULL,1,?,0)",
        params![
            &target[..],
            identity.backend(),
            identity.storage(),
            schema::DATA_VERSION,
            schema::DATA_VERSION,
            &migration[..],
            HEADER_SEQUENCE,
            activation::INITIAL_SEQUENCE
        ],
    )
    .map_err(sqlite)?;
    tx.execute(
        "INSERT INTO schema_history VALUES(?,?,0)",
        params![schema::DATA_VERSION, &schema::definition_digest()[..]],
    )
    .map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    if halt == Some(Step::TargetFile) {
        return Err(interruption());
    }
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite)?;
    if let Err(error) = rows(&tx, plan, export_digest, migration, security) {
        // A value that the schema or the Store's own writers refuse, and not
        // a file that could not be written.
        let value = matches!(&error, rusqlite::Error::UserFunctionError(_))
            || error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation);
        return if value { Ok(false) } else { Err(sqlite(error)) };
    }
    tx.execute(
        "UPDATE store_meta SET view_revision=?,imported_manifest_digest=? WHERE singleton=1",
        params![BUILD_REVISION, &export_digest[..]],
    )
    .map_err(sqlite)?;
    tx.commit().map_err(sqlite)?;
    if halt == Some(Step::TargetRows) {
        return Err(interruption());
    }
    db.close().map_err(|(_, error)| sqlite(error))?;
    if activation::any_sidecar(building)? {
        return Err(Error::RecoveryRequired);
    }
    Ok(true)
}

/// Marks the written target `building` as the complete build (see the
/// module), then flushes it and its directory.
pub(crate) fn accept(directory: &Path, building: &Path) -> Result<(), Error> {
    let db = writable(building)?;
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=? WHERE singleton=1",
        [ROWS_SEQUENCE],
    )
    .map_err(sqlite)?;
    db.close().map_err(|(_, error)| sqlite(error))?;
    if activation::any_sidecar(building)? {
        return Err(Error::RecoveryRequired);
    }
    // FlushFileBuffers on Windows requires a writable handle.
    // Do not truncate or create: only flush the verified, closed target.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(building)?
        .sync_all()?;
    crate::durability::sync_directory(directory)?;
    Ok(())
}

fn writable(building: &Path) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(
        building,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )
    .map_err(sqlite)?;
    // A rollback journal keeps the finished build in one file.
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
    )
    .map_err(sqlite)?;
    #[cfg(target_vendor = "apple")]
    db.execute_batch("PRAGMA fullfsync=ON;").map_err(sqlite)?;
    Ok(db)
}

fn sqlite(_: rusqlite::Error) -> Error {
    Error::Target
}

/// The registers of the legacy settings of a proven account (M6-4, ruling
/// R6; `legacy_import::settings_import`): the value with its stamp, the
/// stamped signature, not yet projected (applicability 0), and for an
/// explicit edit (adoption 3) the pending intent equal to the register.
pub(crate) fn write_settings(
    tx: &Connection,
    settings: &legacy_import::settings_import::SettingsPlan,
    revision: i64,
) -> rusqlite::Result<()> {
    use phi_core::wire::{Message, Scalar};
    for row in &settings.rows {
        let (kind, boolean, integer, text) = match &row.value.value {
            Some(Scalar::Bool(v)) => (1, Some(*v), None, None),
            Some(Scalar::Int(v)) => (2, None, Some(*v), None),
            Some(Scalar::String(v)) => (3, None, None, Some(v.as_str())),
            None => (0, None, None, None),
        };
        let pending = (row.adoption == 3).then(|| {
            let mut bytes = vec![1];
            bytes.extend(row.value.encode());
            bytes
        });
        tx.execute(
            "INSERT INTO setting_values(key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,pending_intent,held_remote,stand_in,revision) VALUES(?,?,?,?,?,?,?,0,?,?,NULL,NULL,?)",
            params![
                row.key,
                kind,
                boolean,
                integer,
                text,
                row.value.updated_at_ms,
                phi_core::merge::value_signature(&row.value),
                row.adoption,
                pending,
                revision
            ],
        )?;
    }
    Ok(())
}

/// The enrollment of a store with legacy sync state (M6-4). The active form:
/// the imported enrollment (lifecycle kind 41, ruling R1) staged with the
/// migration's UUID at epoch 1, `sync_state` armed for a full replay from a
/// nil marker with the legacy birthday (or none) and the legacy inbound
/// acceptance version, and six undrained `kind_sync_state` rows with the
/// legacy flags of having held records. Form A: the evidence row that marks
/// the store (ruling P1) and, for the first device whose recovery code was
/// not confirmed, the inactive imported enrollment (state 5).
pub(crate) fn write_enrollment(
    tx: &Transaction<'_>,
    plan: &Plan,
    migration: [u8; 16],
    export_digest: &[u8; 32],
    security: i64,
) -> rusqlite::Result<()> {
    use crate::data::registration::imported::{self, ImportedEnrollment};
    use legacy_import::sync::Form;
    let Some(sync) = &plan.sync else {
        return Ok(());
    };
    let user = |e: crate::data::Error| rusqlite::Error::UserFunctionError(Box::new(e));
    let of = |e: &legacy_import::sync::Enrollment| ImportedEnrollment {
        device_key_id: e.device_key_id.clone(),
        replay_token: e.replay_token,
        legacy_record: e.legacy_record.clone(),
        migration,
        export_digest: *export_digest,
    };
    match &sync.form {
        Form::Active {
            enrollment,
            birthday,
            acceptance,
            had_records,
        } => {
            let token = imported::stage_imported(tx, migration, 1, security, &of(enrollment))
                .map_err(user)?;
            tx.execute(
                "INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,?,0,1,?,1,0,1,0,0,NULL,?)",
                params![birthday, token, acceptance],
            )?;
            for (index, had) in had_records.iter().enumerate() {
                tx.execute(
                    "INSERT INTO kind_sync_state(kind,enabled,replay_required,marker_moved_while_gated,last_enrollment_token,last_drained_birthday,had_records,replayed_for_empty,cursor_loss) VALUES(?,1,1,0,NULL,NULL,?,0,0)",
                    params![index as i64 + 1, had],
                )?;
            }
        }
        Form::NotActive {
            registered,
            reasons,
        } => {
            tx.execute(
                "INSERT INTO legacy_extensions(source,record_id,field,source_schema,value_kind,presence,raw_value) VALUES(?,?,?,?,?,1,?)",
                params![
                    crate::data::cleanup::FORM_A_SOURCE,
                    &b""[..],
                    crate::data::cleanup::FORM_A_FIELD,
                    plan.source_schema,
                    legacy_import::value_kind::TEXT,
                    reasons.as_bytes()
                ],
            )?;
            if let Some(enrollment) = registered {
                imported::stage_inactive(tx, migration, security, &of(enrollment)).map_err(user)?;
            }
        }
    }
    Ok(())
}

/// The legacy sync state's rows (M6-4): the carried cursors with their
/// exact legacy baselines (Mac 1, Windows 2) and the mappings, adopted (provenance
/// 1). Every value comes from the plan. The enrollment, `sync_state` and
/// `kind_sync_state` of the active form are written with them.
pub(crate) fn write_sync(
    tx: &Connection,
    sync: &legacy_import::sync::SyncPlan,
    provenance: i64,
    revision: i64,
) -> rusqlite::Result<()> {
    use legacy_import::sync::MAPPING_ADOPTED;
    for c in &sync.cursors {
        tx.execute(
            "INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,local_claim,pending_inbound,pending_outbound,owner_uuid,pending_owner_uuid,pending_partner_lineage,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,deleted_at_ms,held_global_profile,held_local_profile,hidden,refused,purged,baseline_local_name,converged_local_name,defer_count,first_deferred_at_ms,purged_at_ms,deleted_before_publish) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,?9,NULL,?10,?11,NULL,?12,0,?13,?14,?15,?16,?17,NULL,NULL,0,0,0,?18,?19,?20,?21,NULL,?22)",
            params![
                c.kind,
                c.identity,
                c.server_id,
                c.server_version,
                c.server_payload,
                c.reconciled_payload,
                c.server_payload.as_ref().map(|_| provenance),
                c.reconciled_payload.as_ref().map(|_| provenance),
                c.local_claim,
                c.pending_outbound,
                c.owner_uuid.as_deref().map(str::as_bytes),
                c.pending_partner_lineage,
                c.pending_delete,
                c.delete_decided_at,
                c.delete_rejections,
                c.rekey_rejections,
                c.deleted_at_ms,
                c.baseline_local_name,
                c.converged_local_name,
                c.defer_count,
                c.first_deferred_at_ms,
                c.deleted_before_publish,
            ],
        )?;
    }
    // A carried pending deletion of a bookmark, folder or Pin takes the
    // record that the core's own local deletion leaves; a deleted rule's row
    // takes the cursor's decision stamp (M6-4).
    let user = |e: crate::data::Error| rusqlite::Error::UserFunctionError(Box::new(e));
    for c in &sync.cursors {
        if matches!(c.kind, 3 | 4) && c.pending_delete && c.local_claim.is_none() {
            let stamp = c
                .delete_decided_at
                .ok_or_else(|| user(crate::data::Error::InvalidData))?;
            crate::data::stage_imported_deletion(tx, c.kind, &c.identity, stamp, revision)
                .map_err(user)?;
        }
    }
    for (local, stamp) in &sync.deleted_rules {
        tx.execute(
            "UPDATE url_rules SET delete_decided_at=? WHERE local_id=? AND deleted_at IS NOT NULL",
            params![stamp, local],
        )?;
    }
    for (local, global) in &sync.profile_mappings {
        tx.execute(
            "INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,?,?)",
            params![local, global.as_bytes(), revision, MAPPING_ADOPTED],
        )?;
    }
    // A Profile that the legacy client had mapped is in the account: its
    // agents' mark is refused, as the store refuses a host's mark on a
    // mapped Profile (`docs/sync-design.md`, "Device-only Profiles"). The
    // plan never carries the mapping of a device-only Profile (import A3), so
    // this only guards the invariant.
    tx.execute(
        "UPDATE profiles SET scope=0 WHERE scope=1 AND local_id IN (SELECT local_id FROM profile_mappings)",
        [],
    )?;
    for (kind, local, global) in &sync.space_mappings {
        tx.execute(
            "INSERT INTO space_mappings(local_ref_kind,local_ref_id,global_uuid,mapping_revision,provenance) VALUES(?,?,?,?,?)",
            params![kind, local, global.as_bytes(), revision, MAPPING_ADOPTED],
        )?;
    }
    // The published items' state (ruling R6): what the core's landing of
    // the baseline leaves, and the carrier of a local change.
    let rank = |(value, stamp): &(String, i64)| {
        RankValue(phi_core::rank::StoredRank::from_wire(
            phi_core::wire::SettingValue::string(value.clone(), *stamp),
        ))
    };
    for (id, tab) in &sync.state.tabs {
        tx.execute(
            "UPDATE tab_rows SET content_stamp=?,location_stamp=?,rank=?,content_intent=? WHERE local_id=?",
            params![
                tab.content_stamp,
                tab.location_stamp,
                rank(&tab.rank),
                tab.intent.clone().map(ContentIntentValue),
                id
            ],
        )?;
    }
    for (id, rule) in &sync.state.rules {
        tx.execute(
            "UPDATE url_rules SET content_stamp=?,target_stamp=?,rank=?,pending_local_edit=? WHERE local_id=?",
            params![
                rule.content_stamp,
                rule.target_stamp,
                rule.rank.as_ref().map(rank),
                rule.pending_local_edit,
                id
            ],
        )?;
    }
    // After the rows, the mappings and every cursor: the projection of a
    // carried create whose answer is unknown names its parent's and Space's
    // identities.
    crate::data::stage_awaiting_bookmark_outbound(tx).map_err(user)?;
    Ok(())
}

/// The URL rules of a plan. A never-published rule (M6-4a) is written as the
/// core's own Store leaves a local create (`data_rules.rs`, the create and
/// the deletion before publication): its stamps, its rank at stamp 0 and the
/// kind-5 cursor that claims it; a deleted one has its decided stamp and a
/// cursor marked deleted before publication. Every value comes from the plan.
pub(crate) fn write_rules(
    tx: &Connection,
    rules: &[legacy_import::RuleRow],
    revision: i64,
) -> rusqlite::Result<()> {
    for rule in rules {
        let state = rule.unpublished.as_ref();
        let rank = state.and_then(|s| s.rank.clone()).map(|value| {
            RankValue(phi_core::rank::StoredRank::from_wire(
                phi_core::wire::SettingValue::string(value, 0),
            ))
        });
        tx.execute(
            "INSERT INTO url_rules(local_id,host,path_prefix,target_kind,space_id,ask,sort_order,created_at,sync_uuid,content_edited_at,target_edited_at,content_stamp,target_stamp,deleted_at,delete_decided_at,pending_local_edit,merge_partner_uuid,rank,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                rule.local_id,
                rule.host,
                rule.path_prefix,
                rule.target_kind,
                rule.space_id,
                rule.ask,
                rule.sort_order,
                TimestampValue(rule.created_at),
                text(&rule.sync_uuid),
                date(&rule.content_edited_at),
                date(&rule.target_edited_at),
                state.map(|s| s.content_stamp),
                state.map(|s| s.target_stamp),
                date(&rule.deleted_at),
                state.and_then(|s| s.deleted_ms),
                rule.pending_local_edit,
                text(&rule.merge_partner_uuid),
                rank,
                revision
            ],
        )?;
        if let (Some(state), Some(identity)) = (state, &rule.sync_uuid) {
            let deleted = state.deleted_ms.is_some();
            tx.execute(
                "INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,pending_tombstone,pending_delete,delete_decided_at,deleted_at_ms,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(5,?,0,1,?,0,0,?,?,0,0,0,0,0,0,?)",
                params![
                    identity.as_bytes(),
                    (!deleted).then_some(rule.local_id.as_str()),
                    state.deleted_ms,
                    state.deleted_ms,
                    deleted
                ],
            )?;
        }
    }
    Ok(())
}

/// The publication state of never-published items (M6-4a): what the core's
/// own create leaves on a bookmark, folder, root, Pin or Space
/// (`legacy_import::ImportState`). Every value comes from the plan.
pub(crate) fn write_state(
    tx: &Connection,
    state: &legacy_import::ImportState,
    revision: i64,
) -> rusqlite::Result<()> {
    for (id, tab) in &state.tabs {
        let rank = tab.rank.clone().map(|value| {
            RankValue(phi_core::rank::StoredRank::from_wire(
                phi_core::wire::SettingValue::string(value, 0),
            ))
        });
        tx.execute(
            "UPDATE tab_rows SET content_stamp=?,location_stamp=?,rank=?,content_intent=? WHERE local_id=?",
            params![
                tab.content_stamp,
                tab.location_stamp,
                rank,
                tab.intent.clone().map(ContentIntentValue),
                id
            ],
        )?;
    }
    for (id, space) in &state.spaces {
        let (intent, seed) = match space {
            legacy_import::SpaceState::Intent(intent) => {
                (Some(MetadataIntentValue(intent.clone())), None)
            }
            legacy_import::SpaceState::Seed(seed) => {
                (None, Some(MetadataSeedValue((**seed).clone())))
            }
        };
        tx.execute(
            "INSERT INTO space_local_state(local_id,intent,projection_seed,revision) VALUES(?,?,?,?)",
            params![id, intent, seed, revision],
        )?;
    }
    Ok(())
}

fn text(value: &Option<String>) -> Option<&[u8]> {
    value.as_deref().map(str::as_bytes)
}
fn date(value: &Option<phi_core::timestamp::LocalTimestamp>) -> Option<TimestampValue> {
    value.map(TimestampValue)
}

/// Every planned row, in the plan's order.
fn rows(
    tx: &Transaction<'_>,
    plan: &Plan,
    export_digest: &[u8; 32],
    migration: [u8; 16],
    security: i64,
) -> rusqlite::Result<()> {
    let r = BUILD_REVISION;
    for p in &plan.profiles {
        tx.execute(
            "INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,?,?,0,?,?)",
            params![p.local_id, p.guid, p.display_name, text(&p.sync_uuid), date(&p.created_at), r, i64::from(p.device_only)],
        )?;
    }
    for s in &plan.spaces {
        tx.execute(
            "INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,?,?,?,?,?,?,?,?,0,?)",
            params![
                s.local_id,
                s.profile_id,
                s.name,
                s.color_hex,
                s.icon_name,
                s.sort_order,
                s.display_order,
                TimestampValue(s.created_at),
                TimestampValue(s.updated_at),
                r
            ],
        )?;
    }
    let mut insert = tx.prepare(
        "INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,override_title,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,secondary_url,secondary_title,layout,split_partner,last_seen,pin_lineage,pin_dormant,sync_uuid,content_edited_at,location_edited_at,content_stamp,location_stamp,parent_id,rank,pin_owner_kind,pin_owner_id,revision,content_intent,pin_projection_seed,bookmark_adoption_manifest,split_anchor,split_slot,pane3_url,pane3_title,pane4_url,pane4_title) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,NULL,NULL,?28,NULL,?29,?30,?31,NULL,NULL,?32,?33,?34,?35,?36,?37,?38)",
    )?;
    for t in &plan.tabs {
        let (space_kind, space_id) = match &t.space {
            None => (None, None),
            Some(space) => {
                let (kind, id) = space.columns();
                (Some(kind), id)
            }
        };
        insert.execute(params![
            t.local_id,
            t.row_kind,
            t.source_type,
            t.title,
            t.url,
            t.override_title,
            t.local_index,
            TimestampValue(t.created_at),
            TimestampValue(t.updated_at),
            t.source,
            t.icon,
            t.is_opened,
            t.created_by_chromium,
            t.needs_metadata,
            t.profile_id,
            space_kind,
            space_id,
            t.secondary_url,
            t.secondary_title,
            t.layout,
            t.split_partner,
            date(&t.last_seen),
            text(&t.pin_lineage),
            t.pin_dormant,
            text(&t.sync_uuid),
            date(&t.content_edited_at),
            date(&t.location_edited_at),
            t.parent_id,
            t.pin_owner.as_ref().map(|o| o.0),
            t.pin_owner.as_ref().map(|o| o.1.as_str()),
            r,
            t.adoption_mark.then_some(&export_digest[..]),
            t.split.as_ref().map(|s| s.0.as_str()),
            t.split.as_ref().map(|s| s.1),
            t.pane3_url,
            t.pane3_title,
            t.pane4_url,
            t.pane4_title,
        ])?;
    }
    drop(insert);
    for a in &plan.assets {
        tx.execute(
            "INSERT INTO tab_assets(tab_id,pane,format,bytes,width,height) VALUES(?,?,?,?,?,?)",
            params![a.tab_id, a.pane, a.format, a.bytes, a.width, a.height],
        )?;
    }
    for root in &plan.roots {
        tx.execute(
            "INSERT INTO bookmark_roots(profile_id,space_ref_kind,space_ref_id,root_id) VALUES(?,?,?,?)",
            params![root.profile_id, root.space_ref_kind, root.space_ref_id, root.root_id],
        )?;
    }
    write_rules(tx, &plan.rules, r)?;
    write_state(tx, &plan.state, r)?;
    if let Some(sync) = &plan.sync {
        let provenance = match plan.source_kind {
            phi_core::legacy_export::SourceKind::Mac => legacy_import::sync::PROVENANCE_MAC,
            phi_core::legacy_export::SourceKind::Windows => legacy_import::sync::PROVENANCE_WINDOWS,
        };
        write_sync(tx, sync, provenance, r)?;
        write_enrollment(tx, plan, migration, export_digest, security)?;
        // A removal from the account that the legacy client owed: its
        // record reads the enrollment's epoch (import as shown, mapping 12).
        // It names the header's commit, which the validation before the
        // build's acceptance already holds.
        for (local, global) in &sync.removals {
            crate::data::stage_imported_removal(tx, local, global, r, HEADER_SEQUENCE, security)
                .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))?;
        }
    }
    write_settings(tx, &plan.settings, r)?;
    // The Pin scope state: actual and desired equal, generation 0, nothing
    // pending, no default-role mirror.
    tx.execute(
        "INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,default_space_uuid,pending_scope_operation) VALUES(1,?,?,0,?,NULL,NULL)",
        params![plan.pin_scope, plan.pin_scope, r],
    )?;
    for p in &plan.preferences {
        let (text_value, number) = match &p.value {
            PreferenceValue::Text(text) => (Some(text.as_str()), None),
            PreferenceValue::Number(number) => (None, Some(RawNumberValue(*number))),
        };
        tx.execute(
            "INSERT INTO space_preferences(space_id,key,text_value,raw_number) VALUES(?,?,?,?)",
            params![p.space_id, p.key, text_value, number],
        )?;
    }
    for e in &plan.extensions {
        tx.execute(
            "INSERT INTO legacy_extensions(source,record_id,field,source_schema,value_kind,presence,raw_value) VALUES(?,?,?,?,?,?,?)",
            params![
                e.source,
                e.record_id,
                e.field,
                plan.source_schema,
                e.value_kind,
                e.raw_value.is_some(),
                e.raw_value
            ],
        )?;
    }
    Ok(())
}
