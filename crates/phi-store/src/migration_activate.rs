//! Verification and activation of an import's target (M6-5).
//!
//! **Verification** (`Building` → `Verified`). The complete build file is
//! opened read only and compared with the staged export by the independent
//! verifier (`phi_core::legacy_verify`, which never calls the planner); then
//! the mount's own domain validation (`data::validate_domain`) runs on it. A
//! mismatch or a target that would not mount writes nothing: the attempt
//! stays `Building`, the answer names the mismatches (entity, property,
//! count) or the class of the mount's refusal, and the host may abort. A
//! target that passes is scanned, and one control transaction records
//! `Verified` with the scan's logical digest. Choice of the implementer: a
//! failed verification is not a blocked state, because it names a fault of
//! the core's build or a state that a later slice supplies (M6-4), not of the
//! legacy source; the journal keeps no mismatch list.
//!
//! **Activation** (`Verified` → `CoreActive` → `Retained`). Durable order and
//! its crash windows:
//! 1. The build file is renamed to the account's data path and the directory
//!    flushed. A crash after it leaves the target at the data path under
//!    `Legacy` authority: no mount opens it (the mount answers
//!    `MigrationRequired`), a repeated activation recognizes it by its header
//!    (this account, attempt, target and export digest) and goes on, and an
//!    abort removes it. Legacy stays authoritative.
//! 2. The data file is scanned; its digest must be the verification digest
//!    and its store UUID the attempt's target. Nothing is written.
//! 3. One control transaction: authority `Core` with the target, the first
//!    checkpoint (the scan), and the attempt `CoreActive`. This commit is the
//!    sole point of activation; before it, legacy is authoritative, after it
//!    the core is, and nothing else decides it.
//! 4. Retention: the staged export keeps its manifest and loses its chunks
//!    (evidence against space, the implementer's choice: the manifest names
//!    every chunk by digest and the journal keeps the source, export, target
//!    and verification digests), then one control transaction records
//!    `Retained`. A crash between 3 and 4 leaves `CoreActive`; the account
//!    mounts, and a repeated activation finishes the retention.
//!
//! The legacy source's files are the host's: nothing here reads or changes
//! them. The first mount marks the prepared header active, as for the empty
//! activation (`activation.rs`), which this module leaves unchanged.
#[cfg(test)]
#[path = "migration_activate_tests.rs"]
pub(crate) mod tests;
use crate::{
    activation,
    control::{Authority, ControlStore, Identity},
    data,
    locking::AccountLock,
    migration::{
        Attempt, Error, MountRefusal, Refusal, Stage, Status, Step, interruption, read_status,
    },
    migration_export, migration_import, migration_shown, schema, snapshot, verification,
};
use phi_core::legacy_export::Decoder;
use phi_core::legacy_normalize::SyncKept;
use phi_core::legacy_shown;
use phi_core::legacy_verify::{self, Cell, Dump, Row};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use std::{fs, path::Path};

/// Verify the complete build of attempt `migration`, sealed with
/// `export_digest`, against its staged export. At `Verified` the same call
/// answers the status.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    export_digest: [u8; 32],
    decoder: &dyn Decoder,
    scan: &snapshot::Control,
) -> Result<Status, Error> {
    let directory = lock.directory().to_owned();
    let building = activation::target_paths(&directory, data_path)?;
    let mut control = migration_export::open(lock, identity)?;
    let attempt = migration_export::current(&control, migration)?;
    if attempt.export_digest != Some(export_digest) {
        return Err(Error::Refused(Refusal::ExportMismatch));
    }
    match attempt.stage {
        Stage::Verified => return read_status(&control, &directory, Some(data_path)),
        Stage::Building => {}
        _ => return Err(Error::Refused(Refusal::WrongStage)),
    }
    let target = attempt.target_uuid.ok_or(Error::RecoveryRequired)?;
    if !migration_import::complete(&building, identity, &attempt)? {
        return Err(Error::Refused(Refusal::BuildIncomplete));
    }
    let (manifest, sealed) = migration_export::staged_records(&directory, &attempt, decoder)?;
    // The build planned the normalized copy of the sealed export (import as
    // shown); the verification checks the target against the same copy.
    let normalized = |kept| {
        phi_core::legacy_normalize::normalize_keeping(
            &manifest,
            &sealed,
            Some(identity.storage()),
            kept,
        )
        .records
    };
    let mut records = normalized(SyncKept::All);
    let security = control.state()?.security_generation;
    {
        let db = read_only(&building)?;
        let dump = dump(&db)?;
        let mismatches = legacy_verify::verify(&records, &dump, migration, export_digest);
        if !mismatches.is_empty() {
            // The build may have left sync state out that does not mount: the
            // target is then exactly the copy of one of its later steps.
            let step = phi_core::legacy_sync::read(&records)
                .is_ok_and(|s| s.any())
                .then(|| {
                    SyncKept::ALL[1..].iter().map(|k| normalized(*k)).find(|r| {
                        legacy_verify::verify(r, &dump, migration, export_digest).is_empty()
                    })
                })
                .flatten();
            match step {
                Some(step) => records = step,
                None => return Err(Error::Unverified(mismatches)),
            }
        }
        data::validate_domain(&db, security).map_err(|error| {
            Error::NotMountable(match error {
                data::Error::InvalidData => MountRefusal::InvalidData,
                data::Error::UnsupportedState => MountRefusal::UnsupportedState,
                _ => MountRefusal::Other,
            })
        })?;
    }
    // M6-4a: every visible item publishable by the Store's own projections.
    // A family whose legacy sync state the export carries waits for M6-4;
    // any other unpublishable item is a verification failure.
    // M6-4: a store with legacy sync state is imported with it; the Spaces
    // that the legacy client knew as deleted, hidden or purged are never
    // published by the import (ruling P4) and are not counted.
    let withheld = phi_core::legacy_verify::withheld_spaces(&records);
    let counts =
        data::import_gate::unpublishable(&building, &withheld).map_err(|_| Error::Target)?;
    if counts.iter().any(|c| *c > 0) {
        return Err(Error::Unverified(
            data::import_gate::FAMILIES
                .iter()
                .zip(counts)
                .filter(|(_, count)| *count > 0)
                .map(|(family, count)| phi_core::legacy_verify::Mismatch {
                    entity: (*family).to_owned(),
                    property: "publishable".to_owned(),
                    count,
                })
                .collect(),
        ));
    }
    let observed = verification::scan(&building, scan, |_| {}).map_err(|_| Error::Target)?;
    if observed.store_uuid() != target {
        return Err(Error::RecoveryRequired);
    }
    let shown = shown_differences(&building, &sealed);
    control.verify_build(migration, target, &observed.digest())?;
    let mut status = read_status(&control, &directory, Some(data_path))?;
    if let Some(attempt) = status.attempt.as_mut()
        && attempt.migration == migration
    {
        attempt.shown = shown.map(Box::new);
    }
    Ok(status)
}

/// How what the target `building` shows differs from what the legacy client
/// showed of the sealed export, by counts (`docs/import-as-shown.md`). It is a
/// report and never blocks: a comparison that fails, or that panics on an
/// export which no test foresaw, is no comparison.
pub(crate) fn shown_differences(
    building: &Path,
    sealed: &[phi_core::legacy_export::Record],
) -> Option<legacy_shown::compare::Differences> {
    std::panic::catch_unwind(|| {
        let db = read_only(building).ok()?;
        let new = migration_shown::of_target(&db).ok()?;
        let old = legacy_shown::export::from_export(sealed);
        Some(legacy_shown::compare(&old, &new))
    })
    .ok()
    .flatten()
}

/// Activate the verified target of attempt `migration`, whose verification
/// digest is `verification_digest`, and retain the import's evidence. An
/// activation repeated after the commit finishes the retention and answers
/// the status.
pub fn activate(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    verification_digest: [u8; 32],
    scan: &snapshot::Control,
) -> Result<Status, Error> {
    run_activate(
        lock,
        identity,
        data_path,
        migration,
        verification_digest,
        scan,
        None,
    )
}

pub(crate) fn run_activate(
    lock: &mut AccountLock,
    identity: &Identity,
    data_path: &Path,
    migration: [u8; 16],
    verification_digest: [u8; 32],
    scan: &snapshot::Control,
    halt: Option<Step>,
) -> Result<Status, Error> {
    let halted = |step: Step| -> Result<(), Error> {
        if halt == Some(step) {
            return Err(interruption());
        }
        Ok(())
    };
    let directory = lock.directory().to_owned();
    let building = activation::target_paths(&directory, data_path)?;
    let mut control = migration_export::open(lock, identity)?;
    if let Authority::Core { store_uuid, .. } = control.state()?.authority {
        // Activated: finish the retention of this attempt, or refuse.
        let attempt = control
            .attempts()?
            .into_iter()
            .find(|a| a.migration == migration)
            .filter(|a| a.target_uuid == Some(store_uuid))
            .filter(|a| a.verification_digest == Some(verification_digest))
            .filter(|a| matches!(a.stage, Stage::CoreActive | Stage::Retained))
            .ok_or(Error::Refused(Refusal::AlreadyCore))?;
        retain(&mut control, &directory, &attempt, &halted)?;
        return read_status(&control, &directory, Some(data_path));
    }
    let attempt = migration_export::current(&control, migration)?;
    if attempt.stage != Stage::Verified {
        return Err(Error::Refused(Refusal::WrongStage));
    }
    if attempt.verification_digest != Some(verification_digest) {
        return Err(Error::Refused(Refusal::VerificationMismatch));
    }
    let target = attempt.target_uuid.ok_or(Error::RecoveryRequired)?;
    // 1. The verified target moves to the data path, unless an interrupted
    // activation moved it already.
    if !activation::exists(data_path)? {
        if activation::any_sidecar(data_path)?
            || activation::any_sidecar(&building)?
            || !migration_import::complete(&building, identity, &attempt)?
        {
            return Err(Error::RecoveryRequired);
        }
        fs::rename(&building, data_path)?;
        crate::durability::sync_directory(&directory)?;
    } else if activation::exists(&building)?
        || !migration_import::complete(data_path, identity, &attempt)?
    {
        return Err(Error::RecoveryRequired);
    }
    halted(Step::ActivationRenamed)?;
    // 2. It is the verified target, unchanged.
    let observed = verification::scan(data_path, scan, |_| {}).map_err(|_| Error::Target)?;
    if observed.store_uuid() != target || observed.digest() != verification_digest {
        return Err(Error::RecoveryRequired);
    }
    halted(Step::ActivationScanned)?;
    // 3. The sole point of activation.
    control.activate_import(migration, &observed)?;
    halted(Step::Activated)?;
    let attempt = control
        .attempts()?
        .into_iter()
        .find(|a| a.migration == migration)
        .ok_or(Error::RecoveryRequired)?;
    // 4. Retention.
    retain(&mut control, &directory, &attempt, &halted)?;
    read_status(&control, &directory, Some(data_path))
}

fn retain(
    control: &mut ControlStore<'_>,
    directory: &Path,
    attempt: &Attempt,
    halted: &dyn Fn(Step) -> Result<(), Error>,
) -> Result<(), Error> {
    if attempt.stage == Stage::Retained {
        return Ok(());
    }
    migration_export::retain(directory, attempt.migration)?;
    halted(Step::ExportRetained)?;
    control.retain_import(attempt.migration)?;
    Ok(())
}

pub(crate) fn read_only(path: &Path) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )
    .map_err(|_| Error::Target)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")
        .map_err(|_| Error::Target)?;
    Ok(db)
}

/// Every row of every data table, as stored.
pub(crate) fn dump(db: &Connection) -> Result<Dump, Error> {
    let mut dump = Dump::new();
    for table in schema::data_tables() {
        // Table names are trusted registry constants, never caller input.
        let mut query = db
            .prepare(&format!("SELECT * FROM {}", table.name))
            .map_err(|_| Error::Target)?;
        let columns: Vec<String> = query
            .column_names()
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        let mut rows = query.query([]).map_err(|_| Error::Target)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Error::Target)? {
            let mut cells = Row::new();
            for (index, column) in columns.iter().enumerate() {
                let cell = match row.get_ref(index).map_err(|_| Error::Target)? {
                    ValueRef::Null => Cell::Null,
                    ValueRef::Integer(v) => Cell::Integer(v),
                    ValueRef::Real(v) => Cell::Real(v.to_bits()),
                    ValueRef::Text(v) => {
                        Cell::Text(String::from_utf8(v.to_vec()).map_err(|_| Error::Target)?)
                    }
                    ValueRef::Blob(v) => Cell::Blob(v.to_vec()),
                };
                cells.insert(column.clone(), cell);
            }
            out.push(cells);
        }
        dump.insert(table.name.clone(), out);
    }
    Ok(dump)
}
