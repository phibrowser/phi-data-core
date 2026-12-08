//! The in-place migration of a version-12 data file to version 13
//! (`docs/data-schema.md`, "In-place migrations"). It is the first migration
//! of its kind: every older version is still refused at mount.
//!
//! Version 13 appends one column to `profiles`, `scope` (0 an ordinary
//! Profile, 1 a device-only Profile), and steps the version CHECK of
//! `store_meta`. A version-12 row is an ordinary Profile, so the migration
//! writes `scope=0` into every row.
//!
//! The mount runs it under the account lock, before its first scan, when the
//! control's core authority names data schema 12. It has two halves in two
//! files, and each half is one transaction:
//!
//! 1. The data file, when it is still at version 12. It is first scanned
//!    against the exact version-12 layout and admitted as the mount admits a
//!    file (identity, store UUID, activation and the checkpoint, equal or
//!    behind). One transaction then rewrites the two tables' DDL to their
//!    version-13 text, writes `scope=0` into every Profile row, steps the
//!    header's versions and its storage commit sequence, replaces the one
//!    `schema_history` row and the user version, and checks the result
//!    against a fresh version-13 schema before it commits.
//! 2. The control: its data schema steps from 12 to 13.
//!
//! Then the migrated file is scanned again and its checkpoint saved, so that
//! the mount that follows admits it as any other version-13 file.
//!
//! An interruption anywhere leaves a state that the next mount finishes: the
//! data transaction either committed or did not, a data file already at 13
//! under a control at 12 only takes the control step, and the checkpoint save
//! is repeated. No other combination is admitted.
use super::*;
use crate::schema;

/// The version that this build migrates from.
pub(crate) const FROM: u32 = 12;

/// The definition digest of version 12 (`compatibility/store/core-schema-v12.sql`).
const FROM_DIGEST: [u8; 32] = [
    0x25, 0x17, 0x96, 0xe1, 0x79, 0x12, 0x99, 0x6f, 0x79, 0x43, 0x44, 0xa3, 0x1a, 0x57, 0xd5, 0xc1,
    0x2e, 0x4b, 0x65, 0x91, 0xcd, 0x9d, 0x98, 0xaa, 0x6c, 0x54, 0x70, 0x2e, 0x11, 0x1a, 0xa3, 0xbf,
];

/// The two tables whose DDL differs in version 12, exactly as version 12
/// wrote it (`compatibility/store/core-schema-v12.sql`).
pub(crate) const FROM_PROFILES: &str = "CREATE TABLE profiles(local_id TEXT NOT NULL, guid TEXT NOT NULL, display_name TEXT, sync_uuid BLOB, created_at BLOB, availability INTEGER NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(local_id), CHECK(sync_uuid IS NULL OR length(sync_uuid)>0), CHECK(availability IN (0,1,2)), CHECK(revision>=0)) STRICT, WITHOUT ROWID";
pub(crate) const FROM_STORE_META: &str = "CREATE TABLE store_meta(singleton INTEGER NOT NULL, store_uuid BLOB NOT NULL, backend_identity TEXT NOT NULL, account_storage_id TEXT NOT NULL, schema_version INTEGER NOT NULL, minimum_reader INTEGER NOT NULL, migration_uuid BLOB, view_revision INTEGER NOT NULL, storage_commit_sequence INTEGER NOT NULL, imported_manifest_digest BLOB, hash_format INTEGER NOT NULL, activation_sequence INTEGER NOT NULL, state INTEGER NOT NULL, PRIMARY KEY(singleton), CHECK(singleton=1), CHECK(length(store_uuid)=16), CHECK(schema_version=12 AND minimum_reader=12), CHECK(migration_uuid IS NULL OR length(migration_uuid)=16), CHECK(view_revision>=0 AND storage_commit_sequence>=0 AND activation_sequence>=0), CHECK(imported_manifest_digest IS NULL OR length(imported_manifest_digest)=32), CHECK(hash_format=1), CHECK(state IN (0,1,2))) STRICT, WITHOUT ROWID";

fn from_tables() -> [(&'static str, &'static str); 2] {
    [("profiles", FROM_PROFILES), ("store_meta", FROM_STORE_META)]
}

/// The exact version-12 layout: this build's tables without `profiles.scope`,
/// and the version-12 DDL of the two tables.
pub(crate) fn from_layout() -> Result<verification::Layout, snapshot::Error> {
    let tables = schema::data_tables()
        .into_iter()
        .map(|mut table| {
            if table.name == "profiles" {
                table.columns.retain(|column| column.name != "scope");
            }
            table
        })
        .collect();
    Ok(verification::Layout {
        manifest: snapshot::Manifest::new(FROM, tables)?,
        version: FROM,
        definition_digest: FROM_DIGEST,
        verify: |tx| schema::verify_layout(tx, FROM, &from_tables()),
    })
}

/// Stops at a test's interruption point.
fn point(_point: usize) -> Result<(), Error> {
    #[cfg(test)]
    if interruption::at(_point) {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

/// The data file's user version, read without writing.
fn file_version(path: &Path) -> Result<i64, Error> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )
    .map_err(|e| verification_error(e.into()))?;
    db.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| verification_error(e.into()))
}

/// Whether a scan is the file that the control authorizes, as the mount
/// admits a file.
fn admitted(
    control: &ControlStore<'_>,
    observed: &verification::StoreSnapshot,
    schema_version: u32,
) -> Result<bool, Error> {
    Ok(control.state()?.authority
        == (Authority::Core {
            store_uuid: observed.store_uuid(),
            schema: schema_version,
            activation_sequence: observed.activation_sequence(),
        })
        && observed.backend_identity() == control.identity().backend()
        && observed.account_storage_id() == control.identity().storage()
        && observed.state() != DataState::Abandoned
        && control.checkpoint()?.is_some_and(|checkpoint| {
            matches!(
                checkpoint.compare(observed),
                Comparison::Equal | Comparison::DataAhead
            )
        }))
}

/// Migrates the mount's data file when the control names version 12; does
/// nothing otherwise. See the module.
pub(super) fn migrate(
    control: &mut ControlStore<'_>,
    path: &Path,
    verification_control: &snapshot::Control,
) -> Result<(), Error> {
    if !matches!(
        control.state()?.authority,
        Authority::Core { schema: FROM, .. }
    ) {
        return Ok(());
    }
    match file_version(path)? {
        12 => {
            let observed = verification::scan_as(
                path,
                &from_layout().map_err(verification_error)?,
                verification_control,
                |_| {},
            )
            .map_err(verification_error)?;
            if !admitted(control, &observed, FROM)? {
                return Err(Error::RecoveryRequired);
            }
            verification_control.check().map_err(verification_error)?;
            rewrite(path, &observed)?;
        }
        13 => {}
        _ => return Err(Error::RecoveryRequired),
    }
    point(10)?;
    control.step_data_schema(FROM, schema::DATA_VERSION)?;
    point(11)?;
    let observed =
        verification::scan(path, verification_control, |_| {}).map_err(verification_error)?;
    if !admitted(control, &observed, schema::DATA_VERSION)? {
        return Err(Error::RecoveryRequired);
    }
    control.save_checkpoint(&observed)?;
    Ok(())
}

/// The data half: one transaction. See the module.
fn rewrite(path: &Path, observed: &verification::StoreSnapshot) -> Result<(), Error> {
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    control::configure_writer(&db)?;
    // The bundled SQLite does not refuse a write of the schema table unless
    // defensive mode is on; it is turned off for this connection only.
    db.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    // The file is re-read inside the write: the scanned header, the exact
    // version-12 schema and its one history row.
    if header(&tx)? != (observed.view_revision(), observed.storage_commit_sequence()) {
        return Err(Error::RecoveryRequired);
    }
    schema::verify_layout(&tx, FROM, &from_tables()).map_err(|_| Error::RecoveryRequired)?;
    let profiles = schema::table_ddl("profiles").ok_or(Error::InvalidData)?;
    let store_meta = schema::table_ddl("store_meta").ok_or(Error::InvalidData)?;
    point(0)?;
    tx.execute_batch("PRAGMA writable_schema=ON;")?;
    point(1)?;
    for (name, from, to) in [
        ("profiles", FROM_PROFILES, profiles.as_str()),
        ("store_meta", FROM_STORE_META, store_meta.as_str()),
    ] {
        if tx.execute(
            "UPDATE sqlite_schema SET sql=? WHERE type='table' AND name=? AND sql=?",
            params![to, name, from],
        )? != 1
        {
            return Err(Error::RecoveryRequired);
        }
        point(if name == "profiles" { 2 } else { 3 })?;
    }
    let cookie: i64 = tx.pragma_query_value(None, "schema_version", |r| r.get(0))?;
    tx.pragma_update(
        None,
        "schema_version",
        cookie.checked_add(1).ok_or(Error::Exhausted)?,
    )?;
    point(4)?;
    tx.execute_batch("PRAGMA writable_schema=RESET;")?;
    point(5)?;
    tx.execute("UPDATE profiles SET scope=0", [])?;
    point(6)?;
    let sequence = observed
        .storage_commit_sequence()
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    if tx.execute(
        "UPDATE store_meta SET schema_version=?,minimum_reader=?,storage_commit_sequence=? WHERE singleton=1 AND schema_version=? AND minimum_reader=?",
        params![schema::DATA_VERSION, schema::DATA_VERSION, sequence, FROM, FROM],
    )? != 1
    {
        return Err(Error::RecoveryRequired);
    }
    point(7)?;
    if tx.execute(
        "DELETE FROM schema_history WHERE version=? AND definition_digest=?",
        params![FROM, &FROM_DIGEST[..]],
    )? != 1
    {
        return Err(Error::RecoveryRequired);
    }
    tx.execute(
        "INSERT INTO schema_history VALUES(?,?,?)",
        params![
            schema::DATA_VERSION,
            &schema::definition_digest()[..],
            sequence
        ],
    )?;
    point(8)?;
    tx.pragma_update(None, "user_version", schema::DATA_VERSION)?;
    point(9)?;
    // The result is this build's schema, and the rewritten rows hold.
    schema::verify_data(&tx).map_err(|_| Error::RecoveryRequired)?;
    let integrity: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity != "ok" {
        return Err(Error::RecoveryRequired);
    }
    tx.commit()?;
    Ok(())
}

/// Where a test interrupts the migration (`data_migration_v13_tests.rs`).
#[cfg(test)]
pub(crate) mod interruption {
    use std::cell::RefCell;
    /// Called at every point; a `true` answer stops the migration there, as a
    /// process that ends would.
    pub(crate) type Hook = Box<dyn FnMut(usize) -> bool>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }
    pub(crate) fn set(hook: Option<Hook>) {
        HOOK.with(|h| *h.borrow_mut() = hook);
    }
    pub(super) fn at(point: usize) -> bool {
        HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|hook| hook(point)))
    }
}
