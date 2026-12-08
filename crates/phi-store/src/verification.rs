//! Complete logical scans with coherent headers, not runtime writer admission.
use crate::{
    schema,
    snapshot::{self, Control, Error, Progress},
};
use phi_core::{numeric::RawNumber, rank::StoredRank, timestamp::LocalTimestamp};
use rusqlite::{Transaction, types::ValueRef};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataState {
    Prepared,
    Active,
    Abandoned,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreSnapshot {
    backend_identity: String,
    account_storage_id: String,
    store_uuid: [u8; 16],
    activation_sequence: i64,
    storage_commit_sequence: i64,
    view_revision: i64,
    state: DataState,
    hash_format: u32,
    digest: [u8; 32],
    encoded_bytes: u64,
}
impl StoreSnapshot {
    pub fn backend_identity(&self) -> &str {
        &self.backend_identity
    }
    pub fn account_storage_id(&self) -> &str {
        &self.account_storage_id
    }
    pub fn store_uuid(&self) -> [u8; 16] {
        self.store_uuid
    }
    pub fn activation_sequence(&self) -> i64 {
        self.activation_sequence
    }
    pub fn storage_commit_sequence(&self) -> i64 {
        self.storage_commit_sequence
    }
    pub fn view_revision(&self) -> i64 {
        self.view_revision
    }
    pub fn state(&self) -> DataState {
        self.state
    }
    pub fn hash_format(&self) -> u32 {
        self.hash_format
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }
}

/// A persisted lower bound. Comparison alone never admits a writer: authority,
/// account lock, clock reseeding and complete domain validation are still required.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub backend_identity: String,
    pub account_storage_id: String,
    pub store_uuid: [u8; 16],
    pub activation_sequence: i64,
    pub storage_commit_sequence: i64,
    pub hash_format: u32,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Comparison {
    Equal,
    DataAhead,
    SequenceRollback,
    ContentMismatch,
    DifferentAccount,
    DifferentStore,
    DifferentActivation,
    UnsupportedHashFormat,
    InvalidCheckpoint,
    Abandoned,
}

impl Checkpoint {
    pub fn from_snapshot(snapshot: &StoreSnapshot) -> Self {
        Self {
            backend_identity: snapshot.backend_identity.clone(),
            account_storage_id: snapshot.account_storage_id.clone(),
            store_uuid: snapshot.store_uuid,
            activation_sequence: snapshot.activation_sequence,
            storage_commit_sequence: snapshot.storage_commit_sequence,
            hash_format: snapshot.hash_format,
            digest: snapshot.digest,
        }
    }
    pub fn compare(&self, snapshot: &StoreSnapshot) -> Comparison {
        if self.hash_format != 1 || snapshot.hash_format != 1 {
            return Comparison::UnsupportedHashFormat;
        }
        if self.activation_sequence < 0
            || self.storage_commit_sequence < 0
            || self.backend_identity.is_empty()
            || self.account_storage_id.is_empty()
        {
            return Comparison::InvalidCheckpoint;
        }
        if self.backend_identity != snapshot.backend_identity
            || self.account_storage_id != snapshot.account_storage_id
        {
            return Comparison::DifferentAccount;
        }
        if self.store_uuid != snapshot.store_uuid {
            return Comparison::DifferentStore;
        }
        if self.activation_sequence != snapshot.activation_sequence {
            return Comparison::DifferentActivation;
        }
        if snapshot.state == DataState::Abandoned {
            return Comparison::Abandoned;
        }
        match snapshot
            .storage_commit_sequence
            .cmp(&self.storage_commit_sequence)
        {
            std::cmp::Ordering::Less => Comparison::SequenceRollback,
            std::cmp::Ordering::Greater => Comparison::DataAhead,
            std::cmp::Ordering::Equal if snapshot.digest == self.digest => Comparison::Equal,
            std::cmp::Ordering::Equal => Comparison::ContentMismatch,
        }
    }
}

fn invalid(table: u32, column: Option<u32>) -> Error {
    Error::InvalidRecord { table, column }
}

/// Scan a sealed copy or a fenced store off the UI thread. Validate full DDL,
/// SQLite integrity, scalar encodings and schema history, and extract the header
/// from exactly the snapshot being hashed. This does not persist a checkpoint,
/// prove domain invariants, reserve clocks or check authority. The account owner
/// must keep its fence until recording the returned tuple in control state.
pub fn scan(
    path: &Path,
    control: &Control,
    progress: impl FnMut(Progress),
) -> Result<StoreSnapshot, Error> {
    scan_as(path, &Layout::current()?, control, progress)
}

/// The schema that a scan checks a data file against: this build's, or the
/// one older version that the mount migrates in place (`migration_v13`).
pub(crate) struct Layout {
    pub(crate) manifest: snapshot::Manifest,
    pub(crate) version: u32,
    pub(crate) definition_digest: [u8; 32],
    pub(crate) verify: fn(&Transaction<'_>) -> Result<(), schema::Error>,
}
impl Layout {
    fn current() -> Result<Self, Error> {
        Ok(Self {
            manifest: schema::data_manifest()?,
            version: schema::DATA_VERSION,
            definition_digest: schema::definition_digest(),
            verify: |tx| schema::verify_data(tx),
        })
    }
}

/// [`scan`] against a given layout.
pub(crate) fn scan_as(
    path: &Path,
    layout: &Layout,
    control: &Control,
    progress: impl FnMut(Progress),
) -> Result<StoreSnapshot, Error> {
    let (digest, mut snapshot) = snapshot::scan_observed(
        path,
        &layout.manifest,
        control,
        progress,
        |tx| {
            (layout.verify)(tx).map_err(|error| match error {
                schema::Error::Sqlite(error) => Error::from(error),
                _ => Error::SchemaMismatch {
                    table: None,
                    column: None,
                },
            })?;
            let mut integrity = tx.prepare("PRAGMA quick_check")?;
            let mut rows = integrity.query([])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                control.check()?;
                if row.get::<_, String>(0)? != "ok" {
                    return Err(Error::InvalidDatabase {
                        extended_code: rusqlite::ffi::SQLITE_CORRUPT,
                    });
                }
                count += 1;
            }
            if count != 1 {
                return Err(Error::InvalidDatabase {
                    extended_code: rusqlite::ffi::SQLITE_CORRUPT,
                });
            }
            let count: i64 = tx.query_row("SELECT count(*) FROM store_meta", [], |r| r.get(0))?;
            if count != 1 {
                return Err(invalid(1, None));
            }
            let mut query=tx.prepare("SELECT store_uuid,backend_identity,account_storage_id,view_revision,storage_commit_sequence,activation_sequence,state,hash_format FROM store_meta WHERE singleton=1")?;
            let mut rows = query.query([])?;
            let row = rows.next()?.ok_or_else(|| invalid(1, None))?;
            // Inspect storage class and UTF-8 before typed getters can collapse
            // an invalid header into an unclassified SQLite read error.
            for (index, column) in [(1, 3), (2, 4)] {
                match row.get_ref(index)? {
                    ValueRef::Text(bytes) => {
                        std::str::from_utf8(bytes)
                            .map_err(|_| Error::InvalidText { table: 1, column })?;
                    }
                    _ => return Err(invalid(1, Some(column))),
                }
            }
            let id: Vec<u8> = row.get(0)?;
            let state = match row.get::<_, i64>(6)? {
                0 => DataState::Prepared,
                1 => DataState::Active,
                2 => DataState::Abandoned,
                _ => return Err(invalid(1, Some(13))),
            };
            let header = StoreSnapshot {
                store_uuid: id.try_into().map_err(|_| invalid(1, Some(2)))?,
                backend_identity: row.get(1)?,
                account_storage_id: row.get(2)?,
                view_revision: row.get(3)?,
                storage_commit_sequence: row.get(4)?,
                activation_sequence: row.get(5)?,
                state,
                hash_format: row.get(7)?,
                digest: [0; 32],
                encoded_bytes: 0,
            };
            if header.backend_identity.is_empty() || header.account_storage_id.is_empty() {
                return Err(invalid(1, None));
            }
            let mut history = tx
                .prepare("SELECT version,definition_digest,applied_sequence FROM schema_history")?;
            let mut history_rows = history.query([])?;
            let history_row = history_rows.next()?.ok_or_else(|| invalid(2, None))?;
            if history_row.get::<_, i64>(0)? != i64::from(layout.version)
                || history_row.get::<_, Vec<u8>>(1)? != layout.definition_digest
                || history_row.get::<_, i64>(2)? > header.storage_commit_sequence
                || history_rows.next()?.is_some()
            {
                return Err(invalid(2, None));
            }
            validate_scalars(tx, control)?;
            Ok(header)
        },
    )?;
    snapshot.digest = digest.sha256;
    snapshot.encoded_bytes = digest.byte_count;
    Ok(snapshot)
}

fn validate_scalars(tx: &Transaction<'_>, control: &Control) -> Result<(), Error> {
    let mut statement = tx.prepare(
        "SELECT pin_projection_seed FROM tab_rows WHERE pin_projection_seed IS NOT NULL",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        control.check()?;
        let bytes: Vec<u8> = row.get(0)?;
        phi_core::pin_identity::Seed::decode(&bytes).map_err(|_| invalid(6, Some(36)))?;
    }
    for (table, id, columns) in [
        ("profiles", 4, &[("sync_uuid", 4)][..]),
        ("tab_rows", 6, &[("pin_lineage", 23), ("sync_uuid", 25)][..]),
        (
            "url_rules",
            9,
            &[("sync_uuid", 9), ("merge_partner_uuid", 17)][..],
        ),
        ("data_settings", 10, &[("default_space_uuid", 6)][..]),
        ("profile_mappings", 13, &[("global_uuid", 2)][..]),
        ("space_mappings", 14, &[("global_uuid", 3)][..]),
        (
            "entity_cursors",
            15,
            &[
                ("owner_uuid", 13),
                ("pending_owner_uuid", 14),
                ("pending_partner_lineage", 15),
                ("held_global_profile", 22),
            ][..],
        ),
        ("pin_repair_candidates", 18, &[("proposed_lineage", 6)][..]),
    ] {
        let names = columns
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(",");
        let mut statement = tx.prepare(&format!("SELECT {names} FROM {table}"))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            control.check()?;
            for (index, (_, column)) in columns.iter().enumerate() {
                match row.get_ref(index)? {
                    ValueRef::Null => {}
                    ValueRef::Blob(bytes) => {
                        phi_core::ids::AccountName::from_utf8(bytes)
                            .map_err(|_| invalid(id, Some(*column)))?;
                    }
                    _ => return Err(invalid(id, Some(*column))),
                }
            }
        }
    }
    // Other cursor kinds have separate singleton/tuple encodings. Never parse
    // a concatenated legacy tag as an internal identity tuple.
    let mut statement = tx.prepare("SELECT identity FROM entity_cursors WHERE kind=4")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        control.check()?;
        let bytes: Vec<u8> = row.get(0)?;
        phi_core::pin_identity::Key::decode(&bytes).map_err(|_| invalid(15, Some(2)))?;
    }
    let mut statement = tx.prepare("SELECT identity FROM entity_cursors WHERE kind IN (3,5)")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        control.check()?;
        match row.get_ref(0)? {
            ValueRef::Blob(bytes) => {
                phi_core::ids::AccountName::from_utf8(bytes).map_err(|_| invalid(15, Some(2)))?;
            }
            _ => return Err(invalid(15, Some(2))),
        }
    }
    let mut statement =
        tx.prepare("SELECT content_intent FROM tab_rows WHERE content_intent IS NOT NULL")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        control.check()?;
        match row.get_ref(0)? {
            ValueRef::Blob(bytes) => {
                phi_core::local_intent::Intents::decode(bytes).map_err(|_| invalid(6, Some(35)))?;
            }
            _ => return Err(invalid(6, Some(35))),
        }
    }
    for (table, id, kind) in [
        (
            "profile_local_state",
            33,
            phi_core::metadata_intent::Kind::Profile,
        ),
        (
            "space_local_state",
            34,
            phi_core::metadata_intent::Kind::Space,
        ),
    ] {
        let mut statement = tx.prepare(&format!("SELECT intent,projection_seed FROM {table}"))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            control.check()?;
            let intent = match row.get_ref(0)? {
                ValueRef::Null => None,
                ValueRef::Blob(bytes) => Some(
                    phi_core::metadata_intent::Intents::decode(bytes)
                        .map_err(|_| invalid(id, Some(2)))?,
                ),
                _ => return Err(invalid(id, Some(2))),
            };
            if intent.is_some_and(|v| v.kind() != kind) {
                return Err(invalid(id, Some(2)));
            }
            let seed = match row.get_ref(1)? {
                ValueRef::Null => None,
                ValueRef::Blob(bytes) => Some(
                    phi_core::metadata_intent::Seed::decode(bytes)
                        .map_err(|_| invalid(id, Some(3)))?,
                ),
                _ => return Err(invalid(id, Some(3))),
            };
            if seed.is_some_and(|v| v.kind() != kind) {
                return Err(invalid(id, Some(3)));
            }
        }
    }
    for (table, id, column) in [("tab_rows", 6, 31), ("url_rules", 9, 18)] {
        let mut statement =
            tx.prepare(&format!("SELECT rank FROM {table} WHERE rank IS NOT NULL"))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            control.check()?;
            match row.get_ref(0)? {
                ValueRef::Blob(bytes) => {
                    StoredRank::decode(bytes).map_err(|_| invalid(id, Some(column)))?;
                }
                _ => return Err(invalid(id, Some(column))),
            }
        }
    }
    // Fixed reviewed columns, never caller-supplied identifiers.
    for (table, id, columns) in [
        ("profiles", 4, &[("created_at", 5)][..]),
        ("spaces", 5, &[("created_at", 8), ("updated_at", 9)][..]),
        (
            "tab_rows",
            6,
            &[
                ("created_at", 8),
                ("updated_at", 9),
                ("last_seen", 22),
                ("content_edited_at", 26),
                ("location_edited_at", 27),
            ][..],
        ),
        (
            "url_rules",
            9,
            &[
                ("created_at", 8),
                ("content_edited_at", 10),
                ("target_edited_at", 11),
                ("deleted_at", 14),
            ][..],
        ),
    ] {
        let names = columns
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(",");
        let mut statement = tx.prepare(&format!("SELECT {names} FROM {table}"))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            control.check()?;
            for (index, (_, column)) in columns.iter().enumerate() {
                match row.get_ref(index)? {
                    ValueRef::Null => {}
                    ValueRef::Blob(bytes) => {
                        LocalTimestamp::decode(bytes).map_err(|_| invalid(id, Some(*column)))?;
                    }
                    _ => return Err(invalid(id, Some(*column))),
                }
            }
        }
    }
    let mut statement =
        tx.prepare("SELECT raw_number FROM space_preferences WHERE raw_number IS NOT NULL")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        control.check()?;
        match row.get_ref(0)? {
            ValueRef::Blob(bytes) => {
                RawNumber::decode(bytes).map_err(|_| invalid(12, Some(4)))?;
            }
            _ => return Err(invalid(12, Some(4))),
        }
    }
    Ok(())
}
