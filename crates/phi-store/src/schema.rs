//! Authoritative common data schema definitions; creation is not activation.

use crate::{
    digest::ValueType,
    snapshot::{Column, Manifest, Table},
};
use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::fmt;

pub const DATA_VERSION: u32 = 13;
/// Schema version recorded in embedded row images (Pin evidence, repair
/// records and cursors, retained cursor rows, Profile cascade evidence). It
/// names the registered table/column layout those images describe, so it
/// changes only when the layout of an imaged table changes. Version 10 added
/// only an index and kept version 9 images; version 11 appends the `tab_rows`
/// columns 38–43 of the wider splits, so images move to version 10. Version
/// 12 appends only `sync_state.inbound_acceptance_version` (table 20, which no
/// image describes) and the `store_meta` version CHECK, so images stay at
/// version 10. Version 13 appends only `profiles.scope` (table 4, which no
/// image describes) and the `store_meta` version CHECK, so images stay at
/// version 10. No decoder reads an older image version: a store of an older
/// schema is refused at mount, except a version-12 store, which the mount
/// migrates in place (`migration_v13`).
pub const ROW_IMAGE_VERSION: u32 = 10;
pub const DATA_APPLICATION_ID: i32 = 0x50484944;

#[derive(Debug)]
pub enum Error {
    NotEmpty,
    SchemaMismatch,
    Sqlite(rusqlite::Error),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotEmpty => "database is not empty",
            Self::SchemaMismatch => "unsupported or altered data schema",
            Self::Sqlite(_) => "schema database operation failed",
        })
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

struct Definition {
    table: Table,
    constraints: &'static str,
}
macro_rules! kind {
    (I) => {
        ValueType::Integer
    };
    (T) => {
        ValueType::Text
    };
    (B) => {
        ValueType::Blob
    };
    (R) => {
        ValueType::Real
    };
}
macro_rules! nullable {
    (n) => {
        true
    };
    (r) => {
        false
    };
}
macro_rules! t {
    ($id:literal,$name:ident,[$($pk:literal),+],[$($cid:literal $col:ident $kind:ident $null:ident),+ $(,)?],$constraints:expr) => {
        Definition {table: Table {id:$id,name:stringify!($name).into(),columns:vec![$(Column {id:$cid,name:stringify!($col).into(),kind:kind!($kind),nullable:nullable!($null)}),+],primary_key:vec![$($pk),+],without_rowid:true},constraints:$constraints}
    };
}

// IDs are explicit, append-only within this version. Names/constraints are trusted
// source constants, never caller-provided SQL. No implicit allocator or cascade.
fn definitions() -> Vec<Definition> {
    vec![
        t!(1,store_meta,[1],[1 singleton I r,2 store_uuid B r,3 backend_identity T r,4 account_storage_id T r,5 schema_version I r,6 minimum_reader I r,7 migration_uuid B n,8 view_revision I r,9 storage_commit_sequence I r,10 imported_manifest_digest B n,11 hash_format I r,12 activation_sequence I r,13 state I r],
            "CHECK(singleton=1), CHECK(length(store_uuid)=16), CHECK(schema_version=13 AND minimum_reader=13), CHECK(migration_uuid IS NULL OR length(migration_uuid)=16), CHECK(view_revision>=0 AND storage_commit_sequence>=0 AND activation_sequence>=0), CHECK(imported_manifest_digest IS NULL OR length(imported_manifest_digest)=32), CHECK(hash_format=1), CHECK(state IN (0,1,2))"),
        t!(2,schema_history,[1],[1 version I r,2 definition_digest B r,3 applied_sequence I r],
            "CHECK(version>0 AND applied_sequence>=0), CHECK(length(definition_digest)=32)"),
        t!(3,allocator_state,[1],[1 name T r,2 next_value I r],"CHECK(next_value>=0)"),
        t!(4,profiles,[1],[1 local_id T r,2 guid T r,3 display_name T n,4 sync_uuid B n,5 created_at B n,6 availability I r,7 revision I r,8 scope I r],
            "CHECK(sync_uuid IS NULL OR length(sync_uuid)>0), CHECK(availability IN (0,1,2)), CHECK(revision>=0), CHECK(scope IN (0,1))"),
        t!(5,spaces,[1],[1 local_id T r,2 profile_id T r,3 name T r,4 color_hex T r,5 icon_name T r,6 sort_order I r,7 display_order I r,8 created_at B r,9 updated_at B r,10 visibility I r,11 revision I r],
            "FOREIGN KEY(profile_id) REFERENCES profiles(local_id) DEFERRABLE INITIALLY DEFERRED, CHECK(visibility IN (0,1,2,3)), CHECK(revision>=0)"),
        t!(6,tab_rows,[1],[1 local_id T r,2 row_kind I r,3 source_type I r,4 title T r,5 url T r,6 override_title T n,7 local_index I r,8 created_at B r,9 updated_at B r,10 source I r,11 icon T r,12 is_opened I r,13 created_by_chromium I r,14 needs_metadata I r,15 profile_id T n,16 space_ref_kind I n,17 space_id T n,18 secondary_url T n,19 secondary_title T n,20 layout T n,21 split_partner T n,22 last_seen B n,23 pin_lineage B n,24 pin_dormant I r,25 sync_uuid B n,26 content_edited_at B n,27 location_edited_at B n,28 content_stamp I n,29 location_stamp I n,30 parent_id T n,31 rank B n,32 pin_owner_kind I n,33 pin_owner_id T n,34 revision I r,35 content_intent B n,36 pin_projection_seed B n,37 bookmark_adoption_manifest B n,38 split_anchor T n,39 split_slot I n,40 pane3_url T n,41 pane3_title T n,42 pane4_url T n,43 pane4_title T n],
            "CHECK(row_kind IN (1,2,3,4,5)), CHECK(bookmark_adoption_manifest IS NULL OR (row_kind IN (1,2) AND length(bookmark_adoption_manifest)=32)), CHECK(is_opened IN (0,1) AND created_by_chromium IN (0,1) AND needs_metadata IN (0,1) AND pin_dormant IN (0,1)), CHECK(pin_lineage IS NULL OR length(pin_lineage)>0), CHECK(sync_uuid IS NULL OR length(sync_uuid)>0), CHECK(row_kind IN (1,2,3) OR sync_uuid IS NULL), CHECK((space_ref_kind IS NULL AND space_id IS NULL) OR (space_ref_kind IS NOT NULL AND ((space_ref_kind=0 AND space_id IS NULL) OR (space_ref_kind=1 AND space_id IS NOT NULL)))), CHECK((row_kind=3 AND pin_lineage IS NOT NULL AND pin_owner_kind IS NOT NULL AND pin_owner_id IS NOT NULL AND ((pin_owner_kind=0 AND pin_owner_id='') OR pin_owner_kind IN (1,2))) OR (row_kind<>3 AND pin_owner_kind IS NULL AND pin_owner_id IS NULL)), CHECK(revision>=0), FOREIGN KEY(profile_id) REFERENCES profiles(local_id) DEFERRABLE INITIALLY DEFERRED, FOREIGN KEY(space_id) REFERENCES spaces(local_id) DEFERRABLE INITIALLY DEFERRED, FOREIGN KEY(parent_id) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED, FOREIGN KEY(split_partner) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED, CHECK((split_anchor IS NULL)=(split_slot IS NULL)), CHECK(split_slot IS NULL OR (row_kind=3 AND split_partner IS NULL AND split_slot BETWEEN 0 AND 3 AND (split_slot=0)=(split_anchor=local_id))), CHECK(pane3_url IS NOT NULL OR (pane3_title IS NULL AND pane4_url IS NULL)), CHECK(pane4_url IS NOT NULL OR pane4_title IS NULL), CHECK(pane3_url IS NULL OR (row_kind=1 AND secondary_url IS NOT NULL)), CHECK(coalesce(pane3_url,'x')<>'' AND coalesce(pane3_title,'x')<>'' AND coalesce(pane4_url,'x')<>'' AND coalesce(pane4_title,'x')<>''), FOREIGN KEY(split_anchor) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(7,tab_assets,[1,2],[1 tab_id T r,2 pane I r,3 format I r,4 bytes B r,5 width I n,6 height I n],
            "CHECK(pane IN (0,1)), CHECK((format=0 AND width IS NULL AND height IS NULL) OR (format=1 AND width IS NOT NULL AND height IS NOT NULL AND width>=0 AND height>=0)), FOREIGN KEY(tab_id) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(8,bookmark_roots,[1,2,3],[1 profile_id T r,2 space_ref_kind I r,3 space_ref_id T r,4 root_id T r],
            "CHECK((space_ref_kind=0 AND space_ref_id='') OR (space_ref_kind=1 AND space_ref_id<>'')), UNIQUE(root_id), FOREIGN KEY(profile_id) REFERENCES profiles(local_id) DEFERRABLE INITIALLY DEFERRED, FOREIGN KEY(root_id) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(9,url_rules,[1],[1 local_id T r,2 host T r,3 path_prefix T n,4 target_kind I r,5 space_id T n,6 ask I r,7 sort_order I r,8 created_at B r,9 sync_uuid B n,10 content_edited_at B n,11 target_edited_at B n,12 content_stamp I n,13 target_stamp I n,14 deleted_at B n,15 delete_decided_at I n,16 pending_local_edit I r,17 merge_partner_uuid B n,18 rank B n,19 revision I r],
            "CHECK((target_kind IN (0,2,3) AND space_id IS NULL) OR (target_kind=1 AND space_id IS NOT NULL)), CHECK(ask IN (0,1) AND pending_local_edit IN (0,1)), CHECK(sync_uuid IS NULL OR length(sync_uuid)>0), CHECK(merge_partner_uuid IS NULL OR length(merge_partner_uuid)>0), CHECK(revision>=0), FOREIGN KEY(space_id) REFERENCES spaces(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(10,data_settings,[1],[1 singleton I r,2 actual_pin_scope I r,3 desired_pin_scope I r,4 scope_generation I r,5 desired_revision I r,6 default_space_uuid B n,7 pending_scope_operation B n],
            "CHECK(singleton=1), CHECK(actual_pin_scope IN (0,1,2) AND desired_pin_scope IN (0,1,2)), CHECK(scope_generation>=0 AND desired_revision>=0), CHECK(default_space_uuid IS NULL OR length(default_space_uuid)>0), CHECK(pending_scope_operation IS NULL OR length(pending_scope_operation)=16)"),
        t!(11,setting_values,[1],[1 key T r,2 value_kind I r,3 bool_value I n,4 integer_value I n,5 text_value T n,6 real_value R n,7 raw_value B n,8 stamp I r,9 stamped_signature B n,10 applicability I r,11 adoption_state I r,12 pending_intent B n,13 held_remote B n,14 stand_in B n,15 revision I r],
            "CHECK((value_kind=0 AND bool_value IS NULL AND integer_value IS NULL AND text_value IS NULL AND real_value IS NULL AND raw_value IS NULL) OR (value_kind=1 AND bool_value IS NOT NULL AND bool_value IN (0,1) AND integer_value IS NULL AND text_value IS NULL AND real_value IS NULL AND raw_value IS NULL) OR (value_kind=2 AND bool_value IS NULL AND integer_value IS NOT NULL AND text_value IS NULL AND real_value IS NULL AND raw_value IS NULL) OR (value_kind=3 AND bool_value IS NULL AND integer_value IS NULL AND text_value IS NOT NULL AND real_value IS NULL AND raw_value IS NULL) OR (value_kind=4 AND bool_value IS NULL AND integer_value IS NULL AND text_value IS NULL AND real_value IS NOT NULL AND raw_value IS NULL) OR (value_kind=5 AND bool_value IS NULL AND integer_value IS NULL AND text_value IS NULL AND real_value IS NULL AND raw_value IS NOT NULL)), CHECK(revision>=0), CHECK(applicability IN (0,1,2) AND adoption_state IN (0,1,2,3))"),
        t!(12,space_preferences,[1,2],[1 space_id T r,2 key T r,3 text_value T n,4 raw_number B n],
            "CHECK((text_value IS NULL)<>(raw_number IS NULL))"),
        t!(13,profile_mappings,[1],[1 local_id T r,2 global_uuid B r,3 mapping_revision I r,4 provenance I r],
            "CHECK(length(global_uuid)>0 AND mapping_revision>=0), UNIQUE(global_uuid), FOREIGN KEY(local_id) REFERENCES profiles(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(14,space_mappings,[1,2],[1 local_ref_kind I r,2 local_ref_id T r,3 global_uuid B r,4 mapping_revision I r,5 provenance I r],
            "CHECK((local_ref_kind=0 AND local_ref_id='') OR (local_ref_kind=1 AND local_ref_id<>'')), CHECK(length(global_uuid)>0 AND mapping_revision>=0), UNIQUE(global_uuid)"),
        t!(15,entity_cursors,[1,2],[1 kind I r,2 identity B r,3 server_id T n,4 server_version I r,5 server_payload B n,6 reconciled_payload B n,7 server_provenance I n,8 reconciled_provenance I n,9 comparison_version I r,10 local_claim T n,11 pending_inbound B n,12 pending_outbound B n,13 owner_uuid B n,14 pending_owner_uuid B n,15 pending_partner_lineage B n,16 pending_tombstone I r,17 pending_delete I r,18 delete_decided_at I n,19 delete_rejections I r,20 rekey_rejections I r,21 deleted_at_ms I n,22 held_global_profile B n,23 held_local_profile T n,24 hidden I r,25 refused I r,26 purged I r,27 baseline_local_name T n,28 converged_local_name T n,29 defer_count I r,30 first_deferred_at_ms I n,31 purged_at_ms I n,32 deleted_before_publish I r],
            "CHECK(kind BETWEEN 1 AND 6), CHECK(server_version>=0 AND (server_version=0 OR server_id IS NOT NULL)), CHECK(comparison_version>0), CHECK(pending_tombstone IN (0,1) AND pending_delete IN (0,1) AND hidden IN (0,1) AND refused IN (0,1) AND purged IN (0,1) AND deleted_before_publish IN (0,1)), CHECK(delete_rejections>=0 AND rekey_rejections>=0 AND defer_count>=0), CHECK(owner_uuid IS NULL OR length(owner_uuid)>0), CHECK(pending_owner_uuid IS NULL OR length(pending_owner_uuid)>0), CHECK(pending_partner_lineage IS NULL OR length(pending_partner_lineage)>0), CHECK(held_global_profile IS NULL OR length(held_global_profile)>0)"),
        t!(16,live_rejections,[1,2],[1 kind I r,2 identity B r,3 repair_generation I r,4 intent_digest B r,5 rejection_count I r,6 blocked_reason I n,7 requires_pull I r],
            "CHECK(kind BETWEEN 1 AND 6), CHECK(repair_generation>=0 AND rejection_count BETWEEN 0 AND 3), CHECK(length(intent_digest)=32), CHECK(requires_pull IN (0,1))"),
        t!(17,pin_identity_repairs,[1],[1 operation_uuid B r,2 scope_generation I r,3 reason I r,4 status I r,5 evidence_digest B r,6 resolution_digest B n,7 resolution_operation B n,8 created_sequence I r,9 case_record B r],
            "CHECK(length(operation_uuid)=16 AND length(evidence_digest)=32), CHECK(scope_generation>=0 AND created_sequence>=0), CHECK(resolution_digest IS NULL OR length(resolution_digest)=32), CHECK(resolution_operation IS NULL OR length(resolution_operation)=16)"),
        t!(18,pin_repair_candidates,[1,2],[1 operation_uuid B r,2 candidate_id B r,3 provenance I r,4 source_identity B r,5 target_identity B n,6 proposed_lineage B n,7 source_row_digest B r,8 baseline_digest B n,9 original_row B n,10 server_payload B n,11 incoming_payload B n,12 incoming_envelope B n,13 publication_state I r,14 prepared_batch B n,15 prepared_identity B n,16 disposition I r],
            "CHECK(length(source_row_digest)=32), CHECK(baseline_digest IS NULL OR length(baseline_digest)=32), CHECK(proposed_lineage IS NULL OR length(proposed_lineage)>0), FOREIGN KEY(operation_uuid) REFERENCES pin_identity_repairs(operation_uuid) DEFERRABLE INITIALLY DEFERRED"),
        t!(19,pin_repair_references,[1,2,3],[1 operation_uuid B r,2 candidate_id B r,3 reference_id B r,4 reference_kind I r,5 original_reference B r,6 asset_bytes B n,7 disposition I r],
            "FOREIGN KEY(operation_uuid,candidate_id) REFERENCES pin_repair_candidates(operation_uuid,candidate_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(20,sync_state,[1],[1 singleton I r,2 marker B n,3 birthday T n,4 reconfiguration_required I r,5 enrollment_epoch I r,6 enrollment_token B n,7 replay_in_progress I r,8 full_replay_complete I r,9 replay_generation I r,10 settings_heal_rounds I r,11 cursor_loss I r,12 imported_format_versions B n,13 inbound_acceptance_version I r],
            "CHECK(singleton=1), CHECK(reconfiguration_required IN (0,1) AND replay_in_progress IN (0,1) AND full_replay_complete IN (0,1) AND cursor_loss IN (0,1)), CHECK(enrollment_epoch>=0 AND replay_generation>=0 AND settings_heal_rounds>=0), CHECK(inbound_acceptance_version>=0)"),
        t!(21,kind_sync_state,[1],[1 kind I r,2 enabled I r,3 replay_required I r,4 marker_moved_while_gated I r,5 last_enrollment_token B n,6 last_drained_birthday T n,7 had_records I r,8 replayed_for_empty I r,9 cursor_loss I r],
            "CHECK(kind BETWEEN 1 AND 6), CHECK(enabled IN (0,1) AND replay_required IN (0,1) AND marker_moved_while_gated IN (0,1) AND had_records IN (0,1) AND replayed_for_empty IN (0,1) AND cursor_loss IN (0,1))"),
        t!(22,unreadable_arrivals,[1,2,3],[1 birthday T r,2 tag_hash T r,3 server_version I r,4 server_id T r,5 envelope B r,6 inferred_kind I n,7 reason I r,8 key_fingerprint B n,9 build_discriminator T r,10 retry_count I r,11 last_seen_ms I r,12 disposition I r,13 resolved_by_version I n],
            "CHECK(server_version>0 AND retry_count>=0), CHECK(inferred_kind IS NULL OR inferred_kind BETWEEN 1 AND 6), CHECK(resolved_by_version IS NULL OR resolved_by_version>server_version)"),
        t!(23,unmatched_tombstones,[1,2],[1 birthday T r,2 tag_hash T r,3 server_id T r,4 server_version I r,5 first_seen_ms I r,6 last_seen_ms I r,7 replay_generation I r],
            "CHECK(server_version>0 AND replay_generation>=0)"),
        t!(24,lifecycle_journals,[1],[1 operation_uuid B r,2 kind I r,3 format_version I r,4 stage I r,5 enrollment_epoch I r,6 security_generation I r,7 target_identity B n,8 expected_revision I n,9 request_id T n,10 public_key_identity B n,11 secret_reference T n,12 evidence B r,13 decision_digest B n,14 attempt_count I r,15 outcome I n],
            "CHECK(length(operation_uuid)=16 AND format_version>0), CHECK(enrollment_epoch>=0 AND security_generation>=0 AND attempt_count>=0), CHECK(decision_digest IS NULL OR length(decision_digest)=32)"),
        t!(25,prepared_batches,[1],[1 batch_uuid B r,2 request_uuid B r,3 birthday T r,4 exact_request B r,5 request_digest B r,6 status I r,7 attempt_number I r,8 security_generation I r,9 enrollment_epoch I r,10 response B n,11 processed_attempt I n,12 parent_batch_uuid B n],
            "CHECK(length(batch_uuid)=16 AND length(request_uuid)=16 AND length(request_digest)=32), CHECK(attempt_number>=0 AND security_generation>=0 AND enrollment_epoch>=0), CHECK(processed_attempt IS NULL OR (processed_attempt>=0 AND processed_attempt<=attempt_number)), UNIQUE(request_uuid), CHECK(parent_batch_uuid IS NULL OR (length(parent_batch_uuid)=16 AND parent_batch_uuid<>batch_uuid)), FOREIGN KEY(parent_batch_uuid) REFERENCES prepared_batches(batch_uuid) DEFERRABLE INITIALLY DEFERRED"),
        t!(26,prepared_commits,[1,2,3],[1 batch_uuid B r,2 kind I r,3 identity B r,4 ordinal I r,5 local_claim T n,6 sent_projection B n,7 exact_specifics B n,8 comparison_fields B r,9 local_revision I r,10 base_server_id T n,11 base_server_version I r,12 scope_generation I n,13 is_deleted I r,14 intent_digest B r,15 status I r],
            "CHECK(kind BETWEEN 1 AND 6), CHECK(ordinal>=0 AND local_revision>=0 AND base_server_version>=0), CHECK(base_server_version=0 OR base_server_id IS NOT NULL), CHECK(is_deleted IN (0,1)), CHECK(length(intent_digest)=32), UNIQUE(batch_uuid,ordinal), FOREIGN KEY(batch_uuid) REFERENCES prepared_batches(batch_uuid) DEFERRABLE INITIALLY DEFERRED"),
        t!(27,prepared_dependencies,[1,2,3,4,5],[1 batch_uuid B r,2 kind I r,3 identity B r,4 dependency_kind I r,5 dependency_identity B r],
            "CHECK(dependency_kind BETWEEN 1 AND 6), FOREIGN KEY(batch_uuid,kind,identity) REFERENCES prepared_commits(batch_uuid,kind,identity) DEFERRABLE INITIALLY DEFERRED"),
        t!(28,host_effects,[1],[1 effect_uuid B r,2 operation_uuid B r,3 kind I r,4 format_version I r,5 target_identity B r,6 mount_generation I r,7 security_generation I r,8 enrollment_epoch I r,9 mapping_revision I n,10 scope_generation I n,11 stage I r,12 request B r,13 reconciliation_policy I r,14 attempt_count I r,15 response B n],
            "CHECK(length(effect_uuid)=16 AND length(operation_uuid)=16 AND format_version>0), CHECK(mount_generation>=0 AND security_generation>=0 AND enrollment_epoch>=0 AND attempt_count>=0)"),
        t!(29,import_staging,[1],[1 import_uuid B r,2 manifest B r,3 manifest_digest B r,4 source_identity B r,5 status I r,6 expected_chunks I r,7 finalization_operation B n,8 finalized_revision I n],
            "CHECK(length(import_uuid)=16 AND length(manifest_digest)=32 AND expected_chunks>=0), CHECK(finalization_operation IS NULL OR length(finalization_operation)=16), CHECK(finalized_revision IS NULL OR finalized_revision>=0)"),
        t!(30,import_chunks,[1,2],[1 import_uuid B r,2 chunk_number I r,3 chunk_digest B r,4 content B r,5 validation_version I r],
            "CHECK(chunk_number>=0 AND length(chunk_digest)=32 AND validation_version>0), FOREIGN KEY(import_uuid) REFERENCES import_staging(import_uuid) DEFERRABLE INITIALLY DEFERRED"),
        t!(31,command_receipts,[1],[1 operation_uuid B r,2 command_digest B r,3 status I r,4 result_version I r,5 result B r,6 committed_revision I r,7 committed_sequence I r],
            "CHECK(length(operation_uuid)=16 AND length(command_digest)=32), CHECK(status IN (0,1) AND result_version>0), CHECK(committed_revision>=0 AND committed_sequence>0)"),
        t!(32,legacy_extensions,[1,2,3],[1 source T r,2 record_id B r,3 field T r,4 source_schema I r,5 value_kind I r,6 presence I r,7 raw_value B n],
            "CHECK(presence IN (0,1)), CHECK((presence=0 AND raw_value IS NULL) OR (presence=1 AND raw_value IS NOT NULL))"),
        t!(33,profile_local_state,[1],[1 local_id T r,2 intent B n,3 projection_seed B n,4 revision I r],
            "CHECK(intent IS NOT NULL OR projection_seed IS NOT NULL), CHECK(intent IS NULL OR length(intent)>0), CHECK(projection_seed IS NULL OR length(projection_seed)>0), CHECK(revision>=0), FOREIGN KEY(local_id) REFERENCES profiles(local_id) DEFERRABLE INITIALLY DEFERRED"),
        t!(34,space_local_state,[1],[1 local_id T r,2 intent B n,3 projection_seed B n,4 revision I r],
            "CHECK(intent IS NOT NULL OR projection_seed IS NOT NULL), CHECK(intent IS NULL OR length(intent)>0), CHECK(projection_seed IS NULL OR length(projection_seed)>0), CHECK(revision>=0), FOREIGN KEY(local_id) REFERENCES spaces(local_id) DEFERRABLE INITIALLY DEFERRED"),
    ]
}

const INDEXES: &[&str] = &[
    "CREATE INDEX prepared_parent ON prepared_batches(parent_batch_uuid)",
    "CREATE UNIQUE INDEX profile_guid ON profiles(guid)",
    "CREATE UNIQUE INDEX profile_sync_uuid ON profiles(sync_uuid) WHERE sync_uuid IS NOT NULL",
    "CREATE UNIQUE INDEX bookmark_sync_uuid ON tab_rows(sync_uuid) WHERE row_kind IN (1,2) AND sync_uuid IS NOT NULL",
    "CREATE UNIQUE INDEX live_pin_identity ON tab_rows(pin_lineage,pin_owner_kind,pin_owner_id) WHERE row_kind=3 AND pin_dormant=0",
    "CREATE UNIQUE INDEX rule_sync_uuid ON url_rules(sync_uuid) WHERE sync_uuid IS NOT NULL",
    "CREATE INDEX tab_parent ON tab_rows(parent_id)",
    "CREATE INDEX tab_profile ON tab_rows(profile_id)",
    "CREATE INDEX tab_space ON tab_rows(space_id)",
    "CREATE INDEX space_profile ON spaces(profile_id)",
    "CREATE INDEX lifecycle_kind ON lifecycle_journals(kind,format_version)",
    "CREATE UNIQUE INDEX pin_split_slot ON tab_rows(split_anchor,split_slot) WHERE split_anchor IS NOT NULL",
];

pub(crate) fn data_tables() -> Vec<Table> {
    definitions().into_iter().map(|d| d.table).collect()
}

pub fn data_manifest() -> Result<Manifest, crate::snapshot::Error> {
    Manifest::new(DATA_VERSION, data_tables())
}

/// Fingerprint both DDL and logical digest IDs. Stored by schema initialization,
/// not used instead of checking actual SQLite schema or hashing actual rows.
pub fn definition_digest() -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"phi-data-schema-v1\0");
    hash.update(DATA_APPLICATION_ID.to_be_bytes());
    hash.update(DATA_VERSION.to_be_bytes());
    let definitions = definitions();
    hash.update((definitions.len() as u32).to_be_bytes());
    for definition in definitions {
        let table = &definition.table;
        hash.update(table.id.to_be_bytes());
        hash.update((table.columns.len() as u32).to_be_bytes());
        for column in &table.columns {
            hash.update(column.id.to_be_bytes());
        }
        hash.update((table.primary_key.len() as u32).to_be_bytes());
        for key in &table.primary_key {
            hash.update(key.to_be_bytes());
        }
        let sql = ddl(&definition);
        hash.update((sql.len() as u64).to_be_bytes());
        hash.update(sql.as_bytes());
    }
    hash.update((INDEXES.len() as u32).to_be_bytes());
    for sql in INDEXES {
        hash.update((sql.len() as u64).to_be_bytes());
        hash.update(sql.as_bytes());
    }
    hash.finalize().into()
}

fn ddl(definition: &Definition) -> String {
    let table = &definition.table;
    let mut parts: Vec<String> = table
        .columns
        .iter()
        .map(|column| {
            format!(
                "{} {}{}",
                column.name,
                match column.kind {
                    ValueType::Integer => "INTEGER",
                    ValueType::Text => "TEXT",
                    ValueType::Blob => "BLOB",
                    ValueType::Real => "REAL",
                },
                if column.nullable { "" } else { " NOT NULL" }
            )
        })
        .collect();
    let keys: Vec<_> = table
        .primary_key
        .iter()
        .map(|id| {
            table
                .columns
                .iter()
                .find(|c| c.id == *id)
                .expect("static primary key")
                .name
                .as_str()
        })
        .collect();
    parts.push(format!("PRIMARY KEY({})", keys.join(",")));
    if !definition.constraints.is_empty() {
        parts.push(definition.constraints.into());
    }
    format!(
        "CREATE TABLE {}({}) STRICT, WITHOUT ROWID",
        table.name,
        parts.join(", ")
    )
}

/// Create only the empty schema in an existing empty database. This low-level
/// facility does not seed identity, set authority, validate paths or admit writes.
/// The account store must own the lock, durability settings and bootstrap policy.
pub fn create_data(db: &mut Connection) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let objects: i64 = tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let app_id: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
    if objects != 0 || version != 0 || app_id != 0 {
        return Err(Error::NotEmpty);
    }
    let encoding: String = tx.pragma_query_value(None, "encoding", |r| r.get(0))?;
    if encoding != "UTF-8" {
        return Err(Error::SchemaMismatch);
    }
    for definition in definitions() {
        tx.execute_batch(&ddl(&definition))?;
    }
    for index in INDEXES {
        tx.execute_batch(index)?;
    }
    tx.pragma_update(None, "application_id", DATA_APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", DATA_VERSION)?;
    tx.commit()?;
    Ok(())
}

type Object = (String, String, String, Option<String>);
fn objects(db: &Connection) -> Result<Vec<Object>, Error> {
    Ok(db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT IN ('sqlite_stat1','sqlite_stat4') ORDER BY type,name")?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?.collect::<Result<_,_>>()?)
}

/// Compare complete DDL, including indexes, constraints, defaults and FKs, with
/// this build's schema. Also check FK integrity. Call within the store's coherent
/// read transaction. This is not semantic value validation or mount admission.
pub fn verify_data(db: &Connection) -> Result<(), Error> {
    verify_layout(db, DATA_VERSION, &[])
}

/// The DDL of one table of this build's schema.
pub(crate) fn table_ddl(name: &str) -> Option<String> {
    definitions()
        .iter()
        .find(|definition| definition.table.name == name)
        .map(ddl)
}

/// [`verify_data`] for a schema whose objects are this build's with the
/// given tables' DDL in place of theirs, at the given user version: the one
/// older version that the mount migrates in place (`migration_v13`).
pub(crate) fn verify_layout(
    db: &Connection,
    data_version: u32,
    tables: &[(&str, &str)],
) -> Result<(), Error> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let app_id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let encoding: String = db.pragma_query_value(None, "encoding", |r| r.get(0))?;
    if version != i64::from(data_version)
        || app_id != i64::from(DATA_APPLICATION_ID)
        || encoding != "UTF-8"
    {
        return Err(Error::SchemaMismatch);
    }
    let mut expected = Connection::open_in_memory()?;
    create_data(&mut expected)?;
    let mut expected = objects(&expected)?;
    for (name, sql) in tables {
        let object = expected
            .iter_mut()
            .find(|(kind, object, _, _)| kind == "table" && object == name)
            .ok_or(Error::SchemaMismatch)?;
        object.3 = Some((*sql).to_owned());
    }
    if objects(db)? != expected {
        return Err(Error::SchemaMismatch);
    }
    if db
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return Err(Error::SchemaMismatch);
    }
    Ok(())
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;
