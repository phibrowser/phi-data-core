//! The legacy sync state of a synced Mac store in the target (M6-4; the
//! coordinator's rulings of 2026-12-02, recorded in `docs/migration-design.md`).
//!
//! The import carries what only this device knows: the identities, the
//! server associations with their exact baselines (provenance 1, Mac), the
//! outbound work that the legacy client had not published, and the
//! enrollment. It does not carry inbound pending work (parked arrivals,
//! tombstones seen but not landed, unreadable and unmatched records) nor
//! finalized deletions: the target starts from a nil marker, so the full
//! replay re-delivers every server row and tombstone, and the core holds
//! them by its own rules (rulings R4 and P4). The legacy files stay byte-exact
//! in the retained sealed export as the evidence.
//!
//! Two forms:
//! - active: the enrollment is imported and the store goes on syncing after
//!   the first unlock binds the Keychain key (ruling R1);
//! - not active ("form A"): the legacy device's sync setup was not active (a
//!   cleanup or reset in progress or interrupted, setup deferred, a Replace
//!   stopped halfway, the first device's recovery code not yet confirmed);
//!   all local data and identities are kept in the form that M5's cleanup of
//!   a sync setup leaves, no enrollment is imported, and the user sets up
//!   again (ruling on R7, A). The first device whose code was not yet
//!   confirmed also keeps the fact that it is registered (state 5).
use super::*;
use crate::legacy_sync::{self, OwnedCursor, OwnedKind, ProfileCursor, SpaceCursor, State};

/// The `entity_cursors` kinds (the wire `PhiEntity` field numbers).
pub const KIND_SETTINGS: i64 = 1;
pub const KIND_SPACE: i64 = 2;
pub const KIND_BOOKMARK: i64 = 3;
pub const KIND_PIN: i64 = 4;
pub const KIND_RULE: i64 = 5;
pub const KIND_PROFILE: i64 = 6;
/// `entity_cursors.server_provenance` and `reconciled_provenance` of a Mac
/// baseline.
pub const PROVENANCE_MAC: i64 = 1;
pub const PROVENANCE_WINDOWS: i64 = 2;
/// `profile_mappings.provenance` and `space_mappings.provenance` of a mapping
/// that the core adopted rather than minted.
pub const MAPPING_ADOPTED: i64 = 1;

/// The enrollment that the target takes from the legacy record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub device_key_id: String,
    pub replay_token: Option<[u8; 16]>,
    /// The exported bytes of `sync.pairingEnrollment`, kept as evidence.
    pub legacy_record: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Form {
    /// The enrollment is imported active; the store syncs after the first
    /// unlock binds the device key.
    Active {
        enrollment: Enrollment,
        /// `storeBirthday`, or `None` when the legacy client had none.
        birthday: Option<String>,
        /// `inboundAcceptanceVersion` of the Space table (absent 0).
        acceptance: i64,
        /// `kind_sync_state.had_records` by kind 1 to 6.
        had_records: [bool; 6],
    },
    /// Form A: no enrollment. `registered` holds the enrollment of the first
    /// device whose recovery code was not yet confirmed (state 5): the
    /// target keeps it inactive, so that Reset and Remove this device are
    /// admitted.
    NotActive {
        registered: Option<Enrollment>,
        /// The legacy states that made the setup not active, comma-separated
        /// (`removalPending`, `requiresReconfiguration`, `resetOperationId`,
        /// `pairingLocalReset`, `noEnrollment`, `notPaired`,
        /// `recoveryConfirmationRequired`): the raw value of the target's
        /// evidence row of form A.
        reasons: String,
    },
}

/// One `entity_cursors` row.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CursorRow {
    pub kind: i64,
    pub identity: Vec<u8>,
    pub server_id: Option<String>,
    pub server_version: i64,
    pub server_payload: Option<Vec<u8>>,
    pub reconciled_payload: Option<Vec<u8>>,
    pub local_claim: Option<String>,
    pub pending_outbound: Option<Vec<u8>>,
    pub owner_uuid: Option<String>,
    pub pending_partner_lineage: Option<Vec<u8>>,
    pub pending_delete: bool,
    pub delete_decided_at: Option<i64>,
    pub delete_rejections: i64,
    pub rekey_rejections: i64,
    pub deleted_at_ms: Option<i64>,
    pub baseline_local_name: Option<String>,
    pub converged_local_name: Option<String>,
    pub defer_count: i64,
    pub first_deferred_at_ms: Option<i64>,
    pub deleted_before_publish: bool,
}

/// A bookmark cursor that the import carries for a row whose create the
/// legacy client may have sent (see `owned_cursors`): a claim without a
/// server association, payload or pending deletion.
pub fn awaiting(c: &CursorRow) -> bool {
    c.kind == KIND_BOOKMARK
        && c.local_claim.is_some()
        && c.server_id.is_none()
        && c.server_payload.is_none()
        && c.reconciled_payload.is_none()
        && !c.pending_delete
}

/// The sync rows of a target whose export carries legacy sync state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncPlan {
    pub form: Form,
    /// In `(kind, identity)` order.
    pub cursors: Vec<CursorRow>,
    /// `(local Profile ID, global UUID)`, in local ID order.
    pub profile_mappings: Vec<(String, String)>,
    /// `(local_ref_kind, local_ref_id, global UUID)`, in key order.
    pub space_mappings: Vec<(i64, String, String)>,
    /// The local IDs of the bookmarks, folders, Pins, rules and Spaces that a
    /// carried cursor claims: they take their baseline's state, never the
    /// state of a create.
    pub published: BTreeSet<String>,
    /// The local IDs of the Spaces that the legacy client knew as deleted,
    /// hidden or purged: no cursor is carried and no state of a create is
    /// given, so the import never publishes them (ruling P4); the replay's
    /// tombstone lands on their mapping.
    pub withheld: BTreeSet<String>,
    /// The deleted rules whose deletion waits for publication, by local ID,
    /// with the cursor's decision stamp, which their row takes as well (the
    /// core's own local deletion of a published rule).
    pub deleted_rules: BTreeMap<String, i64>,
    /// The local state of the published items (ruling R6).
    pub state: super::published::Published,
    /// `(local Profile ID, global UUID)` of the Profiles that the legacy
    /// client took out of the account and kept for its agents while the
    /// tombstone of their account Profile was still owed (see
    /// [`owed_removals`]), in local ID order. The import carries the removal
    /// as the core's own command leaves it (ABI 1.71): the cursor owes the
    /// tombstone and the store records the removal.
    pub removals: Vec<(String, String)>,
}

/// Whether a legacy owned cursor is a finalized deletion (not carried, P4).
fn finalized(cursor: &OwnedCursor) -> bool {
    cursor.deleted_at_ms.is_some() && !cursor.pending_delete
}

/// Whether a legacy owned cursor holds only inbound work (not carried, R4):
/// no server association and no baseline, only a parked arrival or a
/// tombstone seen.
fn inbound_only(cursor: &OwnedCursor) -> bool {
    cursor.entity_id.is_empty()
        && cursor.reconciled.is_none()
        && cursor.server.is_none()
        && !cursor.pending_delete
}

/// Whether a legacy owned cursor holds no baseline and no pending deletion:
/// at most a parked arrival, a tombstone seen and the server association that
/// the legacy client harvested with them (all inbound work, R4).
fn inbound_work_only(cursor: &OwnedCursor) -> bool {
    cursor.reconciled.is_none() && cursor.server.is_none() && !cursor.pending_delete
}

/// Whether a Pin cursor key `<pin_uuid>:<ownerKey>` is a well-formed identity
/// whose owner is a Profile or Space of the account (not `app` and not the
/// legacy client's unresolved-owner placeholder, which starts with NUL).
fn unmapped_owner_key(key: &str) -> bool {
    key.rsplit_once(':').is_some_and(|(lineage, owner)| {
        owner != "app"
            && !owner.contains('\0')
            && crate::pin_identity::Key::new(
                lineage.to_owned(),
                crate::wire::PinOwner::Space(owner.to_owned()),
            )
            .is_ok()
    })
}

/// Whether the pending deletion of this cursor is never sent. The legacy client
/// (`publishOwnedKind` in `PhiSyncEngine.swift`) sends none that already holds
/// its date, and ends one locally that names no server row or no version. The
/// core sends none without a baseline, which the legacy client always has when
/// it decides a deletion: the item would stay deleted here and live in the
/// account. One without any association and baseline is no contradiction: the
/// core ends it locally as well.
pub(crate) fn never_sent(cursor: &OwnedCursor) -> bool {
    let unassociated = cursor.entity_id.is_empty() && cursor.version == 0;
    let complete =
        !cursor.entity_id.is_empty() && cursor.version != 0 && cursor.reconciled.is_some();
    cursor.deleted_at_ms.is_some()
        || !(complete || (unassociated && cursor.reconciled.is_none() && cursor.server.is_none()))
}

/// The earliest time at which the pending deletion of this cursor can have been
/// decided: not before the newest edit of the entity that the device had agreed
/// on with the account. With an earlier time the replay of the unchanged entity
/// would look like a newer edit that cancels the deletion (A9). Without a
/// baseline it is the earliest stamp.
/// The server's copy does not count: it can be newer than the decision.
pub(crate) fn earliest_decision(cursor: &OwnedCursor) -> i64 {
    use crate::merge;
    use crate::wire::{EntityKind, Message, PhiEntity, value};
    let agreed = cursor
        .reconciled
        .as_deref()
        .and_then(|raw| PhiEntity::decode(raw).ok())
        .and_then(|entity| entity.kind);
    match agreed {
        Some(EntityKind::Bookmark(b)) => {
            merge::bookmark_location_stamp(&b).max(merge::bookmark_content_stamp(&b))
        }
        Some(EntityKind::PinTab(p)) => {
            merge::pin_location_stamp(&p).max(merge::pin_content_stamp(&p))
        }
        // As the landing of the rules compares.
        Some(EntityKind::UrlRule(r)) => value(&r.host)
            .updated_at_ms
            .max(value(&r.target_space_uuid).updated_at_ms),
        _ => 1,
    }
    .max(1)
}

fn some(id: &str) -> Option<String> {
    (!id.is_empty()).then(|| id.to_owned())
}

impl<'a> Planner<'a> {
    /// The record that carries the legacy part `name` (a `sync/` file or an
    /// account defaults key), to which a refusal of that part is counted.
    pub(super) fn sync_record(&self, name: &str) -> Option<&'a Record> {
        self.all.iter().find(|r| match &r.body {
            Body::FilePart(p) => p.name == name,
            Body::Default(d) => d.domain == DefaultsDomain::Account && d.key == name,
            _ => false,
        })
    }

    pub(super) fn refuse_part(&mut self, reason: RefusalReason, name: &str) {
        if let Some(record) = self.sync_record(name) {
            self.refuse(reason, record);
        }
    }

    /// [`Self::refuse_part`] for one entry of the part, named by its key.
    pub(super) fn refuse_entry(&mut self, reason: RefusalReason, name: &str, key: &str) {
        self.refuse_part(reason, name);
        self.entries
            .insert((reason, name.to_owned(), key.to_owned()));
    }

    /// [`Self::refuse_entry`] for a carried owned cursor.
    pub(super) fn refuse_cursor(
        &mut self,
        reason: RefusalReason,
        kind: OwnedKind,
        cursor: &CursorRow,
    ) {
        match self
            .cursor_keys
            .get(&(cursor.kind, cursor.identity.clone()))
            .cloned()
        {
            Some(key) => self.refuse_entry(reason, kind.file(), &key),
            None => self.refuse_part(reason, kind.file()),
        }
    }

    /// The legacy sync state of the export, or the refusal of a part that
    /// cannot be read (class `SyncStateUnsupported`).
    pub(super) fn legacy_sync_state(&mut self) -> Option<State> {
        match legacy_sync::read(self.all) {
            Ok(state) => Some(state),
            Err(error) => {
                let (reason, part) = match error {
                    legacy_sync::Error::Malformed(part) => (RefusalReason::SyncPartMalformed, part),
                    legacy_sync::Error::Format(part) => {
                        (RefusalReason::SyncPartFormatUnknown, part)
                    }
                    legacy_sync::Error::Parts(part) => (RefusalReason::SyncPartsDisjoint, part),
                };
                self.refuse_part(reason, part);
                None
            }
        }
    }

    /// The form of the target (see the module).
    fn form(&mut self, state: &State) -> Form {
        let marker = state.marker.as_ref();
        let cleanup = marker.is_some_and(|m| {
            m.removal_pending == Some(true)
                || m.requires_reconfiguration == Some(true)
                || m.reset_operation_id.is_some()
        });
        let record = self
            .sync_record(legacy_sync::ENROLLMENT_KEY)
            .and_then(|r| match &r.body {
                // The record's own bytes (the JSON that the property list's
                // one data object holds).
                Body::Default(d) => match plist::decode(&d.value) {
                    Ok(plist::Value::Data(bytes)) => Some(bytes),
                    _ => None,
                },
                _ => None,
            })
            .unwrap_or_default();
        let enrollment = state.enrollment.as_ref().map(|e| Enrollment {
            device_key_id: e.device_key_id.clone(),
            replay_token: e.space_replay_token,
            legacy_record: record,
        });
        let paired = state.enrollment.as_ref().is_some_and(|e| e.paired());
        if cleanup || state.local_reset.is_some() || !paired {
            let registered = state
                .enrollment
                .as_ref()
                .filter(|e| {
                    !cleanup
                        && state.local_reset.is_none()
                        && e.version == legacy_sync::ENROLLMENT_VERSION
                        && legacy_sync::device_key_id(&e.device_key_id)
                        && e.recovery_confirmation_required == Some(true)
                })
                .and(enrollment);
            let mut reasons = Vec::new();
            if let Some(m) = marker {
                for (set, name) in [
                    (m.removal_pending == Some(true), "removalPending"),
                    (
                        m.requires_reconfiguration == Some(true),
                        "requiresReconfiguration",
                    ),
                    (m.reset_operation_id.is_some(), "resetOperationId"),
                ] {
                    if set {
                        reasons.push(name);
                    }
                }
            }
            if state.local_reset.is_some() {
                reasons.push("pairingLocalReset");
            }
            match &state.enrollment {
                None => reasons.push("noEnrollment"),
                Some(e) if e.recovery_confirmation_required == Some(true) => {
                    reasons.push("recoveryConfirmationRequired")
                }
                Some(e) if !e.paired() => reasons.push("notPaired"),
                Some(_) => {}
            }
            return Form::NotActive {
                registered,
                reasons: reasons.join(","),
            };
        }
        let spaces = state.spaces.as_ref();
        let flags = |f: fn(&legacy_sync::SpaceTable) -> bool| spaces.is_some_and(f);
        Form::Active {
            enrollment: enrollment.expect("a paired record"),
            birthday: marker
                .map(|m| m.store_birthday.clone())
                .filter(|b| !b.is_empty()),
            acceptance: spaces.map_or(0, |t| t.inbound_acceptance_version),
            had_records: [
                false,
                flags(|t| t.had_records),
                flags(|t| t.bookmarks_had_records),
                flags(|t| t.pins_had_records),
                flags(|t| t.url_rules_had_records),
                spaces.is_some_and(|t| !t.profile_cursors.is_empty()),
            ],
        }
    }

    /// The sync rows of an export that carries legacy sync state; `None` for
    /// a store that never synced (its items take the M6-4a state).
    pub(super) fn sync_plan(
        &mut self,
        state: &State,
        profiles: &[ProfileRow],
        spaces: &[SpaceRow],
        tabs: &[Option<TabRow>],
        rules: &[RuleRow],
    ) -> Option<SyncPlan> {
        if !state.any() {
            return None;
        }
        // The legacy client's Profile deletions that wait for publication
        // (`sync.profileDeletionIntents`, C7) are never run by the import:
        // they stay evidence in the retained sealed export, and the account
        // Profile that one names takes no carried cursor, so that the replay
        // delivers it again (see `profile_mappings` and `metadata_cursors`).
        let form = self.form(state);
        let profile_mappings = self.profile_mappings(state, profiles);
        let space_mappings = self.space_mappings(state, spaces);
        let removals = owed_removals(
            state,
            profiles
                .iter()
                .map(|p| (p.local_id.as_str(), p.device_only)),
        );
        let mut cursors = Vec::new();
        let mut deleted_rules = BTreeMap::new();
        if matches!(form, Form::Active { .. }) {
            self.owned_cursors(
                state,
                tabs,
                rules,
                &profile_mappings,
                &space_mappings,
                &mut cursors,
                &mut deleted_rules,
            );
            self.metadata_cursors(state, &removals, &mut cursors);
        }
        cursors.sort_by(|a, b| (a.kind, &a.identity).cmp(&(b.kind, &b.identity)));
        let active = matches!(form, Form::Active { .. });
        let mut published: BTreeSet<String> = cursors
            .iter()
            .filter(|c| matches!(c.kind, KIND_BOOKMARK | KIND_PIN | KIND_RULE) && !awaiting(c))
            .filter_map(|c| c.local_claim.clone())
            .collect();
        // A deleted rule whose deletion waits for publication is published,
        // not a create.
        published.extend(deleted_rules.keys().cloned());
        let mut withheld = BTreeSet::new();
        // The default Space has no entry in `sync.spaceGlobalUuids`: its
        // global UUID is the account's reserved `default-space`, which is
        // also its local ID (Mac `SyncableSpaces.defaultSpaceUuid`). A carried
        // cursor of that identity claims it.
        if active
            && spaces.iter().any(|s| s.local_id == DEFAULT_SPACE)
            && cursors
                .iter()
                .any(|c| c.kind == KIND_SPACE && c.identity == DEFAULT_SPACE.as_bytes())
        {
            published.insert(DEFAULT_SPACE.to_owned());
        }
        if let Some(table) = &state.spaces {
            for (_, local, global) in &space_mappings {
                match table.cursors.get(global) {
                    Some(cursor) if space_finalized(cursor) => {
                        withheld.insert(local.clone());
                    }
                    Some(_)
                        if active
                            && cursors.iter().any(|c| {
                                c.kind == KIND_SPACE && c.identity == global.as_bytes()
                            }) =>
                    {
                        published.insert(local.clone());
                    }
                    _ => {}
                }
            }
        }
        Some(SyncPlan {
            form,
            cursors,
            profile_mappings: if active { profile_mappings } else { Vec::new() },
            space_mappings: if active { space_mappings } else { Vec::new() },
            published: if active { published } else { BTreeSet::new() },
            withheld,
            deleted_rules: if active {
                deleted_rules
            } else {
                BTreeMap::new()
            },
            state: super::published::Published::default(),
            removals: if active { removals } else { Vec::new() },
        })
    }

    fn profile_mappings(
        &mut self,
        state: &State,
        profiles: &[ProfileRow],
    ) -> Vec<(String, String)> {
        let Some(map) = &state.profile_mappings else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (local, global) in map {
            if global.is_empty() || !seen.insert(global.clone()) {
                self.refuse_entry(
                    if global.is_empty() {
                        RefusalReason::ProfileMappingGlobalEmpty
                    } else {
                        RefusalReason::ProfileMappingGlobalDuplicate
                    },
                    legacy_sync::PROFILE_MAPPINGS_KEY,
                    local,
                );
                continue;
            }
            let Some(profile) = profiles.iter().find(|p| &p.local_id == local) else {
                // The local Profile of a deletion that waits for publication
                // is gone already: its mapping is evidence only (C7).
                if !intended(state, global, local) {
                    self.refuse_entry(
                        RefusalReason::ProfileMappingLocalMissing,
                        legacy_sync::PROFILE_MAPPINGS_KEY,
                        local,
                    );
                }
                continue;
            };
            // A Profile that the legacy client kept for its agents is not one
            // of the legacy sync's local Profiles: it showed it as a Profile
            // of this device, also when it had taken it out of the account
            // (a `detached:` deletion intent, Mac 2.23) and still holds its
            // mapping. Its mapping is dropped (and counted by the
            // normalization), so that the account's tombstone of the Profile
            // never reaches the device's Profile and its data. Without the
            // mark (the legacy client writes the intent first and the mark
            // second), the Profile is shown as a user Profile: its mapping is
            // dropped only once the account holds the tombstone, which would
            // delete it; while the tombstone is owed the intent stays evidence,
            // as for any present Profile (C7). `Default` is never kept on the
            // device.
            let left = local != "Default"
                && detached(state, global, local)
                && state
                    .spaces
                    .as_ref()
                    .and_then(|t| t.profile_cursors.get(global))
                    .is_some_and(profile_finalized);
            if profile.device_only || left {
                self.refuse_entry(
                    RefusalReason::ProfileMappingLocalMissing,
                    legacy_sync::PROFILE_MAPPINGS_KEY,
                    local,
                );
                continue;
            }
            out.push((local.clone(), global.clone()));
        }
        out
    }

    fn space_mappings(&mut self, state: &State, spaces: &[SpaceRow]) -> Vec<(i64, String, String)> {
        let Some(map) = &state.space_mappings else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (local, global) in map {
            if global.is_empty() || !seen.insert(global.clone()) {
                self.refuse_entry(
                    if global.is_empty() {
                        RefusalReason::SpaceMappingGlobalEmpty
                    } else {
                        RefusalReason::SpaceMappingGlobalDuplicate
                    },
                    legacy_sync::SPACE_MAPPINGS_KEY,
                    local,
                );
                continue;
            }
            if !spaces.iter().any(|s| &s.local_id == local) {
                self.refuse_entry(
                    RefusalReason::SpaceMappingLocalMissing,
                    legacy_sync::SPACE_MAPPINGS_KEY,
                    local,
                );
                continue;
            }
            out.push((1, local.clone(), global.clone()));
        }
        out.sort();
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn owned_cursors(
        &mut self,
        state: &State,
        tabs: &[Option<TabRow>],
        rules: &[RuleRow],
        profile_mappings: &[(String, String)],
        space_mappings: &[(i64, String, String)],
        out: &mut Vec<CursorRow>,
        deleted_rules: &mut BTreeMap<String, i64>,
    ) {
        for kind in OwnedKind::ALL {
            let Some(table) = &state.owned[kind as usize] else {
                continue;
            };
            let mut claimed = BTreeSet::new();
            for (key, cursor) in table {
                if finalized(cursor) || inbound_only(cursor) {
                    continue;
                }
                let (code, identity, claim) = match kind {
                    OwnedKind::Bookmarks => {
                        let claim = tabs
                            .iter()
                            .flatten()
                            .find(|t| {
                                matches!(t.row_kind, 1 | 2) && t.sync_uuid.as_deref() == Some(key)
                            })
                            .map(|t| t.local_id.clone());
                        (KIND_BOOKMARK, key.as_bytes().to_vec(), claim)
                    }
                    OwnedKind::UrlRules => {
                        // A rule that the legacy client deleted keeps its row
                        // (with its deletion date); its cursor claims it no
                        // more, as the core's own deletion leaves it.
                        let claim = rules
                            .iter()
                            .find(|r| r.sync_uuid.as_deref() == Some(key) && r.deleted_at.is_none())
                            .map(|r| r.local_id.clone());
                        (KIND_RULE, key.as_bytes().to_vec(), claim)
                    }
                    OwnedKind::Pins => {
                        let Some((identity, claim)) =
                            self.pin_identity(key, tabs, profile_mappings, space_mappings)
                        else {
                            // An owner that this device does not map (a Profile
                            // or Space of the account that it does not hold):
                            // no local Pin can stand behind the cursor. When the
                            // cursor holds only inbound work (a parked arrival, a
                            // tombstone seen, the harvested association), it is
                            // not carried (R4) and the replay delivers the entity
                            // again; one with a baseline or a pending deletion, or
                            // a key that is no identity, stays refused.
                            if !unmapped_owner_key(key) {
                                self.refuse_entry(
                                    RefusalReason::PinCursorKeyNotIdentity,
                                    kind.file(),
                                    key,
                                );
                            } else if !inbound_work_only(cursor) {
                                self.refuse_entry(
                                    RefusalReason::PinCursorOwnerUnmapped,
                                    kind.file(),
                                    key,
                                );
                            }
                            continue;
                        };
                        (KIND_PIN, identity, claim)
                    }
                };
                if let Some(local) = &claim
                    && !claimed.insert(local.clone())
                {
                    let reason = match kind {
                        OwnedKind::Bookmarks => RefusalReason::BookmarkCursorClaimDuplicate,
                        OwnedKind::Pins => RefusalReason::PinCursorClaimDuplicate,
                        OwnedKind::UrlRules => RefusalReason::RuleCursorClaimDuplicate,
                    };
                    self.refuse_entry(reason, kind.file(), key);
                    continue;
                }
                if claim.is_none() && !cursor.pending_delete {
                    // A server association without a local row and without a
                    // pending deletion: a remote item that this device held
                    // back; the replay delivers it again (R4).
                    continue;
                }
                // A pending deletion is carried as the core's own local
                // deletion leaves it: no claim, its decision stamp, and the
                // deletion's record (`migration_import::write_sync`). A live
                // row under a pending deletion, or a deletion whose decision
                // has no usable time, is a state that the core cannot hold. One
                // that is never sent is not carried either.
                if cursor.pending_delete
                    && (claim.is_some()
                        || cursor.delete_decided_at_ms < earliest_decision(cursor)
                        || never_sent(cursor))
                {
                    let reason = match kind {
                        OwnedKind::Bookmarks => RefusalReason::BookmarkCursorDeleteInconsistent,
                        OwnedKind::Pins => RefusalReason::PinCursorDeleteInconsistent,
                        OwnedKind::UrlRules => RefusalReason::RuleCursorDeleteInconsistent,
                    };
                    self.refuse_entry(reason, kind.file(), key);
                    continue;
                }
                if kind == OwnedKind::UrlRules
                    && cursor.pending_delete
                    && let Some(row) = rules
                        .iter()
                        .find(|r| r.sync_uuid.as_deref() == Some(key) && r.deleted_at.is_some())
                {
                    deleted_rules.insert(row.local_id.clone(), cursor.delete_decided_at_ms);
                }
                self.cursor_keys
                    .insert((code, identity.clone()), key.clone());
                out.push(CursorRow {
                    kind: code,
                    identity,
                    server_id: some(&cursor.entity_id),
                    server_version: cursor.version,
                    server_payload: cursor.server.clone(),
                    reconciled_payload: cursor.reconciled.clone(),
                    local_claim: claim,
                    // A Pin cursor names its owner key (the core's rule; the legacy
                    // client writes the same key at each snapshot).
                    owner_uuid: if kind == OwnedKind::Pins {
                        key.rsplit_once(':').map(|(_, owner)| owner.to_owned())
                    } else {
                        cursor.owner_uuid.clone()
                    },
                    pending_partner_lineage: cursor
                        .pending_partner_lineage
                        .as_ref()
                        .map(|l| l.as_bytes().to_vec()),
                    pending_delete: cursor.pending_delete,
                    // The legacy client reads it only of a pending deletion.
                    delete_decided_at: (cursor.pending_delete && cursor.delete_decided_at_ms != 0)
                        .then_some(cursor.delete_decided_at_ms),
                    delete_rejections: cursor.delete_reject_rounds,
                    rekey_rejections: cursor.rekey_reject_rounds.unwrap_or(0),
                    ..CursorRow::default()
                });
            }
        }
        // A bookmark row with a sync identity that no carried cursor claims:
        // the legacy client's crash window between a publication and the
        // cursor's save, or a lost cursor file (transient; refused, ruling D).
        let claims: BTreeSet<&str> = out
            .iter()
            .filter(|c| c.kind == KIND_BOOKMARK)
            .filter_map(|c| c.local_claim.as_deref())
            .collect();
        // Such a row is carried as the core's own bookmark whose create was
        // sent and whose answer is unknown (`data_sync_bookmark_claims`):
        // its identity, a claimed cursor with the containing Space's identity
        // as its owner and, written by the build, the row's projection as the
        // outbound. Nothing is published before the full replay; the replay
        // lands the account's entity of that identity on the row, and one that
        // the account does not hold is published as a create of that identity,
        // as the legacy client's next snapshot publishes it (import as shown,
        // the implementer's design). A row whose Space has no global identity,
        // or whose parent folder has none, stays refused; the normalization then drops its identity.
        let mut awaiting = Vec::new();
        let by_id: BTreeMap<&str, &TabRow> = tabs
            .iter()
            .flatten()
            .map(|t| (t.local_id.as_str(), t))
            .collect();
        let records = self.tabs.clone();
        for tab in tabs.iter().flatten() {
            if matches!(tab.row_kind, 1 | 2)
                && let Some(identity) = &tab.sync_uuid
                && !claims.contains(tab.local_id.as_str())
                && let Some((record, _)) = records.iter().find(|(_, t)| t.guid == tab.local_id)
            {
                let owner = match &tab.space {
                    Some(SpaceRef::Default) => Some(DEFAULT_SPACE.to_owned()),
                    Some(SpaceRef::Space(id)) => space_mappings
                        .iter()
                        .find(|(_, local, _)| local == id.as_str())
                        .map(|(_, _, global)| global.clone()),
                    None => None,
                };
                // The projection names the parent folder's identity, unless
                // the parent is the root.
                let owner = owner.filter(|_| {
                    tab.parent_id.as_deref().is_none_or(|parent| {
                        by_id
                            .get(parent)
                            .is_some_and(|p| p.parent_id.is_none() || p.sync_uuid.is_some())
                    })
                });
                match owner {
                    Some(owner)
                        if !out.iter().any(|c| {
                            c.kind == KIND_BOOKMARK && c.identity == identity.as_bytes()
                        }) =>
                    {
                        awaiting.push(CursorRow {
                            kind: KIND_BOOKMARK,
                            identity: identity.as_bytes().to_vec(),
                            local_claim: Some(tab.local_id.clone()),
                            owner_uuid: Some(owner),
                            ..CursorRow::default()
                        });
                    }
                    _ => self.refuse(RefusalReason::BookmarkCursorMissing, record),
                }
            }
        }
        out.extend(awaiting);
    }

    /// The core's Pin identity (`pin_key` tuple, version 1) of the legacy
    /// cursor key `<pin_uuid>:<ownerKey>` and the local row that holds it.
    /// The owner key is `"app"`, an account Profile UUID or a Space UUID
    /// (Mac `PinKind.swift:50-56`); the lineage keeps the wire's bytes, and the
    /// row's lineage matches it as the legacy client compares them.
    fn pin_identity(
        &self,
        key: &str,
        tabs: &[Option<TabRow>],
        profile_mappings: &[(String, String)],
        space_mappings: &[(i64, String, String)],
    ) -> Option<(Vec<u8>, Option<String>)> {
        let (lineage, owner) = key.rsplit_once(':')?;
        if lineage.is_empty() || owner.is_empty() || owner.contains('\0') {
            return None;
        }
        let (owner_kind, owner_local, owner_global) = if owner == "app" {
            (0, String::new(), String::new())
        } else if let Some((local, _)) = profile_mappings.iter().find(|(_, g)| g == owner) {
            (1, local.clone(), owner.to_owned())
        } else if let Some((_, local, _)) = space_mappings.iter().find(|(_, _, g)| g == owner) {
            (2, local.clone(), owner.to_owned())
        } else if owner == DEFAULT_SPACE {
            // The account's reserved default Space identity.
            (2, DEFAULT_SPACE.to_owned(), owner.to_owned())
        } else {
            return None;
        };
        let pin_owner = match owner_kind {
            0 => crate::wire::PinOwner::App,
            1 => crate::wire::PinOwner::Profile(owner_global.clone()),
            _ => crate::wire::PinOwner::Space(owner_global.clone()),
        };
        let identity = crate::pin_identity::Key::new(lineage.to_owned(), pin_owner)
            .ok()?
            .encode();
        let claim = tabs
            .iter()
            .flatten()
            .find(|t| {
                t.row_kind == 3
                    && t.pin_owner.as_ref() == Some(&(owner_kind, owner_local.clone()))
                    && t.pin_lineage
                        .as_deref()
                        .is_some_and(|l| crate::pin_identity::local_lineages_equal(l, lineage))
            })
            .map(|t| t.local_id.clone());
        Some((identity, claim))
    }

    fn metadata_cursors(
        &mut self,
        state: &State,
        removals: &[(String, String)],
        out: &mut Vec<CursorRow>,
    ) {
        let Some(table) = &state.spaces else {
            return;
        };
        for (uuid, cursor) in &table.cursors {
            if space_finalized(cursor) || space_inbound_only(cursor) {
                continue;
            }
            out.push(CursorRow {
                kind: KIND_SPACE,
                identity: uuid.as_bytes().to_vec(),
                server_id: cursor.entity_id.clone().filter(|i| !i.is_empty()),
                server_version: cursor.version,
                server_payload: cursor
                    .server
                    .as_ref()
                    .map(|b| legacy_sync::envelope(KIND_SPACE as u32, b)),
                reconciled_payload: cursor
                    .reconciled
                    .as_ref()
                    .map(|b| legacy_sync::envelope(KIND_SPACE as u32, b)),
                pending_delete: cursor.pending_delete,
                delete_rejections: cursor.delete_reject_rounds,
                ..CursorRow::default()
            });
        }
        for (uuid, cursor) in &table.profile_cursors {
            // An owed removal from the account is carried as the core's
            // command leaves it: the cursor owes the tombstone.
            let removed = removals.iter().any(|(_, global)| global == uuid);
            if profile_finalized(cursor)
                || profile_inbound_only(cursor)
                || (!removed
                    && state
                        .deletion_intents
                        .as_ref()
                        .is_some_and(|i| i.contains_key(uuid)))
            {
                continue;
            }
            out.push(CursorRow {
                kind: KIND_PROFILE,
                identity: uuid.as_bytes().to_vec(),
                server_id: cursor.entity_id.clone().filter(|i| !i.is_empty()),
                server_version: cursor.version,
                server_payload: cursor
                    .server
                    .as_ref()
                    .map(|b| legacy_sync::envelope(KIND_PROFILE as u32, b)),
                reconciled_payload: cursor
                    .reconciled
                    .as_ref()
                    .map(|b| legacy_sync::envelope(KIND_PROFILE as u32, b)),
                baseline_local_name: cursor.local_name_at_baseline.clone(),
                converged_local_name: cursor.converged_local_name.clone(),
                pending_delete: cursor.pending_delete || removed,
                delete_rejections: cursor.delete_reject_rounds,
                deleted_before_publish: cursor.deleted_before_publish == Some(true),
                ..CursorRow::default()
            });
        }
    }
}

/// The Profiles that the legacy client took out of the account while the
/// tombstone of their account Profile is still owed ([`SyncPlan::removals`]),
/// of the export's present Profiles given as `(local ID, kept for the
/// agents)`: one with the agents' mark (never `Default`), a `detached:` intent
/// that names it, and a Profile cursor that is published and holds neither a
/// deletion nor a tombstone of the account. The mapping, which the legacy
/// client keeps until its retention, is not read: the planner refuses it and
/// the normalization drops it. One that was never published owes nothing:
/// the legacy client ends it locally, and so does the import. The verifier
/// reads the same rule (`legacy_verify`).
pub fn owed_removals<'p>(
    state: &State,
    profiles: impl IntoIterator<Item = (&'p str, bool)>,
) -> Vec<(String, String)> {
    let (Some(intents), Some(table)) = (&state.deletion_intents, &state.spaces) else {
        return Vec::new();
    };
    let kept: BTreeSet<&str> = profiles
        .into_iter()
        .filter(|(local, agents)| *agents && *local != "Default")
        .map(|(local, _)| local)
        .collect();
    let mut out: Vec<(String, String)> = intents
        .iter()
        .filter_map(|(global, entry)| {
            let local = entry.strip_prefix(legacy_sync::DETACHED_PREFIX)?;
            let cursor = table.profile_cursors.get(global)?;
            (kept.contains(local)
                && !profile_finalized(cursor)
                && !cursor.pending_tombstone
                && cursor.entity_id.as_deref().is_some_and(|id| !id.is_empty())
                && cursor.version > 0)
                .then(|| (local.to_owned(), global.clone()))
        })
        .collect();
    out.sort();
    out
}

/// Whether the legacy client's Profile deletion intents name the account
/// Profile `global` with the local Profile `local` (C7).
pub fn intended(state: &State, global: &str, local: &str) -> bool {
    state
        .deletion_intents
        .as_ref()
        .is_some_and(|i| i.get(global).is_some_and(|l| l == local))
}

/// Whether the legacy client's deletion journal names the account Profile
/// `global` as one that left the account while the local Profile `local`
/// stays on the device ([`legacy_sync::DETACHED_PREFIX`]).
pub fn detached(state: &State, global: &str, local: &str) -> bool {
    state.deletion_intents.as_ref().is_some_and(|i| {
        i.get(global)
            .and_then(|l| l.strip_prefix(legacy_sync::DETACHED_PREFIX))
            == Some(local)
    })
}

/// A Space the legacy client knew as deleted, hidden or purged (P4).
pub fn space_finalized(cursor: &SpaceCursor) -> bool {
    cursor.deleted_at_ms.is_some() || cursor.hidden || cursor.purged_at_ms.is_some()
}
fn space_inbound_only(cursor: &SpaceCursor) -> bool {
    cursor.entity_id.as_deref().unwrap_or("").is_empty()
        && cursor.reconciled.is_none()
        && cursor.server.is_none()
        && cursor.pending_projection.is_none()
}
/// A Profile the legacy client knew as deleted or purged (P4).
pub fn profile_finalized(cursor: &ProfileCursor) -> bool {
    cursor.deleted_at_ms.is_some() || cursor.purged_at_ms.is_some()
}
fn profile_inbound_only(cursor: &ProfileCursor) -> bool {
    cursor.entity_id.as_deref().unwrap_or("").is_empty()
        && cursor.reconciled.is_none()
        && cursor.server.is_none()
        && cursor.pending_projection.is_none()
}
