//! The verifier's own expectation of the legacy sync state's rows (M6-4).
//! It reads the legacy parts with `legacy_sync` (the decoders witnessed by
//! the Mac client's own encoding) and derives, apart from the planner, which
//! items are published, which cursors and mappings the target must hold, the
//! form of the target and its enrollment and `sync_state`.
//!
//! What the build derives from a declared stamp or from the legacy snapshot
//! rule (the stamps of a published item's local change, ruling R6) is
//! checked here by bounds, not recomputed: a carried cursor's
//! `pending_outbound` must decode as an entity of the cursor's kind and
//! identity.
use super::*;
use crate::legacy_sync::{self, OwnedCursor, OwnedKind};
use crate::wire::{EntityKind, Message, PhiEntity};

/// A wildcard cell of an expected row: any value that [`outbound_ok`]
/// accepts.
pub(super) const ANY_OUTBOUND: &str = "\u{0}any outbound";
/// The outbound of a carried create whose answer is unknown: present, an
/// entity of the cursor's kind.
pub(super) const AWAITING_OUTBOUND: &str = "\u{0}awaiting outbound";

pub(super) struct Expect {
    pub active: bool,
    /// Local IDs (tab GUIDs, rule IDs, Space IDs) that a carried cursor
    /// claims.
    pub published: BTreeSet<String>,
    /// Local Space IDs that the legacy client knew as deleted, hidden or
    /// purged.
    pub withheld: BTreeSet<String>,
    pub cursors: Vec<Row>,
    pub profile_mappings: Vec<Row>,
    pub space_mappings: Vec<Row>,
    /// `(deviceKeyID, the record's JSON, inactive)`.
    pub enrollment: Option<(String, Vec<u8>, bool)>,
    pub birthday: Cell,
    pub acceptance: i64,
    pub had: [bool; 6],
    /// The `(cursor kind, identity)` of each carried pending deletion of a
    /// bookmark, folder or Pin, which takes the record of a local deletion.
    pub deletions: Vec<(i64, Vec<u8>)>,
    /// `(local Profile ID, global UUID)` of each carried removal from the
    /// account (`legacy_import::sync::owed_removals`).
    pub removals: Vec<(String, String)>,
}

fn finalized(c: &OwnedCursor) -> bool {
    c.deleted_at_ms.is_some() && !c.pending_delete
}
fn inbound_only(c: &OwnedCursor) -> bool {
    c.entity_id.is_empty() && c.reconciled.is_none() && c.server.is_none() && !c.pending_delete
}
fn blob(b: &Option<Vec<u8>>) -> Cell {
    b.clone().map_or(Cell::Null, Cell::Blob)
}
fn opt_text(s: &Option<String>) -> Cell {
    s.clone().map_or(Cell::Null, Cell::Text)
}
fn wrap(kind: u32, b: &Option<Vec<u8>>) -> Cell {
    b.as_ref()
        .map_or(Cell::Null, |b| Cell::Blob(legacy_sync::envelope(kind, b)))
}

/// The expectation of an export with legacy sync state; `None` for a store
/// that never synced (or a state the build refuses).
pub(super) fn expect(records: &[Record]) -> Option<Expect> {
    let state = legacy_sync::read(records).ok()?;
    if !state.any() {
        return None;
    }
    let marker = state.marker.as_ref();
    let cleanup = marker.is_some_and(|m| {
        m.removal_pending == Some(true)
            || m.requires_reconfiguration == Some(true)
            || m.reset_operation_id.is_some()
    });
    let enrollment = state.enrollment.as_ref();
    let paired = enrollment.is_some_and(|e| {
        e.version == 1
            && legacy_sync::device_key_id(&e.device_key_id)
            && e.paired
            && e.recovery_confirmation_required != Some(true)
    });
    let active = paired && !cleanup && state.local_reset.is_none();
    let record_json = records.iter().find_map(|r| match &r.body {
        Body::Default(d)
            if d.domain == DefaultsDomain::Account && d.key == legacy_sync::ENROLLMENT_KEY =>
        {
            match plist::decode(&d.value) {
                Ok(plist::Value::Data(bytes)) => Some(bytes),
                _ => None,
            }
        }
        _ => None,
    });
    let inactive = !active
        && !cleanup
        && state.local_reset.is_none()
        && enrollment.is_some_and(|e| {
            e.version == 1
                && legacy_sync::device_key_id(&e.device_key_id)
                && e.recovery_confirmation_required == Some(true)
        });
    let mut out = Expect {
        active,
        published: BTreeSet::new(),
        withheld: BTreeSet::new(),
        deletions: Vec::new(),
        removals: Vec::new(),
        cursors: Vec::new(),
        profile_mappings: Vec::new(),
        space_mappings: Vec::new(),
        enrollment: (active || inactive).then(|| {
            let e = enrollment.expect("an enrollment");
            (
                e.device_key_id.clone(),
                record_json.unwrap_or_default(),
                inactive,
            )
        }),
        birthday: marker
            .map(|m| m.store_birthday.clone())
            .filter(|b| !b.is_empty())
            .map_or(Cell::Null, Cell::Text),
        acceptance: state
            .spaces
            .as_ref()
            .map_or(0, |t| t.inbound_acceptance_version),
        had: [false; 6],
    };
    let profiles: BTreeMap<String, String> = state.profile_mappings.clone().unwrap_or_default();
    let spaces: BTreeMap<String, String> = state.space_mappings.clone().unwrap_or_default();
    // Withheld Spaces: mapped, with a legacy cursor deleted, hidden or purged.
    if let Some(table) = &state.spaces {
        for (local, global) in &spaces {
            if table
                .cursors
                .get(global)
                .is_some_and(|c| c.deleted_at_ms.is_some() || c.hidden || c.purged_at_ms.is_some())
            {
                out.withheld.insert(local.clone());
            }
        }
    }
    if !active {
        return Some(out);
    }
    // The removals that the legacy client owed, read by the planner's rule
    // from the export's Profiles and the device's agents' marks.
    let marks = crate::legacy_agent_profiles::Marks::of(records);
    out.removals = crate::legacy_import::sync::owed_removals(
        &state,
        records.iter().filter_map(|r| match &r.body {
            Body::MacProfile(p) => Some((
                p.profile_id.as_str(),
                marks.agent(&p.profile_id, p.display_name.as_deref().unwrap_or("")),
            )),
            _ => None,
        }),
    );
    for (local, global) in &profiles {
        // The mapping of a gone Profile whose deletion waits for publication
        // is evidence only (C7).
        let present = records
            .iter()
            .any(|r| matches!(&r.body, Body::MacProfile(p) if &p.profile_id == local));
        if !present && crate::legacy_import::sync::intended(&state, global, local) {
            continue;
        }
        out.profile_mappings.push(row(&[
            ("local_id", Cell::Text(local.clone())),
            ("global_uuid", Cell::Blob(global.as_bytes().to_vec())),
            ("provenance", Cell::Integer(1)),
        ]));
    }
    for (local, global) in &spaces {
        out.space_mappings.push(row(&[
            ("local_ref_kind", Cell::Integer(1)),
            ("local_ref_id", Cell::Text(local.clone())),
            ("global_uuid", Cell::Blob(global.as_bytes().to_vec())),
            ("provenance", Cell::Integer(1)),
        ]));
    }
    // The rows' sync identities as the export holds them.
    let mut bookmark_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut rule_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut deleted_rule_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut pins: Vec<(String, String, i64, String)> = Vec::new();
    for record in records {
        match &record.body {
            Body::MacTab(t) if matches!(t.kind, 2 | 3) => {
                if let Some(id) = &t.sync_id {
                    bookmark_ids.insert(id.clone(), t.guid.clone());
                }
            }
            Body::MacTab(t) if t.kind == 1 => {
                if let Some(lineage) = &t.pin_lineage_id {
                    pins.push((t.guid.clone(), lineage.clone(), 0, String::new()));
                }
            }
            Body::MacUrlRule(r) => {
                // A deleted rule's cursor claims its row no more.
                if let Some(id) = &r.sync_id {
                    if r.deleted_date.is_none() {
                        rule_ids.insert(id.clone(), r.id.clone());
                    } else {
                        deleted_rule_ids.insert(id.clone(), r.id.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let _ = &pins;
    for kind in OwnedKind::ALL {
        let Some(table) = &state.owned[kind as usize] else {
            continue;
        };
        for (key, c) in table {
            if finalized(c) || inbound_only(c) {
                continue;
            }
            let (code, identity, claim) = match kind {
                OwnedKind::Bookmarks => {
                    (3, key.as_bytes().to_vec(), bookmark_ids.get(key).cloned())
                }
                OwnedKind::UrlRules => (5, key.as_bytes().to_vec(), rule_ids.get(key).cloned()),
                OwnedKind::Pins => {
                    let Some((lineage, owner)) = key.rsplit_once(':') else {
                        continue;
                    };
                    let wire_owner = if owner == "app" {
                        crate::wire::PinOwner::App
                    } else if profiles.values().any(|g| g == owner) {
                        crate::wire::PinOwner::Profile(owner.to_owned())
                    } else {
                        crate::wire::PinOwner::Space(owner.to_owned())
                    };
                    let Ok(k) = crate::pin_identity::Key::new(lineage.to_owned(), wire_owner)
                    else {
                        continue;
                    };
                    (
                        4,
                        k.encode(),
                        pin_claim(records, lineage, owner, &profiles, &spaces),
                    )
                }
            };
            if claim.is_none() && !c.pending_delete {
                continue;
            }
            if let Some(local) = &claim {
                out.published.insert(local.clone());
            }
            if c.pending_delete && claim.is_none() {
                if code == 5 {
                    if let Some(local) = deleted_rule_ids.get(key) {
                        out.published.insert(local.clone());
                    }
                } else {
                    out.deletions.push((code, identity.clone()));
                }
            }
            let mut r = row(&[
                ("kind", Cell::Integer(code)),
                ("identity", Cell::Blob(identity)),
                (
                    "server_id",
                    opt_text(&Some(c.entity_id.clone()).filter(|e| !e.is_empty())),
                ),
                ("server_version", Cell::Integer(c.version)),
                ("server_payload", blob(&c.server)),
                ("reconciled_payload", blob(&c.reconciled)),
                (
                    "server_provenance",
                    if c.server.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                (
                    "reconciled_provenance",
                    if c.reconciled.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                ("comparison_version", Cell::Integer(1)),
                ("deleted_at_ms", Cell::Null),
                ("delete_decided_at", Cell::Null),
                ("local_claim", opt_text(&claim)),
                (
                    "owner_uuid",
                    if code == 4 {
                        key.rsplit_once(':')
                            .map_or(Cell::Null, |(_, o)| Cell::Blob(o.as_bytes().to_vec()))
                    } else {
                        c.owner_uuid
                            .as_ref()
                            .map_or(Cell::Null, |o| Cell::Blob(o.as_bytes().to_vec()))
                    },
                ),
                (
                    "pending_partner_lineage",
                    c.pending_partner_lineage
                        .as_ref()
                        .map_or(Cell::Null, |o| Cell::Blob(o.as_bytes().to_vec())),
                ),
                ("pending_delete", Cell::Integer(i64::from(c.pending_delete))),
                (
                    "delete_decided_at",
                    if c.pending_delete && c.delete_decided_at_ms != 0 {
                        Cell::Integer(c.delete_decided_at_ms)
                    } else {
                        Cell::Null
                    },
                ),
                ("delete_rejections", Cell::Integer(c.delete_reject_rounds)),
                (
                    "rekey_rejections",
                    Cell::Integer(c.rekey_reject_rounds.unwrap_or(0)),
                ),
            ]);
            if code == 3 {
                r.insert("pending_outbound".into(), Cell::Text(ANY_OUTBOUND.into()));
            }
            out.cursors.push(r);
        }
    }
    // A bookmark or folder with a sync identity that no carried cursor
    // claims is carried as a create whose answer is unknown: a claimed
    // cursor with the containing Space's identity as its owner, no server
    // association and the row's projection as its outbound (import as shown).
    let claimed: BTreeSet<Cell> = out
        .cursors
        .iter()
        .filter(|r| r.get("kind") == Some(&Cell::Integer(3)))
        .filter_map(|r| r.get("local_claim").cloned())
        .collect();
    for record in records {
        let Body::MacTab(t) = &record.body else {
            continue;
        };
        let (true, Some(id)) = (matches!(t.kind, 2 | 3), &t.sync_id) else {
            continue;
        };
        if claimed.contains(&Cell::Text(t.guid.clone())) {
            continue;
        }
        let owner = match t.space_id.as_deref() {
            Some("default-space") => Some("default-space".to_owned()),
            Some(local) => spaces.get(local).cloned(),
            None => None,
        };
        let Some(owner) = owner else { continue };
        out.cursors.push(row(&[
            ("kind", Cell::Integer(3)),
            ("identity", Cell::Blob(id.as_bytes().to_vec())),
            ("server_id", Cell::Null),
            ("server_version", Cell::Integer(0)),
            ("server_payload", Cell::Null),
            ("reconciled_payload", Cell::Null),
            ("server_provenance", Cell::Null),
            ("reconciled_provenance", Cell::Null),
            ("comparison_version", Cell::Integer(1)),
            ("deleted_at_ms", Cell::Null),
            ("local_claim", Cell::Text(t.guid.clone())),
            ("owner_uuid", Cell::Blob(owner.into_bytes())),
            ("pending_partner_lineage", Cell::Null),
            ("pending_delete", Cell::Integer(0)),
            ("delete_decided_at", Cell::Null),
            ("delete_rejections", Cell::Integer(0)),
            ("rekey_rejections", Cell::Integer(0)),
            ("pending_outbound", Cell::Text(AWAITING_OUTBOUND.into())),
        ]));
    }
    if let Some(table) = &state.spaces {
        out.had = [
            false,
            table.had_records,
            table.bookmarks_had_records,
            table.pins_had_records,
            table.url_rules_had_records,
            !table.profile_cursors.is_empty(),
        ];
        for (uuid, c) in &table.cursors {
            if c.deleted_at_ms.is_some() || c.hidden || c.purged_at_ms.is_some() {
                continue;
            }
            if c.entity_id.as_deref().unwrap_or("").is_empty()
                && c.reconciled.is_none()
                && c.server.is_none()
                && c.pending_projection.is_none()
            {
                continue;
            }
            // The default Space is claimed by its reserved identity, which
            // is its local ID; it has no mapping.
            let default = uuid == DEFAULT_SPACE
                && records
                    .iter()
                    .any(|r| matches!(&r.body, Body::MacSpace(s) if s.space_id == DEFAULT_SPACE));
            let claim = spaces
                .iter()
                .find(|(_, g)| *g == uuid)
                .map(|(l, _)| l.clone())
                .or_else(|| default.then(|| DEFAULT_SPACE.to_owned()));
            if let Some(local) = &claim {
                out.published.insert(local.clone());
            }
            out.cursors.push(row(&[
                ("kind", Cell::Integer(2)),
                ("identity", Cell::Blob(uuid.as_bytes().to_vec())),
                (
                    "server_id",
                    opt_text(&c.entity_id.clone().filter(|e| !e.is_empty())),
                ),
                ("server_version", Cell::Integer(c.version)),
                ("server_payload", wrap(2, &c.server)),
                ("reconciled_payload", wrap(2, &c.reconciled)),
                (
                    "server_provenance",
                    if c.server.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                (
                    "reconciled_provenance",
                    if c.reconciled.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                ("comparison_version", Cell::Integer(1)),
                ("deleted_at_ms", Cell::Null),
                ("delete_decided_at", Cell::Null),
                ("local_claim", opt_text(&claim)),
                ("pending_outbound", Cell::Text(ANY_OUTBOUND.into())),
                ("pending_delete", Cell::Integer(i64::from(c.pending_delete))),
                ("delete_rejections", Cell::Integer(c.delete_reject_rounds)),
            ]));
        }
        for (uuid, c) in &table.profile_cursors {
            // A Profile that a deletion intent names takes no carried cursor
            // (C7): the replay delivers it again. A carried removal from the
            // account keeps its cursor as the core's command leaves it: the
            // tombstone owed, no claim, no baseline name, no outbound.
            let removed = out.removals.iter().any(|(_, g)| g == uuid);
            if c.deleted_at_ms.is_some()
                || c.purged_at_ms.is_some()
                || (!removed
                    && state
                        .deletion_intents
                        .as_ref()
                        .is_some_and(|i| i.contains_key(uuid)))
            {
                continue;
            }
            if c.entity_id.as_deref().unwrap_or("").is_empty()
                && c.reconciled.is_none()
                && c.server.is_none()
                && c.pending_projection.is_none()
            {
                continue;
            }
            let claim = profiles
                .iter()
                .find(|(_, g)| *g == uuid)
                .map(|(l, _)| l.clone());
            // The local name at the baseline: the recorded one, or the
            // Profile's current name where none was recorded; a current name
            // that differs from a recorded one is a rename that the outbound
            // projection carries (checked by its kind only).
            let current = claim.as_ref().and_then(|local| {
                records.iter().find_map(|r| match &r.body {
                    Body::MacProfile(p) if &p.profile_id == local => {
                        Some(p.display_name.clone().unwrap_or_default())
                    }
                    _ => None,
                })
            });
            let renamed = match (&c.local_name_at_baseline, &current) {
                (Some(recorded), Some(current)) => {
                    recorded != current
                        && c.reconciled.is_some()
                        && !(c.pending_projection.is_some()
                            && c.converged_local_name.as_ref() == Some(current))
                }
                _ => false,
            };
            let baseline_name = match (&c.local_name_at_baseline, &current) {
                (Some(recorded), _) => Some(recorded.clone()),
                (None, Some(current)) => Some(current.clone()),
                (None, None) => None,
            };
            let (claim, renamed, baseline_name) = if removed {
                (None, false, None)
            } else {
                (claim, renamed, baseline_name)
            };
            out.cursors.push(row(&[
                ("kind", Cell::Integer(6)),
                ("identity", Cell::Blob(uuid.as_bytes().to_vec())),
                (
                    "server_id",
                    opt_text(&c.entity_id.clone().filter(|e| !e.is_empty())),
                ),
                ("server_version", Cell::Integer(c.version)),
                ("server_payload", wrap(6, &c.server)),
                ("reconciled_payload", wrap(6, &c.reconciled)),
                (
                    "server_provenance",
                    if c.server.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                (
                    "reconciled_provenance",
                    if c.reconciled.is_some() {
                        Cell::Integer(1)
                    } else {
                        Cell::Null
                    },
                ),
                ("comparison_version", Cell::Integer(1)),
                ("deleted_at_ms", Cell::Null),
                ("delete_decided_at", Cell::Null),
                ("local_claim", opt_text(&claim)),
                (
                    "pending_outbound",
                    if renamed {
                        Cell::Text(ANY_OUTBOUND.into())
                    } else if removed {
                        Cell::Null
                    } else {
                        wrap(6, &c.pending_projection)
                    },
                ),
                ("baseline_local_name", opt_text(&baseline_name)),
                ("converged_local_name", opt_text(&c.converged_local_name)),
                (
                    "pending_delete",
                    Cell::Integer(i64::from(c.pending_delete || removed)),
                ),
                ("delete_rejections", Cell::Integer(c.delete_reject_rounds)),
                (
                    "deleted_before_publish",
                    Cell::Integer(i64::from(c.deleted_before_publish == Some(true))),
                ),
            ]));
        }
    }
    Some(out)
}

/// The Pin row that the legacy cursor key names: the row's lineage equals the
/// wire lineage as the legacy client compares them (lowercased), and its
/// owner is the key's owner.
fn pin_claim(
    records: &[Record],
    lineage: &str,
    owner: &str,
    profiles: &BTreeMap<String, String>,
    spaces: &BTreeMap<String, String>,
) -> Option<String> {
    records.iter().find_map(|r| match &r.body {
        Body::MacTab(t) if t.kind == 1 => {
            let l = t.pin_lineage_id.as_deref()?;
            if !crate::pin_identity::local_lineages_equal(l, lineage) {
                return None;
            }
            let space_global = |s: &String| spaces.get(s).cloned().unwrap_or_else(|| s.clone());
            let owned = match owner {
                "app" => t.profile_id.is_none() && t.space_id.is_none(),
                o => {
                    t.space_id
                        .as_ref()
                        .map(space_global)
                        .is_some_and(|g| g == o)
                        || (t.space_id.is_none()
                            && t.profile_id
                                .as_ref()
                                .and_then(|p| profiles.get(p))
                                .is_some_and(|g| g == o))
                }
            };
            owned.then(|| t.guid.clone())
        }
        _ => None,
    })
}

fn row(cells: &[(&str, Cell)]) -> Row {
    cells
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

/// A carried cursor's `pending_outbound`: absent, or an entity of the
/// cursor's kind.
pub(super) fn outbound_ok(kind: &Cell, actual: &Cell) -> bool {
    match actual {
        Cell::Null => true,
        Cell::Blob(bytes) => matches!(
            (kind, PhiEntity::decode(bytes).map(|e| e.kind)),
            (Cell::Integer(2), Ok(Some(EntityKind::Space(_))))
                | (Cell::Integer(3), Ok(Some(EntityKind::Bookmark(_))))
                | (Cell::Integer(6), Ok(Some(EntityKind::Profile(_))))
        ),
        _ => false,
    }
}

/// The sync tables of the target against the expectation.
pub(super) fn check(v: &mut Verifier<'_>, x: &Expect, source_schema: i64) {
    let _ = source_schema;
    for (table, expected) in [
        ("profile_mappings", &x.profile_mappings),
        ("space_mappings", &x.space_mappings),
    ] {
        let stored = v.rows(table);
        if stored.len() != expected.len() {
            v.miss(table, "row");
        }
        for e in expected {
            let found = stored
                .iter()
                .any(|s| e.iter().all(|(k, c)| s.get(k) == Some(c)));
            if !found {
                v.miss(table, "row");
            }
        }
    }
    // One record of a local deletion for each carried pending deletion of a
    // bookmark, folder or Pin (kinds 20 and 24), and the enrollment's.
    let all = v.rows("lifecycle_journals");
    let deletions: Vec<_> = all
        .iter()
        .filter(|j| matches!(j.get("kind"), Some(Cell::Integer(20 | 24))))
        .collect();
    let mut expected: Vec<(i64, Vec<u8>)> = x
        .deletions
        .iter()
        .map(|(kind, identity)| (if *kind == 3 { 20 } else { 24 }, identity.clone()))
        .collect();
    let mut found: Vec<(i64, Vec<u8>)> = deletions
        .iter()
        .filter_map(|j| match (j.get("kind"), j.get("target_identity")) {
            (Some(Cell::Integer(k)), Some(Cell::Blob(i))) => Some((*k, i.clone())),
            _ => None,
        })
        .collect();
    expected.sort();
    found.sort();
    if found != expected || found.len() != deletions.len() {
        v.miss("lifecycle_journals", "row");
    }
    // One record of each carried removal from the account (kind 43), named
    // by its local Profile.
    let removals: Vec<_> = all
        .iter()
        .filter(|j| j.get("kind") == Some(&Cell::Integer(43)))
        .collect();
    let mut wanted: Vec<Cell> = x
        .removals
        .iter()
        .map(|(local, _)| Cell::Blob(local.as_bytes().to_vec()))
        .collect();
    let mut named: Vec<Cell> = removals
        .iter()
        .filter_map(|j| j.get("target_identity").cloned())
        .collect();
    wanted.sort();
    named.sort();
    if wanted != named || named.len() != removals.len() {
        v.miss("lifecycle_journals", "row");
    }
    let journals: Vec<_> = all
        .iter()
        .filter(|j| !matches!(j.get("kind"), Some(Cell::Integer(20 | 24 | 43))))
        .collect();
    match &x.enrollment {
        Some((device, json, _)) => {
            let ok = journals.len() == 1
                && journals[0].get("kind") == Some(&Cell::Integer(41))
                && journals[0].get("target_identity")
                    == Some(&Cell::Blob(device.as_bytes().to_vec()))
                && matches!(journals[0].get("evidence"), Some(Cell::Blob(e))
                    if e.windows(json.len().max(1)).any(|w| w == json.as_slice()));
            if !ok {
                v.miss("lifecycle_journals", "row");
            }
        }
        None => {
            for _ in journals {
                v.miss("lifecycle_journals", "row");
            }
        }
    }
    let state = v.rows("sync_state");
    let kinds = v.rows("kind_sync_state");
    if x.active {
        let ok = state.len() == 1 && {
            let s = &state[0];
            s.get("marker") == Some(&Cell::Null)
                && s.get("birthday") == Some(&x.birthday)
                && s.get("enrollment_epoch") == Some(&Cell::Integer(1))
                && s.get("replay_in_progress") == Some(&Cell::Integer(1))
                && s.get("full_replay_complete") == Some(&Cell::Integer(0))
                && s.get("replay_generation") == Some(&Cell::Integer(1))
                && s.get("inbound_acceptance_version") == Some(&Cell::Integer(x.acceptance))
                && s.get("imported_format_versions") == Some(&Cell::Null)
                && matches!(s.get("enrollment_token"), Some(Cell::Blob(_)))
        };
        if !ok {
            v.miss("sync_state", "row");
        }
        let ok = kinds.len() == 6
            && kinds.iter().all(|k| {
                let kind = match k.get("kind") {
                    Some(Cell::Integer(n)) if (1..=6).contains(n) => *n,
                    _ => return false,
                };
                k.get("enabled") == Some(&Cell::Integer(1))
                    && k.get("replay_required") == Some(&Cell::Integer(1))
                    && k.get("had_records")
                        == Some(&Cell::Integer(i64::from(x.had[(kind - 1) as usize])))
            });
        if !ok {
            v.miss("kind_sync_state", "row");
        }
    } else {
        for _ in state {
            v.miss("sync_state", "row");
        }
        for _ in kinds {
            v.miss("kind_sync_state", "row");
        }
        // Form A's evidence row.
        if v.extension("mac-sync", b"", "setupNotActive").is_none() {
            v.miss("legacy_extensions", "setupNotActive");
        }
    }
}

/// Whether `stored` holds the register `key` as a derived seed of `value`:
/// the value, stamp 0, adoption 0, not projected, no intent, held value or
/// stand-in.
fn seeded(stored: &[Row], key: &str, value: &crate::wire::Scalar) -> bool {
    use crate::wire::Scalar;
    let Some(row) = stored
        .iter()
        .find(|r| r.get("key") == Some(&Cell::Text(key.into())))
    else {
        return false;
    };
    let (kind, column, cell) = match value {
        Scalar::Bool(b) => (1, "bool_value", Cell::Integer(i64::from(*b))),
        Scalar::Int(i) => (2, "integer_value", Cell::Integer(*i)),
        Scalar::String(s) => (3, "text_value", Cell::Text(s.clone())),
    };
    row.get("value_kind") == Some(&Cell::Integer(kind))
        && row.get(column) == Some(&cell)
        && row.get("stamp") == Some(&Cell::Integer(0))
        && row.get("adoption_state") == Some(&Cell::Integer(0))
        && row.get("applicability") == Some(&Cell::Integer(0))
        && ["pending_intent", "held_remote", "stand_in"]
            .iter()
            .all(|c| row.get(*c).is_none_or(|cell| *cell == Cell::Null))
}

/// The legacy settings (M6-4, rulings R6 and R9; the owner's decision of
/// 2026-12-03 on question 2), apart from the planner: a proven account's
/// registers, or the device's values as derived seeds beside the typed
/// evidence of every device entry.
/// Returns the expected settings cursor (active form only) for the caller's
/// cursor comparison.
pub(super) fn settings(v: &mut Verifier<'_>, records: &[Record], active: bool) -> Option<Row> {
    use crate::wire::{Scalar, SettingEntity, SettingValue};
    let decoded = |key: &str| {
        records.iter().find_map(|r| match &r.body {
            Body::Default(d) if d.domain == DefaultsDomain::Device && d.key == key => {
                plist::decode(&d.value).ok()
            }
            _ => None,
        })
    };
    let account = v
        .rows("store_meta")
        .first()
        .and_then(|m| m.get("account_storage_id").cloned());
    let proven = matches!(
        (decoded("phi.sync.cursorAccount"), &account),
        (Some(plist::Value::String(a)), Some(Cell::Text(b))) if a == *b
    );
    if !proven {
        for record in records {
            if let Body::Default(d) = &record.body
                && d.domain == DefaultsDomain::Device
            {
                let kept = v
                    .extension("mac-device-defaults", d.key.as_bytes(), "value")
                    .is_some_and(|row| row.get("raw_value") == Some(&Cell::Blob(d.value.clone())));
                if !kept {
                    v.miss("legacy_extensions", "mac-device-defaults");
                }
            }
        }
        // The owner's decision of 2026-12-03 (question 2), the
        // coordinator's reading: every ordinary preference is a derived
        // seed of the device's value, or of the key's default when the
        // device holds none the key accepts.
        let stored = v.rows("setting_values");
        let mut expected = 0;
        for key in crate::settings::ALL {
            if key.ownership() != crate::settings::Ownership::Preference {
                continue;
            }
            let device = match decoded(key.as_str()) {
                Some(plist::Value::Bool(b)) => Some(Scalar::Bool(b)),
                Some(plist::Value::Integer(i)) => Some(Scalar::Int(i)),
                Some(plist::Value::String(s)) => Some(Scalar::String(s)),
                _ => None,
            };
            let Some(value) = device
                .filter(|s| key.accepts(s))
                .or_else(|| key.default_value())
            else {
                continue;
            };
            expected += 1;
            if !seeded(stored, key.as_str(), &value) {
                v.miss("setting_values", key.as_str());
            }
        }
        if stored.len() != expected {
            v.miss("setting_values", "row");
        }
        return None;
    }
    let adopted = matches!(
        decoded("phi.sync.hasAdopted"),
        Some(plist::Value::Bool(true))
    );
    let integer = |key: &str| match decoded(key) {
        Some(plist::Value::Integer(i)) => Some(i),
        _ => None,
    };
    let last = match decoded("phi.sync.lastEntity") {
        Some(plist::Value::Data(b)) => Some(b),
        _ => None,
    };
    let baseline = last
        .as_ref()
        .and_then(|b| SettingEntity::decode(b).ok())
        .unwrap_or_default();
    let stored = v.rows("setting_values");
    let mut expected = 0;
    // The registers as the plan derives them, for the rule of the carried
    // baseline (`settings_import::baseline_carried`); a declared stamp is
    // never an established register's.
    let mut registers: Vec<(String, Option<Scalar>, i64, i64)> = Vec::new();
    for key in crate::settings::ALL {
        if key.ownership() != crate::settings::Ownership::Preference {
            continue;
        }
        let name = key.as_str();
        let scalar = match decoded(name) {
            Some(plist::Value::Bool(b)) => Scalar::Bool(b),
            Some(plist::Value::Integer(i)) => Scalar::Int(i),
            Some(plist::Value::String(s)) => Scalar::String(s),
            Some(_) => continue,
            // No persistent value: the default as a derived seed (the
            // coordinator's ruling of 2026-12-03).
            None => {
                if let Some(value) = key.default_value() {
                    expected += 1;
                    registers.push((name.to_owned(), Some(value.clone()), 0, 0));
                    if !seeded(stored, name, &value) {
                        v.miss("setting_values", name);
                    }
                }
                continue;
            }
        };
        expected += 1;
        let Some(row) = stored
            .iter()
            .find(|r| r.get("key") == Some(&Cell::Text(name.into())))
        else {
            v.miss("setting_values", name);
            continue;
        };
        let value_ok = match &scalar {
            Scalar::Bool(b) => row.get("bool_value") == Some(&Cell::Integer(i64::from(*b))),
            Scalar::Int(i) => row.get("integer_value") == Some(&Cell::Integer(*i)),
            Scalar::String(s) => row.get("text_value") == Some(&Cell::Text(s.clone())),
        };
        let stamp = match row.get("stamp") {
            Some(Cell::Integer(s)) => *s,
            _ => -1,
        };
        let adoption = row.get("adoption_state").cloned();
        let current = SettingValue {
            value: Some(scalar),
            ..SettingValue::default()
        };
        let ts = integer(&format!("{name}.phiSyncTs")).filter(|t| *t > 0);
        let same = match decoded(&format!("{name}.phiSyncVal")) {
            Some(plist::Value::Data(b)) => SettingValue::decode(&b).is_ok_and(|s| {
                crate::merge::value_signature(&s) == crate::merge::value_signature(&current)
            }),
            _ => false,
        };
        let state_ok = if !adopted {
            registers.push((name.to_owned(), current.value.clone(), 0, 0));
            stamp == 0 && adoption == Some(Cell::Integer(0))
        } else if let (Some(ts), true) = (ts, same) {
            let established = baseline.values.get(name).is_some_and(|b| {
                b.updated_at_ms == ts
                    && crate::merge::value_signature(b) == crate::merge::value_signature(&current)
            });
            let state = if established { 2 } else { 3 };
            registers.push((name.to_owned(), current.value.clone(), ts, state));
            stamp == ts && adoption == Some(Cell::Integer(state))
        } else {
            registers.push((name.to_owned(), current.value.clone(), -1, 3));
            // The declared stamp: above the sidecar's stamp (bounds).
            stamp > ts.unwrap_or(0) && adoption == Some(Cell::Integer(3))
        };
        if !value_ok || !state_ok {
            v.miss("setting_values", name);
        }
    }
    if stored.len() != expected {
        v.miss("setting_values", "row");
    }
    let entity = match decoded("phi.sync.entityId") {
        Some(plist::Value::String(s)) if !s.is_empty() => Some(s),
        _ => None,
    };
    let (Some(id), Some(last), true) = (entity, last, active) else {
        return None;
    };
    if !crate::legacy_import::settings_import::baseline_carried(&registers, &baseline) {
        return None;
    }
    let wrapped = Cell::Blob(legacy_sync::envelope(1, &last));
    Some(row(&[
        ("kind", Cell::Integer(1)),
        ("identity", Cell::Blob(b"phi-settings".to_vec())),
        ("local_claim", Cell::Null),
        ("server_id", Cell::Text(id)),
        (
            "server_version",
            Cell::Integer(integer("phi.sync.version").unwrap_or(0)),
        ),
        ("server_payload", wrapped.clone()),
        ("reconciled_payload", wrapped),
        ("server_provenance", Cell::Integer(1)),
        ("reconciled_provenance", Cell::Integer(1)),
        ("comparison_version", Cell::Integer(1)),
        ("deleted_at_ms", Cell::Null),
        ("delete_decided_at", Cell::Null),
    ]))
}
