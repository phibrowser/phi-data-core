//! The local state of the published items of a synced store (M6-4, the
//! coordinator's ruling R6 of 2026-12-02 and its ruling on Spaces and
//! Profiles of the same day; the representation is the implementer's).
//!
//! An item that a carried cursor claims holds, after the import, what the
//! core's own landing of its baseline leaves (the row's stamps and rank from
//! the baseline entity), and, where the legacy client had changed it locally
//! without publishing, the carrier that the core's own local edit leaves:
//!
//! - bookmarks and folders: a content change is the cursor's
//!   `pending_outbound` (the stamped pending carrier that the bookmark
//!   projection reads); a move is the row's location stamp; a reordering is
//!   the row's rank with its stamp;
//! - Pins: a title or URL change is the row's `content_intent`; a
//!   reordering is the row's rank with its stamp;
//! - URL rules: the row's content and target stamps and `pending_local_edit`;
//! - Spaces and Profiles: the legacy client's own stamped outbound projection
//!   (`pendingProjection`) is the cursor's `pending_outbound`, wrapped and
//!   unchanged; a field changed after the last stamping pass is added to it.
//!
//! The stamps follow the legacy snapshot with the baseline as the overwritten
//! stamp (`PhiHybridClock.editStamp`, as `legacy_stamp` implements it and
//! `crates/phi-core/tests/fixtures/owned_stamp.json` records): a field equal to
//! its baseline keeps the baseline's stamp; a changed field takes
//! `editStamp(ms(date), baseline stamp)` with the record's date. Where the
//! legacy client stamps at its next snapshot with its clock and the record
//! has no date (a reordering, a move without a location date, a Space
//! field that lives in the account's defaults), the stamp is the declared
//! intent `t` of the build: the core clock drawn once in the build
//! (`ControlStore::reserve`), counted in [`Published::declared`].
use super::sync::{CursorRow, KIND_BOOKMARK, KIND_PIN, KIND_PROFILE, KIND_RULE, KIND_SPACE};
use super::*;
use crate::legacy_sync::{OwnedKind, State};
use crate::{
    clock, local_intent, merge,
    rank::{self, RankedItem},
    text,
    wire::{EntityKind, Message, PhiEntity, SettingValue, value},
};

/// The state of one published bookmark, folder or Pin row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedTab {
    pub content_stamp: i64,
    pub location_stamp: i64,
    /// The rank value and its stamp.
    pub rank: (String, i64),
    /// A Pin's content intent of a local change.
    pub intent: Option<local_intent::Intents>,
}

/// The state of one published URL rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedRule {
    pub content_stamp: i64,
    pub target_stamp: i64,
    pub rank: Option<(String, i64)>,
    pub pending_local_edit: bool,
}

/// What the import adds to the published items.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Published {
    /// By `tab_rows.local_id`.
    pub tabs: BTreeMap<String, PublishedTab>,
    /// By `url_rules.local_id`.
    pub rules: BTreeMap<String, PublishedRule>,
    /// The rank values at stamp 0 of unpublished items whose siblings were
    /// published: one order per sibling group (replaces M6-4a's own order).
    pub unpublished_ranks: BTreeMap<String, String>,
    /// How many fields took the declared stamp `t`.
    pub declared: u64,
}

fn entity(bytes: &Option<Vec<u8>>) -> Option<EntityKind> {
    PhiEntity::decode(bytes.as_deref()?).ok()?.kind
}

fn string(field: &Option<SettingValue>) -> &str {
    value(field).str()
}

/// `PhiHybridClock.editStamp` of a change made at `date`: the corrected date
/// in milliseconds, above the overwritten stamp.
fn edit(date: Option<LocalTimestamp>, offset: i64, overwritten: i64, now: i64) -> Option<i64> {
    match date {
        Some(date) => Some(clock::edit_stamp(
            clock::corrected(rule_ms(date)?, offset),
            overwritten,
        )),
        None => Some(clock::edit_stamp(now, overwritten)),
    }
}

impl<'a> Planner<'a> {
    /// The published items' state; see the module. `now` is the declared
    /// stamp `t`, `offset` the attributed wall-clock offset (0 otherwise).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn published_state(
        &mut self,
        plan: &mut sync::SyncPlan,
        legacy: &State,
        profiles: &[ProfileRow],
        tabs: &[Option<TabRow>],
        rules: &[RuleRow],
        spaces: &[SpaceRow],
        roots: &BTreeMap<(String, i64, String), RootRow>,
        now: i64,
        offset: i64,
    ) -> Published {
        let mut out = Published::default();
        let root_ids: BTreeSet<&str> = roots.values().map(|r| r.root_id.as_str()).collect();
        let by_id: BTreeMap<&str, &TabRow> = tabs
            .iter()
            .flatten()
            .map(|t| (t.local_id.as_str(), t))
            .collect();
        let space_global = |space: &Option<SpaceRef>| -> Option<String> {
            let local = match space.as_ref()? {
                SpaceRef::Default => DEFAULT_SPACE.to_owned(),
                SpaceRef::Space(id) => id.clone(),
            };
            Some(
                plan.space_mappings
                    .iter()
                    .find(|(_, l, _)| *l == local)
                    .map(|(_, _, g)| g.clone())
                    .unwrap_or(local),
            )
        };
        let claims: BTreeMap<String, usize> = plan
            .cursors
            .iter()
            .enumerate()
            .filter_map(|(i, c)| Some((c.local_claim.clone()?, i)))
            .collect();
        // Sibling groups: bookmarks by parent, Pins by owner, with the
        // baseline ranks of the published members.
        type Members = Vec<(i64, String, Option<String>)>;
        let mut groups: BTreeMap<(i64, String), Members> = BTreeMap::new();
        for row in tabs.iter().flatten() {
            let key = match row.row_kind {
                1 | 2 if !root_ids.contains(row.local_id.as_str()) => {
                    let Some(parent) = &row.parent_id else {
                        continue;
                    };
                    (0, parent.clone())
                }
                3 => {
                    let Some((kind, id)) = &row.pin_owner else {
                        continue;
                    };
                    (1 + kind, id.clone())
                }
                _ => continue,
            };
            let baseline_rank = claims.get(&row.local_id).and_then(|&i| {
                match entity(&plan.cursors[i].reconciled_payload)? {
                    EntityKind::Bookmark(b) => Some(string(&b.rank).to_owned()),
                    EntityKind::PinTab(p) => Some(string(&p.rank).to_owned()),
                    _ => None,
                }
            });
            groups.entry(key).or_default().push((
                row.local_index,
                row.local_id.clone(),
                baseline_rank,
            ));
        }
        let mut ranks: BTreeMap<String, String> = BTreeMap::new();
        for members in groups.values_mut() {
            if !members.iter().any(|(_, _, r)| r.is_some()) {
                continue; // A group without a published member keeps M6-4a.
            }
            members.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
            let order: Vec<RankedItem> = members
                .iter()
                .map(|(_, id, r)| RankedItem {
                    uuid: id.clone(),
                    rank: r.clone().filter(|r| rank::is_legal(r)),
                })
                .collect();
            if let Ok(assigned) = rank::assign(&order) {
                for (_, id, baseline) in members.iter() {
                    let value = assigned
                        .get(id)
                        .cloned()
                        .or_else(|| baseline.clone())
                        .unwrap_or_default();
                    if baseline.is_none() {
                        out.unpublished_ranks.insert(id.clone(), value.clone());
                    }
                    ranks.insert(id.clone(), value);
                }
            }
        }
        for index in 0..plan.cursors.len() {
            let cursor = plan.cursors[index].clone();
            // A deleted rule whose deletion waits for publication keeps its
            // row's state as the core's own deletion leaves it: its cursor
            // claims it no more.
            let deleted_rule = (cursor.kind == KIND_RULE && cursor.pending_delete)
                .then(|| {
                    rules
                        .iter()
                        .find(|r| {
                            r.deleted_at.is_some()
                                && r.sync_uuid.as_deref().map(str::as_bytes)
                                    == Some(cursor.identity.as_slice())
                                && plan.deleted_rules.contains_key(&r.local_id)
                        })
                        .map(|r| r.local_id.clone())
                })
                .flatten();
            let Some(local) = cursor.local_claim.clone().or(deleted_rule) else {
                continue;
            };
            match cursor.kind {
                KIND_BOOKMARK => {
                    let Some(row) = by_id.get(local.as_str()) else {
                        continue;
                    };
                    if sync::awaiting(&cursor) {
                        // A create whose answer is unknown: the row keeps the
                        // state of a create.
                        continue;
                    }
                    let Some(EntityKind::Bookmark(b)) = entity(&cursor.reconciled_payload)
                        .or_else(|| entity(&cursor.server_payload))
                    else {
                        self.refuse_cursor(
                            RefusalReason::BookmarkCursorPayloadUnreadable,
                            OwnedKind::Bookmarks,
                            &cursor,
                        );
                        continue;
                    };
                    let state = self.bookmark(
                        &cursor,
                        &b,
                        row,
                        &by_id,
                        &root_ids,
                        &space_global,
                        &ranks,
                        now,
                        offset,
                        &mut out,
                    );
                    match state {
                        Some((tab, pending)) => {
                            plan.cursors[index].pending_outbound = pending;
                            out.tabs.insert(local, tab);
                        }
                        None => self.refuse_cursor(
                            RefusalReason::BookmarkCursorStateUnsupported,
                            OwnedKind::Bookmarks,
                            &cursor,
                        ),
                    }
                }
                KIND_PIN => {
                    let Some(row) = by_id.get(local.as_str()) else {
                        continue;
                    };
                    let Some(EntityKind::PinTab(p)) = entity(&cursor.reconciled_payload)
                        .or_else(|| entity(&cursor.server_payload))
                    else {
                        self.refuse_cursor(
                            RefusalReason::PinCursorPayloadUnreadable,
                            OwnedKind::Pins,
                            &cursor,
                        );
                        continue;
                    };
                    let partner = row
                        .split_partner
                        .as_deref()
                        .and_then(|id| by_id.get(id))
                        .and_then(|t| t.pin_lineage.as_deref())
                        .map(crate::pin_identity::local_lineage_key)
                        .unwrap_or_default();
                    match pin(&p, row, &partner, &ranks, now, offset, &mut out) {
                        Some(tab) => {
                            out.tabs.insert(local, tab);
                        }
                        None => self.refuse_cursor(
                            RefusalReason::PinCursorStateUnsupported,
                            OwnedKind::Pins,
                            &cursor,
                        ),
                    }
                }
                KIND_RULE => {
                    let Some(row) = rules.iter().find(|r| r.local_id == local) else {
                        continue;
                    };
                    let Some(EntityKind::UrlRule(r)) = entity(&cursor.reconciled_payload)
                        .or_else(|| entity(&cursor.server_payload))
                    else {
                        self.refuse_cursor(
                            RefusalReason::RuleCursorPayloadUnreadable,
                            OwnedKind::UrlRules,
                            &cursor,
                        );
                        continue;
                    };
                    let owner = match (row.target_kind, &row.space_id) {
                        (0, _) => Some(DEFAULT_SPACE.to_owned()),
                        (3, _) => Some("incognito-space".to_owned()),
                        (1, Some(id)) => space_global(&Some(SpaceRef::Space(id.clone()))),
                        _ => None,
                    };
                    match rule(&r, row, owner, now, offset) {
                        Some(state) => {
                            out.rules.insert(local, state);
                        }
                        None => self.refuse_cursor(
                            RefusalReason::RuleCursorStateUnsupported,
                            OwnedKind::UrlRules,
                            &cursor,
                        ),
                    }
                }
                _ => {}
            }
        }
        self.metadata_state(plan, legacy, profiles, spaces, now, &mut out.declared);
        out
    }

    /// The local name at the baseline of a Profile's cursor and its outbound
    /// projection; see [`Self::metadata_state`]. `name` is the Profile's
    /// current name, `pending` the carried `pendingProjection`.
    #[allow(clippy::too_many_arguments)]
    fn profile_name(
        &mut self,
        key: &str,
        cursor: &crate::legacy_sync::ProfileCursor,
        reconciled: &Option<Vec<u8>>,
        pending: Option<Vec<u8>>,
        name: String,
        now: i64,
        declared: &mut u64,
    ) -> (Option<String>, Option<Vec<u8>>) {
        let recorded = cursor.local_name_at_baseline.clone();
        let converged = pending.is_some() && cursor.converged_local_name.as_deref() == Some(&name);
        let renamed = recorded.as_ref().is_some_and(|r| *r != name) && !converged;
        let name_of = |bytes: &Option<Vec<u8>>| match entity(bytes) {
            Some(EntityKind::Profile(p)) => Some(value(&p.name).clone()),
            _ => None,
        };
        let Some(baseline) = name_of(reconciled).filter(|_| renamed) else {
            return (Some(recorded.unwrap_or(name)), pending);
        };
        let base = pending.clone().or_else(|| reconciled.clone());
        let Some(EntityKind::Profile(mut e)) = entity(&base) else {
            self.refuse_entry(
                RefusalReason::ProfileCursorPayloadUnreadable,
                crate::legacy_sync::SPACE_TABLE_KEY,
                key,
            );
            return (recorded, pending);
        };
        let outbound = name_of(&pending);
        let stamp = if baseline.str() == name {
            baseline.updated_at_ms
        } else if let Some(p) = outbound.as_ref().filter(|p| p.str() == name) {
            p.updated_at_ms
        } else {
            *declared += 1;
            clock::edit_stamp(now, outbound.as_ref().unwrap_or(&baseline).updated_at_ms)
        };
        e.name = Some(SettingValue::string(name, stamp));
        (
            recorded,
            Some(
                PhiEntity {
                    kind: Some(EntityKind::Profile(e)),
                    unknown: Vec::new(),
                }
                .encode(),
            ),
        )
    }

    /// Spaces and Profiles (the coordinator's ruling of 2026-12-02 on the
    /// R6 correction): the cursor claims its mapped local row; the legacy
    /// client's stamped outbound projection (`pendingProjection`) is carried
    /// exactly as the cursor's `pending_outbound`. A Space field kept on the
    /// row (name, colour, icon) that differs from that projection, or from
    /// the baseline when there is none, is stamped with the row's
    /// `updatedDate` over the field's stamp, as M6-4a stamps a create.
    ///
    /// A Profile's cursor records the local name at its baseline: the legacy
    /// `localNameAtBaseline`, or, where the legacy client had not recorded
    /// one yet, the Profile's current name (as its next pass records it,
    /// `PhiSyncEngine.recordLocalNamesAtBaseline`). A current name that
    /// differs from a recorded one is the user's rename on this device that
    /// the legacy client publishes at its next snapshot
    /// (`SyncableProfiles.snapshot`): it is carried as the outbound
    /// projection, stamped as that client stamps it (the declared `t` over
    /// the overwritten stamp), unless its outbound projection already names it.
    fn metadata_state(
        &mut self,
        plan: &mut sync::SyncPlan,
        legacy: &State,
        profiles: &[ProfileRow],
        spaces: &[SpaceRow],
        now: i64,
        declared: &mut u64,
    ) {
        let Some(table) = &legacy.spaces else {
            return;
        };
        for index in 0..plan.cursors.len() {
            let kind = plan.cursors[index].kind;
            if kind != KIND_SPACE && kind != KIND_PROFILE {
                continue;
            }
            let identity = String::from_utf8_lossy(&plan.cursors[index].identity).into_owned();
            if kind == KIND_PROFILE && plan.removals.iter().any(|(_, global)| *global == identity) {
                // A carried removal from the account, as the core's command
                // leaves the cursor (`deletion::local_complete`): no claim, no
                // baseline name and no outbound projection.
                plan.cursors[index].local_claim = None;
                plan.cursors[index].baseline_local_name = None;
                plan.cursors[index].pending_outbound = None;
                continue;
            }
            if kind == KIND_PROFILE {
                let local = plan
                    .profile_mappings
                    .iter()
                    .find(|(_, g)| *g == identity)
                    .map(|(l, _)| l.clone());
                let cursor = table.profile_cursors.get(&identity);
                let pending = cursor
                    .and_then(|c| c.pending_projection.as_ref())
                    .map(|b| crate::legacy_sync::envelope(KIND_PROFILE as u32, b));
                let name = local.as_ref().and_then(|l| {
                    profiles
                        .iter()
                        .find(|p| &p.local_id == l)
                        .map(|p| p.display_name.clone().unwrap_or_default())
                });
                let (baseline_name, outbound) = match (cursor, name) {
                    (Some(c), Some(name)) => self.profile_name(
                        &identity,
                        c,
                        &plan.cursors[index].reconciled_payload,
                        pending.clone(),
                        name,
                        now,
                        declared,
                    ),
                    (c, _) => (c.and_then(|c| c.local_name_at_baseline.clone()), pending),
                };
                plan.cursors[index].local_claim = local;
                plan.cursors[index].baseline_local_name = baseline_name;
                plan.cursors[index].pending_outbound = outbound;
                continue;
            }
            // The default Space is claimed by its reserved identity, which is
            // its local ID; it has no mapping (see `sync_plan`).
            let Some(local) = plan
                .space_mappings
                .iter()
                .find(|(_, _, g)| *g == identity)
                .map(|(_, l, _)| l.clone())
                .or_else(|| {
                    (identity == DEFAULT_SPACE && plan.published.contains(DEFAULT_SPACE))
                        .then(|| DEFAULT_SPACE.to_owned())
                })
            else {
                continue;
            };
            let Some(row) = spaces.iter().find(|s| s.local_id == local) else {
                continue;
            };
            let carried = table
                .cursors
                .get(&identity)
                .and_then(|c| c.pending_projection.as_ref())
                .map(|b| crate::legacy_sync::envelope(KIND_SPACE as u32, b));
            let effective = carried
                .clone()
                .or_else(|| plan.cursors[index].reconciled_payload.clone());
            plan.cursors[index].local_claim = Some(local);
            let Some(EntityKind::Space(mut e)) = entity(&effective) else {
                plan.cursors[index].pending_outbound = carried;
                continue;
            };
            let mut changed = false;
            for (field, local_value) in [
                (&mut e.name, row.name.as_str()),
                (&mut e.color_hex, row.color_hex.as_str()),
                (&mut e.icon_name, row.icon_name.as_str()),
            ] {
                let base = value(field).clone();
                if !text::content_equal(base.str(), local_value) {
                    let Some(stamp) =
                        rule_ms(row.updated_at).map(|ms| clock::edit_stamp(ms, base.updated_at_ms))
                    else {
                        self.refuse_entry(
                            RefusalReason::SpaceEditStampUnrepresentable,
                            crate::legacy_sync::SPACE_TABLE_KEY,
                            &row.local_id,
                        );
                        continue;
                    };
                    *field = Some(SettingValue::string(local_value, stamp));
                    changed = true;
                }
            }
            plan.cursors[index].pending_outbound = if changed {
                Some(
                    PhiEntity {
                        kind: Some(EntityKind::Space(e)),
                        unknown: Vec::new(),
                    }
                    .encode(),
                )
            } else {
                carried
            };
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bookmark(
        &self,
        cursor: &CursorRow,
        b: &crate::wire::BookmarkEntity,
        row: &TabRow,
        by_id: &BTreeMap<&str, &TabRow>,
        root_ids: &BTreeSet<&str>,
        space_global: &dyn Fn(&Option<SpaceRef>) -> Option<String>,
        ranks: &BTreeMap<String, String>,
        now: i64,
        offset: i64,
        out: &mut Published,
    ) -> Option<(PublishedTab, Option<Vec<u8>>)> {
        let _ = cursor;
        // Content: a field equal to its baseline keeps the baseline's stamp.
        let content_date = Some(row.content_edited_at.unwrap_or(row.created_at));
        let mut e = b.clone();
        let mut content_changed = false;
        for (field, local) in [
            (&mut e.title, row.title.as_str()),
            (&mut e.url, row.url.as_str()),
            (
                &mut e.secondary_url,
                row.secondary_url.as_deref().unwrap_or(""),
            ),
            (
                &mut e.secondary_title,
                row.secondary_title.as_deref().unwrap_or(""),
            ),
        ] {
            let baseline = value(field).clone();
            if baseline.str() != local {
                // The row's exact text (the bookmark projection requires it);
                // a canonically equal text keeps the baseline's stamp, as the
                // legacy client compares them.
                let stamp = if text::content_equal(baseline.str(), local) {
                    baseline.updated_at_ms
                } else {
                    edit(content_date, offset, baseline.updated_at_ms, now)?
                };
                *field = Some(SettingValue::string(local, stamp));
                content_changed = true;
            }
        }
        let pending = content_changed.then(|| {
            PhiEntity {
                kind: Some(EntityKind::Bookmark(e.clone())),
                unknown: Vec::new(),
            }
            .encode()
        });
        // Location: the parent's identity, or the Space at the top level.
        let parent = row.parent_id.as_deref()?;
        let same = if root_ids.contains(parent) {
            string(&b.parent_uuid).is_empty()
                && space_global(&row.space)
                    .is_none_or(|g| text::content_equal(&g, string(&b.space_uuid)))
        } else {
            let parent_uuid = by_id.get(parent).and_then(|p| p.sync_uuid.clone());
            parent_uuid.is_some_and(|p| text::content_equal(&p, string(&b.parent_uuid)))
        };
        let baseline_location = merge::bookmark_location_stamp(b);
        let location_stamp = if same {
            baseline_location
        } else {
            if row.location_edited_at.is_none() {
                out.declared += 1;
            }
            edit(row.location_edited_at, offset, baseline_location, now)?
        };
        let rank = self.rank_of(&b.rank, ranks.get(&row.local_id), now, out);
        Some((
            PublishedTab {
                content_stamp: merge::bookmark_content_stamp(&e),
                location_stamp,
                rank,
                intent: None,
            },
            pending,
        ))
    }

    /// The rank of a published item: the baseline's value and stamp when the
    /// order keeps it; otherwise the assigned value at `editStamp(t,
    /// baseline)` (declared).
    fn rank_of(
        &self,
        baseline: &Option<SettingValue>,
        assigned: Option<&String>,
        now: i64,
        out: &mut Published,
    ) -> (String, i64) {
        let b = value(baseline);
        match assigned {
            Some(a) if a != b.str() => {
                out.declared += 1;
                (a.clone(), clock::edit_stamp(now, b.updated_at_ms))
            }
            _ => (b.str().to_owned(), b.updated_at_ms),
        }
    }
}

/// A published Pin: a title or URL that differs from the baseline becomes
/// the content intent at `editStamp(ms(date), baseline)`; a split partner
/// that differs (the partner's lineage key, `""` alone) at `editStamp(t,
/// baseline)`, as `PinKind.stamp` stamps it with its clock (declared).
fn pin(
    p: &crate::wire::PinTabEntity,
    row: &TabRow,
    partner: &str,
    ranks: &BTreeMap<String, String>,
    now: i64,
    offset: i64,
    out: &mut Published,
) -> Option<PublishedTab> {
    let content_date = Some(row.content_edited_at.unwrap_or(row.created_at));
    let mut intent = local_intent::Intents::default();
    let mut content_stamp = value(&p.title)
        .updated_at_ms
        .max(value(&p.url).updated_at_ms);
    for (field, baseline, local) in [
        (
            local_intent::Field::Title,
            value(&p.title),
            row.title.as_str(),
        ),
        (local_intent::Field::Url, value(&p.url), row.url.as_str()),
    ] {
        if !text::content_equal(baseline.str(), local) {
            let stamp = edit(content_date, offset, baseline.updated_at_ms, now)?;
            intent.edit(field, local.to_owned(), stamp, None).ok()?;
            content_stamp = content_stamp.max(stamp);
        }
    }
    let saved = value(&p.split_partner_uuid);
    if !crate::pin_identity::local_lineages_equal(saved.str(), partner) {
        let stamp = clock::edit_stamp(now, saved.updated_at_ms);
        intent
            .edit(
                local_intent::Field::SplitPartner,
                partner.to_owned(),
                stamp,
                None,
            )
            .ok()?;
        out.declared += 1;
    }
    let b = value(&p.rank);
    let rank = match ranks.get(&row.local_id) {
        Some(a) if a != b.str() => {
            out.declared += 1;
            (a.clone(), clock::edit_stamp(now, b.updated_at_ms))
        }
        _ => (b.str().to_owned(), b.updated_at_ms),
    };
    Some(PublishedTab {
        content_stamp,
        location_stamp: 0,
        rank,
        intent: (!intent.is_empty()).then_some(intent),
    })
}

/// A published rule: content and target compared with the baseline as the
/// core's rule projection writes them (`data_rule_projection.rs`: target
/// kind 0 is `default-space`, 3 `incognito-space`, 1 the Space's global
/// UUID; kind 2, the kiosk, has no account owner), stamped by
/// `URLRuleKind.stamp`'s rule with the record's dates.
fn rule(
    r: &crate::wire::UrlRuleEntity,
    row: &RuleRow,
    owner: Option<String>,
    now: i64,
    offset: i64,
) -> Option<PublishedRule> {
    let content_base = value(&r.host).updated_at_ms;
    let target_base = value(&r.target_space_uuid).updated_at_ms;
    let content_same = text::content_equal(string(&r.host), &row.host)
        && text::content_equal(
            string(&r.path_prefix),
            row.path_prefix.as_deref().unwrap_or(""),
        )
        && value(&r.ask).flag() == row.ask;
    let content_stamp = if content_same {
        content_base
    } else {
        edit(
            Some(row.content_edited_at.unwrap_or(row.created_at)),
            offset,
            content_base,
            now,
        )?
    };
    let target_same = owner.is_some_and(|o| text::content_equal(&o, string(&r.target_space_uuid)));
    let target_stamp = if target_same {
        target_base
    } else {
        edit(
            Some(row.target_edited_at.unwrap_or(row.created_at)),
            offset,
            target_base,
            now,
        )?
    };
    Some(PublishedRule {
        content_stamp,
        target_stamp,
        rank: Some((string(&r.rank).to_owned(), value(&r.rank).updated_at_ms)),
        pending_local_edit: !content_same || !target_same || row.pending_local_edit,
    })
}
