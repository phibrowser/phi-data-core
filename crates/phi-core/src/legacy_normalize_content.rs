//! The repairs of the normalization, by refusal reason (see
//! `legacy_normalize`). Each follows what the legacy Mac client showed
//! (`docs/import-as-shown.md`, handling by group).
use super::sync_parts::{pending_delete, read, remove};
use super::*;
use crate::legacy_export::{MacSpace, MacUrlRule};
use crate::legacy_import::sync;
use crate::legacy_sync::{self, OwnedKind};
use RefusalReason as R;
use serde::Deserialize;

/// Reasons whose repair is the placement of the bookmark trees.
const TREE: [RefusalReason; 12] = [
    R::SpaceRootDangling,
    R::ProfileRootDangling,
    R::SpaceRootNotTab,
    R::ProfileRootNotTab,
    R::RootNotTopLevelFolder,
    R::SpaceRootOtherPlace,
    R::ProfileRootOtherProfile,
    R::ProfileRootOtherSpace,
    R::SpaceRootDuplicate,
    R::DefaultSpaceRootDuplicate,
    R::BookmarkParentOtherPlace,
    R::BookmarkUnrooted,
];

/// Reasons that say that no collection shows a row, from its Profile and
/// Space.
const PLACE: [RefusalReason; 7] = [
    R::BookmarkWithoutPlace,
    R::BookmarkSpaceOtherProfile,
    R::PinSpaceWithoutProfile,
    R::PinSpaceOtherProfile,
    R::TabSpaceWithoutProfile,
    R::TabParentOtherPlace,
    R::TabParentWrongKind,
];

/// Space preferences that the legacy client applied to a Space's look, in
/// the order in which an unusable one is given up.
const LOOK_DEFAULTS: [&str; 4] = [
    "spaceOverlayOpacities",
    "spaceThemeIds",
    "spaceThemeSaturations",
    "spacePureThemeSliderValues",
];

/// `(lineage key, spaceId, profileId)` of a live Pin.
type PinGroup = (String, Option<String>, Option<String>);

impl Work {
    pub(super) fn repair(&mut self, faults: &Faults) {
        for (reason, part, key) in &faults.entries {
            self.repair_entry(*reason, part, key);
        }
        let parts: BTreeSet<RefusalReason> = faults.entries.iter().map(|(r, _, _)| *r).collect();
        let mut tree = None;
        let mut pointers = BTreeSet::new();
        let mut edited: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (reason, handle) in &faults.records {
            if TREE.contains(reason) {
                tree.get_or_insert(*reason);
                if matches!(
                    self.index(handle).map(|i| &self.records[i].body),
                    Some(Body::MacSpace(_)) | Some(Body::MacProfile(_))
                ) {
                    pointers.insert(handle.clone());
                }
                continue;
            }
            if PLACE.contains(reason) && edited.contains(handle) {
                // Refused for a field that this round repaired: the next plan
                // decides whether the row is shown.
                continue;
            }
            let sync_part = matches!(
                self.index(handle).map(|i| &self.records[i].body),
                Some(Body::FilePart(_)) | Some(Body::Default(_))
            );
            if sync_part && parts.contains(reason) {
                // Repaired by its entries.
                continue;
            }
            let before = self.changes;
            if let Some(reason) = self.repair_record(*reason, handle) {
                tree.get_or_insert(reason);
            }
            if self.changes != before {
                edited.insert(handle.clone());
            }
        }
        if let Some(reason) = tree {
            self.fix_tree(reason, &pointers);
        }
    }

    /// Drops every refused record: the repairs did not converge.
    pub(super) fn escalate(&mut self, faults: &Faults) {
        for (reason, handle) in &faults.records {
            let Some(index) = self.index(handle) else {
                continue;
            };
            match &self.records[index].body {
                Body::FilePart(p) => {
                    let name = p.name.clone();
                    self.drop_part(&name, *reason);
                }
                Body::Default(d) if d.domain == DefaultsDomain::Account => {
                    let name = d.key.clone();
                    self.drop_part(&name, *reason);
                }
                // A Profile or Space is never dropped here: everything in it
                // would go with it. Its refusal stands then, and the legacy
                // store stays as it is.
                Body::MacProfile(_) | Body::MacSpace(_) => {}
                // Content is not dropped for its sync identity: that goes
                // first, and the record only when it is still refused.
                Body::MacUrlRule(u) if u.sync_id.is_some() || u.merge_partner_sync_id.is_some() => {
                    self.edit_rule(handle, *reason, |u| {
                        u.sync_id = None;
                        u.merge_partner_sync_id = None;
                    });
                }
                Body::MacTab(t) if t.sync_id.is_some() => {
                    self.clear_sync_id(handle, *reason, Action::BookkeepingDropped);
                }
                _ => self.drop_record(handle, *reason, Action::DroppedAlthoughShown),
            }
        }
    }

    /// Repairs the record `handle` refused for `reason`; answers a reason when
    /// the bookmark trees need placing again.
    fn repair_record(&mut self, reason: RefusalReason, handle: &[u8]) -> Option<RefusalReason> {
        let index = self.index(handle)?;
        let body = self.records[index].body.clone();
        match (reason, &body) {
            (
                R::ProfileTabsEntryDangling
                | R::ProfileTabsEntryNotTab
                | R::ProfileTabsEntryRepeated
                | R::ProfileTabsMismatch,
                Body::MacProfile(_),
            ) => {
                let tabs: Vec<Vec<u8>> = self
                    .records
                    .iter()
                    .filter(|r| matches!(&r.body, Body::MacTab(t) if t.profile.as_deref() == Some(handle)))
                    .map(|r| r.handle.clone())
                    .collect();
                self.edit_body(handle, reason, |b| {
                    if let Body::MacProfile(p) = b {
                        p.tabs = tabs;
                    }
                });
            }
            (
                R::TabChildDangling
                | R::TabChildNotTab
                | R::TabChildrenEntryRepeated
                | R::TabChildrenMismatch,
                Body::MacTab(_),
            ) => {
                let children: Vec<Vec<u8>> = self
                    .records
                    .iter()
                    .filter(|r| matches!(&r.body, Body::MacTab(t) if t.parent.as_deref() == Some(handle)))
                    .map(|r| r.handle.clone())
                    .collect();
                self.edit_tab(handle, reason, |t| t.children = children);
            }
            (R::TabProfileDangling | R::TabProfileNotProfile, Body::MacTab(_)) => {
                self.edit_tab(handle, reason, |t| t.profile = None);
            }
            (R::TabParentDangling | R::TabParentNotTab, Body::MacTab(t)) if bookmarkish(t) => {
                // A parent outside the list: the legacy list shows the row at
                // its top level. The link stays until the placement: a row
                // that names a parent is never the root of its list.
                return Some(reason);
            }
            (R::TabParentDangling | R::TabParentNotTab | R::PinHasParent, Body::MacTab(t))
                if t.kind == PIN =>
            {
                self.edit_tab(handle, reason, |t| t.parent = None);
            }
            (R::SpaceProfileMissing, Body::MacSpace(s)) => self.add_profile(&s.profile_id, reason),
            (R::TabProfileIdMissing | R::TabProfileIdDisagrees, Body::MacTab(t)) => {
                self.owner_string(handle, t, reason);
                return bookmarkish(t).then_some(reason);
            }
            (R::SplitPartnerMissing | R::SplitPartnerKindMismatch, Body::MacTab(_)) => {
                self.edit_tab(handle, reason, |t| t.split_partner_guid = None);
            }
            (R::SplitPairMismatch, Body::MacTab(t)) => self.fix_pair(handle, t, reason),
            (R::SplitPartnerShared, Body::MacTab(t)) => self.fix_shared(t, reason),
            (R::RuleSpaceMissing | R::RuleTargetIncognitoVariant, Body::MacUrlRule(_)) => {
                // Listed as "Target Space unavailable" and never routed: the
                // Store holds no rule without its Space.
                self.drop_record(handle, reason, Action::DroppedAlthoughShown);
            }
            (R::RuleDeletedWithoutIdentity, Body::MacUrlRule(_)) => {
                // The legacy client lists no deleted rule, and no account
                // awaits a deletion of a rule that has no identity.
                self.drop_record(handle, reason, Action::DroppedNotShown);
            }
            (R::RuleTombstoneSpaceMissing, Body::MacUrlRule(r)) => {
                self.drop_record(handle, reason, Action::PendingDeletionGivenUp);
                if let Some(id) = &r.sync_id {
                    let file = OwnedKind::UrlRules.file();
                    self.edit_entry(file, id, reason, |v, key| {
                        remove(v.get_mut("cursors"), key).then_some(Action::PendingDeletionGivenUp)
                    });
                }
            }
            (R::BookmarkParentNotFolder, Body::MacTab(t)) => {
                let parent = t.parent.as_deref().and_then(|p| self.tab(p)).cloned();
                if parent.is_some_and(|p| bookmarkish(&p) && self.list_of(&p) == self.list_of(t)) {
                    self.drop_subtree(handle, reason);
                } else {
                    return Some(reason);
                }
            }
            (R::ParentCycle, Body::MacTab(t)) => {
                // Only a cycle inside one list is hidden. A list sees nothing
                // of a parent outside it: such a row is at its top level.
                if self.cycle_in_list(handle, t) {
                    self.drop_subtree(handle, reason);
                } else {
                    return Some(reason);
                }
            }
            (R::ProfileIdDuplicate, Body::MacProfile(p)) => {
                self.duplicate_profile(handle, p, reason)
            }
            (R::ProfileGuidDuplicate, Body::MacProfile(_)) => {
                if self.later_duplicate(handle, |r| match &r.body {
                    Body::MacProfile(p) => Some(p.guid.clone()),
                    _ => None,
                }) {
                    let guid = derived(&[b"profile", handle]);
                    self.edit_body(handle, reason, |b| {
                        if let Body::MacProfile(p) = b {
                            p.guid = guid;
                        }
                    });
                }
            }
            (R::ProfileSyncIdDuplicate, Body::MacProfile(_)) => {
                if self.later_duplicate(handle, |r| match &r.body {
                    Body::MacProfile(p) => p.sync_id.clone(),
                    _ => None,
                }) {
                    self.edit_body(handle, reason, |b| {
                        if let Body::MacProfile(p) = b {
                            p.sync_id = None;
                        }
                    });
                }
            }
            (R::SpaceIdDuplicate | R::SettingsRecordDuplicate | R::RuleIdDuplicate, _) => {
                let key = |r: &Record| match &r.body {
                    Body::MacSpace(s) if reason == R::SpaceIdDuplicate => Some(s.space_id.clone()),
                    Body::MacDataSettings(_) if reason == R::SettingsRecordDuplicate => {
                        Some(String::new())
                    }
                    Body::MacUrlRule(u) if reason == R::RuleIdDuplicate => Some(u.id.clone()),
                    _ => None,
                };
                if self.later_duplicate(handle, key) {
                    self.drop_record(handle, reason, Action::DroppedNotShown);
                }
            }
            (R::TabGuidDuplicate, Body::MacTab(t)) => self.duplicate_guid(&t.guid, reason),
            (R::BookmarkSyncIdDuplicate, Body::MacTab(_)) => {
                if self.later_duplicate(handle, |r| match &r.body {
                    Body::MacTab(t) if bookmarkish(t) => t.sync_id.clone(),
                    _ => None,
                }) {
                    self.edit_tab(handle, reason, |t| t.sync_id = None);
                }
            }
            (R::RuleIdentitySpellings | R::RuleSyncIdDuplicate, Body::MacUrlRule(_)) => {
                use unicode_normalization::UnicodeNormalization;
                // Canonically, as the planner compares them.
                if self.later_duplicate(handle, |r| match &r.body {
                    Body::MacUrlRule(u) => u.sync_id.as_ref().map(|s| s.nfd().collect::<String>()),
                    _ => None,
                }) {
                    self.edit_rule(handle, reason, |u| u.sync_id = None);
                }
            }
            (R::PinLineageDuplicate, Body::MacTab(_)) => self.pin_variants(reason),
            (
                R::DateUnrepresentable
                | R::RuleStampUnrepresentable
                | R::UnpublishedTabStampUnrepresentable,
                _,
            ) => self.fix_dates(handle, reason),
            (R::UnpublishedSpaceStateRefused, Body::MacSpace(_)) => {
                let before = self.changes;
                self.fix_dates(handle, reason);
                if self.changes == before {
                    // A look preference that the core cannot hold: the first
                    // one present is given up for every Space.
                    if let Some(key) = LOOK_DEFAULTS
                        .into_iter()
                        .find(|k| self.account_default(k).is_some())
                    {
                        let h = self.account_default(key).unwrap_or_default();
                        self.drop_record(&h, reason, Action::DroppedAlthoughShown);
                    }
                }
            }
            (R::RootHasSyncId, Body::MacProfile(_) | Body::MacSpace(_)) => {
                // The pointer's root carries a sync identity; the legacy client
                // shows it as the root, which never syncs.
                let root = match &body {
                    Body::MacProfile(p) => p.bookmark_root.clone(),
                    Body::MacSpace(s) => s.bookmark_root.clone(),
                    _ => None,
                };
                if let Some(root) = root {
                    self.clear_sync_id(&root, reason, Action::BookkeepingDropped);
                }
            }
            (R::SyncIdEmpty | R::RootHasSyncId, _) => {
                self.clear_sync_id(handle, reason, Action::Repaired)
            }
            (R::BookmarkSyncIdInvalid | R::RuleSyncIdInvalid | R::BookmarkCursorMissing, _) => {
                self.clear_sync_id(handle, reason, Action::BookkeepingDropped)
            }
            (R::PinLineageEmpty | R::PinLineageMissing | R::PinLineageInvalid, Body::MacTab(t)) => {
                let key = crate::pin_identity::local_lineage_key(&t.guid);
                let lineage = if crate::pin_identity::accepts_lineage(&key) {
                    key
                } else {
                    derived(&[b"lineage", handle])
                };
                self.edit_tab(handle, reason, |t| t.pin_lineage_id = Some(lineage));
            }
            (R::MergePartnerEmpty | R::RuleMergePartnerInvalid, Body::MacUrlRule(_)) => {
                self.edit_rule(handle, reason, |u| u.merge_partner_sync_id = None);
            }
            (R::ProfileIdEmpty, _) => self.drop_record(handle, reason, Action::DroppedNotShown),
            (R::SpaceIdEmpty, Body::MacSpace(_)) => {
                let id = derived(&[b"space", handle]);
                self.edit_body(handle, reason, |b| {
                    if let Body::MacSpace(s) = b {
                        s.space_id = id;
                    }
                });
            }
            (R::TabGuidEmpty, Body::MacTab(_)) => {
                let guid = derived(&[b"tab", handle]);
                self.edit_tab(handle, reason, |t| t.guid = guid);
            }
            (R::RuleIdEmpty, Body::MacUrlRule(_)) => {
                let id = derived(&[b"rule", handle]);
                self.edit_rule(handle, reason, |u| u.id = id);
            }
            (R::PinScopeUnknown, Body::MacDataSettings(_)) => {
                // The legacy client reads an unknown value as Profile scope.
                self.edit_body(handle, reason, |b| {
                    if let Body::MacDataSettings(s) = b {
                        s.pinned_tab_scope = "profile".to_owned();
                    }
                });
            }
            (R::DefaultSpaceIdMissing | R::DefaultSpaceIdNotText, _) => {
                // The role falls back by itself and is not imported.
                self.drop_record(handle, reason, Action::DroppedNotShown);
            }
            (R::DeviceSettingValueInvalid, _) => {
                // The legacy client reads the setting's default.
                self.drop_record(handle, reason, Action::Repaired);
            }
            (R::DormantPinMisplaced, Body::MacTab(_)) => {
                // Misplaced only after another repair; see `dormant_pins`.
                self.edit_tab(handle, reason, |t| t.is_pinned_tab_dormant = false);
            }
            (
                R::TabSpaceIdMissing
                | R::BookmarkWithoutPlace
                | R::BookmarkSpaceOtherProfile
                | R::PinSpaceWithoutProfile
                | R::PinSpaceOtherProfile
                | R::TabSpaceWithoutProfile
                | R::TabParentOtherPlace
                | R::TabParentWrongKind
                | R::TabParentDangling
                | R::TabParentNotTab,
                Body::MacTab(_),
            ) => self.drop_record(handle, reason, Action::DroppedNotShown),
            (
                R::SyncPartMalformed | R::SyncPartFormatUnknown | R::SyncPartsDisjoint,
                Body::FilePart(_) | Body::Default(_),
            )
            | (_, Body::FilePart(_)) => {
                // The legacy client discards a table that it cannot read and
                // replays the account.
                let name = match &body {
                    Body::FilePart(p) => p.name.clone(),
                    Body::Default(d) => d.key.clone(),
                    _ => String::new(),
                };
                // A key that this version does not know and a newer format,
                // which the legacy client reads like its own, do not cost the
                // rest of the part.
                if reason == R::SyncPartsDisjoint || !self.reviewed_part(&name, reason) {
                    self.drop_part(&name, reason);
                }
            }
            (_, Body::Default(d)) if d.domain == DefaultsDomain::Account => {
                let name = d.key.clone();
                self.drop_part(&name, reason);
            }
            _ => {}
        }
        None
    }

    /// Repairs the entry `key` of the sync part `part` refused for `reason`.
    fn repair_entry(&mut self, reason: RefusalReason, part: &str, key: &str) {
        match reason {
            R::ProfileMappingLocalMissing => {
                // A Profile that left the account while its tombstone was
                // still owed (a `detached:` intent and a published Profile
                // cursor that holds no deletion yet) is carried as the core's
                // own removal (`legacy_import::sync::owed_removals`): the
                // tombstone is still sent, and the mapping is bookkeeping.
                self.edit_entry(part, key, reason, |v, k| {
                    remove(Some(v), k).then_some(Action::BookkeepingDropped)
                });
            }
            R::ProfileMappingGlobalEmpty
            | R::ProfileMappingGlobalDuplicate
            | R::SpaceMappingGlobalEmpty
            | R::SpaceMappingGlobalDuplicate => {
                // The legacy reverse lookup keeps the smallest local ID, which
                // the planner reads first.
                self.edit_entry(part, key, reason, |v, k| {
                    remove(Some(v), k).then_some(Action::BookkeepingDropped)
                });
            }
            R::SpaceMappingLocalMissing => {
                let global = read(&self.records, part)
                    .and_then(|v| v.get(key).and_then(|g| g.as_str()).map(str::to_owned));
                self.edit_entry(part, key, reason, |v, k| {
                    remove(Some(v), k).then_some(Action::BookkeepingDropped)
                });
                // The Space's cursor: a deletion that the account awaits is
                // given up (the core holds no deletion of a Space that is not
                // in the store); the replay delivers the Space again.
                if let Some(global) = global
                    && read(&self.records, legacy_sync::SPACE_TABLE_KEY)
                        .is_some_and(|t| pending_delete(t.get("cursors"), &global))
                {
                    self.edit_entry(legacy_sync::SPACE_TABLE_KEY, &global, reason, |v, k| {
                        remove(v.get_mut("cursors"), k).then_some(Action::PendingDeletionGivenUp)
                    });
                }
            }
            R::BookmarkCursorClaimDuplicate
            | R::PinCursorClaimDuplicate
            | R::RuleCursorClaimDuplicate
            | R::PinCursorKeyNotIdentity
            | R::PinCursorOwnerUnmapped
            | R::BookmarkCursorPayloadUnreadable
            | R::BookmarkCursorStateUnsupported
            | R::PinCursorPayloadUnreadable
            | R::PinCursorStateUnsupported
            | R::RuleCursorPayloadUnreadable
            | R::RuleCursorStateUnsupported => {
                self.edit_entry(part, key, reason, |v, k| {
                    let pending = pending_delete(v.get("cursors"), k);
                    remove(v.get_mut("cursors"), k).then_some(if pending {
                        Action::PendingDeletionGivenUp
                    } else {
                        Action::BookkeepingDropped
                    })
                });
            }
            R::BookmarkCursorDeleteInconsistent
            | R::PinCursorDeleteInconsistent
            | R::RuleCursorDeleteInconsistent => {
                self.edit_entry(part, key, reason, |v, k| {
                    let entry = v.get_mut("cursors")?.get_mut(k)?;
                    // The planner read the same cursor.
                    let read = legacy_sync::OwnedCursor::deserialize(&*entry).ok()?;
                    let earliest = sync::earliest_decision(&read);
                    let cursor = entry.as_object_mut()?;
                    if read.delete_decided_at_ms < earliest && !sync::never_sent(&read) {
                        // A deletion without a usable decision time: decided
                        // right after what the device had agreed on, so that
                        // any later edit wins over it.
                        cursor.insert("deleteDecidedAtMs".into(), earliest.into());
                        Some(Action::Repaired)
                    } else {
                        // It would never be sent, or the row is
                        // shown: the deletion is given up.
                        cursor.insert("pendingDelete".into(), false.into());
                        cursor.insert("deleteDecidedAtMs".into(), 0.into());
                        Some(Action::PendingDeletionGivenUp)
                    }
                });
            }
            R::ProfileCursorPayloadUnreadable => {
                self.edit_entry(part, key, reason, |v, k| {
                    remove(v.get_mut("profileCursors"), k).then_some(Action::BookkeepingDropped)
                });
            }
            R::SpaceEditStampUnrepresentable => {
                if let Some(handle) = self.records.iter().find_map(|r| match &r.body {
                    Body::MacSpace(s) if s.space_id == key => Some(r.handle.clone()),
                    _ => None,
                }) {
                    self.fix_dates(&handle, reason);
                }
            }
            _ => {}
        }
    }

    /// Settings rows other than the one that the legacy client reads, which it
    /// finds by its ID: without it, it uses its default.
    pub(super) fn stray_settings(&mut self) {
        let stray: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| {
                matches!(&r.body, Body::MacDataSettings(s) if s.id != legacy_import::SETTINGS_ID)
            })
            .map(|r| r.handle.clone())
            .collect();
        for handle in stray {
            self.drop_record(&handle, R::SettingsRecordDuplicate, Action::DroppedNotShown);
        }
    }

    /// Whether the parents of the bookmark or folder `handle` lead back to it
    /// without leaving its list.
    fn cycle_in_list(&self, handle: &[u8], t: &MacTab) -> bool {
        let list = self.list_of(t);
        let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut next = t.parent.clone();
        while let Some(parent) = next {
            if parent == handle {
                return true;
            }
            let Some(p) = self.tab(&parent) else {
                return false;
            };
            if !bookmarkish(p) || self.list_of(p) != list || !seen.insert(parent) {
                return false;
            }
            next = p.parent.clone();
        }
        false
    }

    /// Extra panes of a split bookmark with an empty title: the legacy
    /// client showed the pane without a title, which the core holds as an
    /// absent title.
    pub(super) fn pane_titles(&mut self) {
        let fixes: Vec<(Vec<u8>, String)> = self
            .records
            .iter()
            .filter_map(|r| match &r.body {
                Body::MacTab(t) if t.kind == BOOKMARK => {
                    let raw = t.split_extra_panes.as_deref()?;
                    let panes = legacy_import::decode_extra_panes(raw)?;
                    if !panes.iter().any(|(_, title)| title.as_deref() == Some("")) {
                        return None;
                    }
                    let panes: Vec<(String, Option<String>)> = panes
                        .into_iter()
                        .map(|(url, title)| (url, title.filter(|t| !t.is_empty())))
                        .collect();
                    Some((r.handle.clone(), legacy_import::encode_extra_panes(&panes)))
                }
                _ => None,
            })
            .collect();
        for (handle, raw) in fixes {
            self.edit_tab(&handle, R::SplitPaneTitleEmpty, |t| {
                t.split_extra_panes = Some(raw);
            });
        }
    }

    /// Dormant Pins that the core does not hold dormant: the legacy grid does
    /// not read dormancy, so a row in the stored scope's owner form is shown
    /// (and is a member of its split), any other is an invisible backup. The
    /// core holds a dormant Pin only as a Profile's backup under Space scope;
    /// any other becomes a Pin of its owner, which the grid of the stored
    /// scope shows exactly when the legacy grid did.
    pub(super) fn dormant_pins(&mut self) {
        let space_scope = self.pin_scope() == "space";
        let misplaced: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| {
                matches!(&r.body, Body::MacTab(t) if t.kind == PIN
                    && t.is_pinned_tab_dormant
                    && !(space_scope && t.profile_id.is_some() && t.space_id.is_none()))
            })
            .map(|r| r.handle.clone())
            .collect();
        for handle in misplaced {
            self.edit_tab(&handle, R::DormantPinMisplaced, |t| {
                t.is_pinned_tab_dormant = false
            });
        }
    }

    /// The split groups of the Pin grid as the legacy grid forms them
    /// (`PinnedTabViewController.buildTabSectionEntries`): Pins of one owner
    /// in grid order (index, then GUID); a Pin's group is its own member
    /// list, else the list of the first Pin that names it, else its split
    /// partner read in both directions; the members that no earlier group
    /// took form a split from two members on. Each Pin's links are written
    /// so that the import forms the same groups: a pair as two partner
    /// links, three or four members as one list on every member (in the
    /// holder's order), anything else alone. Groups of more than four, which
    /// the core cannot hold, are left as they are.
    pub(super) fn pin_grid(&mut self) {
        type Owner = (Option<String>, Option<String>, bool);
        let mut owners: BTreeMap<Owner, Vec<(i64, String, Vec<u8>)>> = BTreeMap::new();
        for r in &self.records {
            if let Body::MacTab(t) = &r.body
                && t.kind == PIN
            {
                owners
                    .entry((
                        t.profile_id.clone(),
                        t.space_id.clone(),
                        t.is_pinned_tab_dormant,
                    ))
                    .or_default()
                    .push((t.index, t.guid.clone(), r.handle.clone()));
            }
        }
        let mut edits: Vec<(Vec<u8>, Option<String>, Option<String>)> = Vec::new();
        for mut pins in owners.into_values() {
            pins.sort();
            let tab = |h: &[u8]| self.tab(h).cloned();
            let tabs: Vec<(String, Vec<u8>, MacTab)> = pins
                .iter()
                .filter_map(|(_, g, h)| Some((g.clone(), h.clone(), tab(h)?)))
                .collect();
            let list_of = |t: &MacTab| -> Vec<String> {
                t.split_pane_guids
                    .as_deref()
                    .and_then(legacy_import::decode_pane_guids)
                    .unwrap_or_default()
            };
            let mut partners: BTreeMap<String, String> = BTreeMap::new();
            for (guid, _, t) in &tabs {
                if let Some(partner) = t.split_partner_guid.as_ref().filter(|p| !p.is_empty()) {
                    partners.insert(guid.clone(), partner.clone());
                    partners
                        .entry(partner.clone())
                        .or_insert_with(|| guid.clone());
                }
            }
            let mut consumed: BTreeSet<String> = BTreeSet::new();
            let mut target: BTreeMap<String, (Option<String>, Option<Vec<String>>)> =
                BTreeMap::new();
            let mut untouched: BTreeSet<String> = BTreeSet::new();
            for (guid, _, t) in &tabs {
                if consumed.contains(guid) {
                    continue;
                }
                let own = list_of(t);
                let listed = if own.is_empty() {
                    tabs.iter()
                        .map(|(_, _, o)| list_of(o))
                        .find(|l| l.contains(guid))
                        .unwrap_or_default()
                } else {
                    own
                };
                let mut set: BTreeSet<String> = listed.iter().cloned().collect();
                if set.is_empty()
                    && let Some(partner) = partners.get(guid)
                {
                    set = [guid.clone(), partner.clone()].into();
                }
                let members: Vec<String> = tabs
                    .iter()
                    .map(|(g, _, _)| g.clone())
                    .filter(|g| set.contains(g) && !consumed.contains(g))
                    .collect();
                if members.len() < 2 {
                    // Drawn alone: no later Pin's group takes it.
                    consumed.insert(guid.clone());
                    continue;
                }
                consumed.extend(members.iter().cloned());
                match members.len() {
                    2 => {
                        target.insert(members[0].clone(), (Some(members[1].clone()), None));
                        target.insert(members[1].clone(), (Some(members[0].clone()), None));
                    }
                    3 | 4 => {
                        let mut order: Vec<String> = listed
                            .iter()
                            .filter(|g| members.contains(g))
                            .cloned()
                            .collect::<Vec<_>>();
                        order.dedup();
                        let mut seen: BTreeSet<String> = BTreeSet::new();
                        order.retain(|g| seen.insert(g.clone()));
                        for m in &members {
                            if !order.contains(m) {
                                order.push(m.clone());
                            }
                        }
                        for m in &members {
                            target.insert(m.clone(), (None, Some(order.clone())));
                        }
                    }
                    _ => untouched.extend(members),
                }
            }
            for (guid, handle, t) in &tabs {
                if untouched.contains(guid) {
                    continue;
                }
                let (partner, list) = target.get(guid).cloned().unwrap_or_default();
                let current_partner = t.split_partner_guid.clone().filter(|p| !p.is_empty());
                let current_list = Some(list_of(t)).filter(|l| !l.is_empty());
                if current_partner != partner || current_list != list {
                    let raw = list.map(|l| legacy_import::encode_pane_guids(&l));
                    edits.push((handle.clone(), partner, raw));
                }
            }
        }
        for (handle, partner, list) in edits {
            self.edit_tab(&handle, R::SplitMembersInconsistent, |t| {
                t.split_partner_guid = partner;
                t.split_pane_guids = list;
            });
        }
    }

    /// Bookmarks and folders of one folder with equal indices: the legacy
    /// sidebar orders siblings by index, then creation date, then fetch
    /// order; the core by index, then local ID. Where a group holds such a
    /// tie and the two orders differ, the group's indices are written in the
    /// legacy order. Pins need nothing: the legacy grid orders by index, then
    /// GUID, which is the core's order.
    pub(super) fn sibling_order(&mut self) {
        let mut groups: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
        let mut tabs: Vec<Option<(i64, &str)>> = vec![None; self.records.len()];
        for (position, r) in self.records.iter().enumerate() {
            if let Body::MacTab(t) = &r.body
                && bookmarkish(t)
                && let Some(parent) = &t.parent
            {
                groups.entry(parent).or_default().push(position);
                tabs[position] = Some((t.index, &t.guid));
            }
        }
        let mut edits: Vec<(Vec<u8>, i64)> = Vec::new();
        for members in groups.into_values() {
            let indices: BTreeSet<i64> = members
                .iter()
                .filter_map(|m| tabs[*m].map(|(index, _)| index))
                .collect();
            if indices.len() == members.len() {
                continue;
            }
            let mut core = members.clone();
            core.sort_by_key(|m| tabs[*m]);
            let mut legacy = members;
            legacy.sort_by(|a, b| self.drawn_before(&self.records[*a], &self.records[*b]));
            if legacy == core {
                continue;
            }
            for (index, member) in legacy.into_iter().enumerate() {
                edits.push((self.records[member].handle.clone(), index as i64));
            }
        }
        for (handle, index) in edits {
            self.edit_tab(&handle, R::SiblingIndexTie, |t| t.index = index);
        }
    }

    /// A bookmark's or folder's sync identity and a rule's merge partner in an
    /// export without any legacy sync state (it was lost, or a repair dropped
    /// its last part): nothing claims them, and no target with them mounts.
    /// They are dropped. The planner does not refuse them, so this runs once
    /// after its repairs; the rows are then those of a store that never
    /// synced, which a join matches to the account's by content.
    pub(super) fn identities_without_state(&mut self) {
        if !crate::legacy_sync::read(&self.records).is_ok_and(|state| !state.any()) {
            return;
        }
        let mut rows = Vec::new();
        let mut rules = Vec::new();
        for r in &self.records {
            match &r.body {
                Body::MacTab(t) if bookmarkish(t) && t.sync_id.is_some() => {
                    rows.push(r.handle.clone());
                }
                Body::MacUrlRule(u) if u.merge_partner_sync_id.is_some() => {
                    rules.push(r.handle.clone());
                }
                _ => {}
            }
        }
        for handle in rows {
            self.clear_sync_id(
                &handle,
                RefusalReason::BookmarkCursorMissing,
                Action::BookkeepingDropped,
            );
        }
        for handle in rules {
            self.edit_rule(&handle, RefusalReason::RuleMergePartnerInvalid, |u| {
                u.merge_partner_sync_id = None;
            });
        }
    }

    fn account_default(&self, key: &str) -> Option<Vec<u8>> {
        self.records.iter().find_map(|r| match &r.body {
            Body::Default(d) if d.domain == DefaultsDomain::Account && d.key == key => {
                Some(r.handle.clone())
            }
            _ => None,
        })
    }

    fn edit_rule(
        &mut self,
        handle: &[u8],
        reason: RefusalReason,
        edit: impl FnOnce(&mut MacUrlRule),
    ) {
        self.edit_body(handle, reason, |b| {
            if let Body::MacUrlRule(u) = b {
                edit(u);
            }
        });
    }

    fn clear_sync_id(&mut self, handle: &[u8], reason: RefusalReason, action: Action) {
        let Some(index) = self.index(handle) else {
            return;
        };
        let changed = match &mut self.records[index].body {
            Body::MacProfile(p) => p.sync_id.take().is_some(),
            Body::MacTab(t) => t.sync_id.take().is_some(),
            Body::MacUrlRule(u) => u.sync_id.take().is_some(),
            _ => false,
        };
        if changed {
            self.changes += 1;
            self.mark(handle, reason, action);
        }
    }

    /// A Profile row for a `profileId` that a Space names: the legacy strip
    /// shows the Space, and the core marks such a Profile unavailable until
    /// the device has it.
    fn add_profile(&mut self, profile_id: &str, reason: RefusalReason) {
        if self
            .records
            .iter()
            .any(|r| matches!(&r.body, Body::MacProfile(p) if p.profile_id == profile_id))
        {
            return;
        }
        let guid = derived(&[b"profile-of-space", profile_id.as_bytes()]);
        self.moved.set(true);
        self.records.push(Record {
            handle: format!("normalized/profile/{guid}").into_bytes(),
            body: Body::MacProfile(MacProfile {
                guid,
                profile_id: profile_id.to_owned(),
                display_name: None,
                sync_id: None,
                created_date: None,
                tabs: Vec::new(),
                bookmark_root: None,
            }),
            extensions: Vec::new(),
        });
        self.changes += 1;
        let spaces: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| matches!(&r.body, Body::MacSpace(s) if s.profile_id == profile_id))
            .map(|r| r.handle.clone())
            .collect();
        for handle in spaces {
            self.mark(&handle, reason, Action::Repaired);
        }
    }

    /// A row whose `profileId` disagrees with its Profile relationship or
    /// names no Profile: a bookmark list reads the relationship; a Pin
    /// collection reads `profileId`.
    fn owner_string(&mut self, handle: &[u8], t: &MacTab, reason: RefusalReason) {
        if bookmarkish(t) {
            match t.profile.as_deref().and_then(|p| self.profile_by_handle(p)) {
                Some(p) => {
                    let id = p.profile_id.clone();
                    self.edit_tab(handle, reason, |t| t.profile_id = Some(id));
                }
                None => self.drop_record(handle, reason, Action::DroppedNotShown),
            }
            return;
        }
        if t.kind != PIN {
            // Open tabs are never shown.
            self.drop_record(handle, reason, Action::DroppedNotShown);
            return;
        }
        let scope = self.pin_scope();
        if scope == "app" && t.profile_id.is_none() && t.space_id.is_none() {
            self.edit_tab(handle, reason, |t| t.profile = None);
            return;
        }
        // A Pin collection reads both the `profileId` and the relationship:
        // under Space scope the one that owns the Pin's Space shows it, else
        // the `profileId`, else the relationship.
        let named = t.profile_id.clone().and_then(|id| {
            self.records.iter().find_map(|r| match &r.body {
                Body::MacProfile(p) if p.profile_id == id => Some((r.handle.clone(), id.clone())),
                _ => None,
            })
        });
        let related = t.profile.as_deref().and_then(|h| {
            self.profile_by_handle(h)
                .map(|p| (h.to_vec(), p.profile_id.clone()))
        });
        let owner = t
            .space_id
            .as_ref()
            .filter(|_| scope == "space")
            .and_then(|id| {
                self.records.iter().find_map(|r| match &r.body {
                    Body::MacSpace(s) if &s.space_id == id => Some(s.profile_id.clone()),
                    _ => None,
                })
            });
        let chosen = match &related {
            Some((_, id)) if owner.as_ref() == Some(id) => related,
            _ => named.or(related),
        };
        match chosen {
            Some((profile, id)) => self.edit_tab(handle, reason, |t| {
                t.profile = Some(profile);
                t.profile_id = Some(id);
            }),
            None => self.drop_record(handle, reason, Action::DroppedNotShown),
        }
    }

    /// The stored Pin scope as the legacy client reads it.
    fn pin_scope(&self) -> &'static str {
        let stored = self.records.iter().find_map(|r| match &r.body {
            Body::MacDataSettings(s) => Some(s.pinned_tab_scope.as_str()),
            _ => None,
        });
        match stored {
            Some("app") => "app",
            Some("space") => "space",
            _ => "profile",
        }
    }

    /// The Tab rows of the GUID `guid`. Open tabs are never shown: they give
    /// way to a Pin or bookmark. Of two Pins of one collection the first in
    /// grid order is shown, and the legacy startup repair deletes the other.
    /// What is left is shown in places of its own: one row keeps the GUID (one
    /// that the stored scope shows before a Pin kept for another scope), each
    /// other one takes a derived GUID, which the split links of a Pin's own
    /// collection follow.
    fn duplicate_guid(&mut self, guid: &str, reason: RefusalReason) {
        struct Row {
            handle: Vec<u8>,
            kind: i64,
            place: (Option<String>, Option<String>),
            index: i64,
        }
        let scope = self.pin_scope();
        let mut rows: Vec<Row> = self
            .records
            .iter()
            .filter_map(|r| match &r.body {
                Body::MacTab(t) if t.guid == guid => Some(Row {
                    handle: r.handle.clone(),
                    kind: t.kind,
                    place: (t.profile_id.clone(), t.space_id.clone()),
                    index: t.index,
                }),
                _ => None,
            })
            .collect();
        rows.sort_by_key(|r| {
            r.kind == PIN
                && match scope {
                    "app" => r.place != (None, None),
                    "space" => r.place.1.is_none(),
                    _ => r.place.0.is_none() || r.place.1.is_some(),
                }
        });
        let shown = |r: &Row| matches!(r.kind, PIN | BOOKMARK | FOLDER);
        let any_shown = rows.iter().any(shown);
        let mut kept = false;
        for (position, row) in rows.iter().enumerate() {
            let hidden = if shown(row) {
                row.kind == PIN
                    && rows.iter().enumerate().any(|(other, o)| {
                        o.kind == PIN
                            && o.place == row.place
                            && (o.index, other) < (row.index, position)
                    })
            } else {
                any_shown || kept
            };
            if hidden {
                self.drop_record(&row.handle, reason, Action::DroppedNotShown);
            } else if kept {
                let fresh = derived(&[b"tab", &row.handle]);
                self.edit_tab(&row.handle, reason, |t| t.guid = fresh.clone());
                if row.kind == PIN {
                    self.relink_pins(&row.place, guid, &fresh, reason);
                }
            } else {
                kept = true;
            }
        }
    }

    /// The split links of the Pins of the collection `place` that name `old`
    /// name `fresh`.
    fn relink_pins(
        &mut self,
        place: &(Option<String>, Option<String>),
        old: &str,
        fresh: &str,
        reason: RefusalReason,
    ) {
        let handles: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| {
                matches!(&r.body, Body::MacTab(t) if t.kind == PIN
                    && (&t.profile_id, &t.space_id) == (&place.0, &place.1))
            })
            .map(|r| r.handle.clone())
            .collect();
        for handle in handles {
            self.edit_tab(&handle, reason, |t| {
                if t.split_partner_guid.as_deref() == Some(old) {
                    t.split_partner_guid = Some(fresh.to_owned());
                }
                let list = t
                    .split_pane_guids
                    .as_deref()
                    .and_then(crate::legacy_import::decode_pane_guids);
                if let Some(mut list) = list.filter(|l| l.iter().any(|g| g == old)) {
                    for member in list.iter_mut().filter(|g| *g == old) {
                        *member = fresh.to_owned();
                    }
                    t.split_pane_guids = Some(crate::legacy_import::encode_pane_guids(&list));
                }
            });
        }
    }

    fn duplicate_profile(&mut self, handle: &[u8], p: &MacProfile, reason: RefusalReason) {
        let Some(first) = self.records.iter().find_map(|r| match &r.body {
            Body::MacProfile(o) if o.profile_id == p.profile_id => Some(r.handle.clone()),
            _ => None,
        }) else {
            return;
        };
        if first == handle {
            return;
        }
        // The legacy store holds one Profile per ID: its rows follow the first.
        let rows: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| matches!(&r.body, Body::MacTab(t) if t.profile.as_deref() == Some(handle)))
            .map(|r| r.handle.clone())
            .collect();
        for row in rows {
            let first = first.clone();
            self.edit_tab(&row, reason, |t| t.profile = Some(first));
        }
        self.drop_record(handle, reason, Action::DroppedNotShown);
    }

    /// A split link that is not a reciprocal pair: the legacy Pin grid mirrors
    /// a one-sided link of one collection into a pair; any other link leaves
    /// a plain Pin.
    fn fix_pair(&mut self, handle: &[u8], t: &MacTab, reason: RefusalReason) {
        let Some(partner_guid) = t.split_partner_guid.clone() else {
            return;
        };
        let partner = self.records.iter().find_map(|r| match &r.body {
            Body::MacTab(p) if p.kind == PIN && p.guid == partner_guid => {
                Some((r.handle.clone(), p.clone()))
            }
            _ => None,
        });
        match partner {
            Some((h, p))
                if h != handle
                    && p.guid != t.guid
                    && p.profile_id == t.profile_id
                    && p.space_id == t.space_id
                    && p.is_pinned_tab_dormant == t.is_pinned_tab_dormant
                    && p.split_partner_guid.is_none() =>
            {
                let guid = t.guid.clone();
                self.edit_tab(&h, reason, |p| p.split_partner_guid = Some(guid));
            }
            Some((h, p)) if h != handle && p.split_partner_guid.as_deref() == Some(&t.guid) => {
                // Reciprocal already; another half of the pair differs.
                self.edit_tab(handle, reason, |t| t.split_partner_guid = None);
                self.edit_tab(&h, reason, |p| p.split_partner_guid = None);
            }
            _ => self.edit_tab(handle, reason, |t| t.split_partner_guid = None),
        }
    }

    /// Pins that name one partner: the partner's own link decides, else the
    /// first in grid order forms the split; the others are plain Pins.
    fn fix_shared(&mut self, t: &MacTab, reason: RefusalReason) {
        let Some(partner) = t.split_partner_guid.clone() else {
            return;
        };
        let back = self.records.iter().find_map(|r| match &r.body {
            Body::MacTab(p) if p.kind == PIN && p.guid == partner => p.split_partner_guid.clone(),
            _ => None,
        });
        let mut naming: Vec<(i64, String, Vec<u8>)> = self
            .records
            .iter()
            .filter_map(|r| match &r.body {
                Body::MacTab(p)
                    if p.kind == PIN && p.split_partner_guid.as_deref() == Some(&partner) =>
                {
                    Some((p.index, p.guid.clone(), r.handle.clone()))
                }
                _ => None,
            })
            .collect();
        naming.sort();
        let keep = naming
            .iter()
            .position(|(_, guid, _)| back.as_deref() == Some(guid))
            .unwrap_or(0);
        for (position, (_, _, h)) in naming.into_iter().enumerate() {
            if position != keep {
                self.edit_tab(&h, reason, |p| p.split_partner_guid = None);
            }
        }
    }

    /// Live Pins of one lineage and owner: the legacy client collapses exact
    /// copies at launch and keeps divergent ones as separate Pins. The first
    /// in grid order keeps the lineage (the one that the legacy client keeps
    /// at ordinal zero); each other one takes a lineage derived from the
    /// lineage and its own GUID, which no other device derives.
    fn pin_variants(&mut self, reason: RefusalReason) {
        let mut groups: BTreeMap<PinGroup, Vec<(i64, String, Vec<u8>)>> = BTreeMap::new();
        for r in &self.records {
            if let Body::MacTab(t) = &r.body
                && t.kind == PIN
                && !t.is_pinned_tab_dormant
            {
                let lineage = crate::pin_identity::local_lineage_key(
                    t.pin_lineage_id.as_deref().unwrap_or(&t.guid),
                );
                groups
                    .entry((lineage, t.space_id.clone(), t.profile_id.clone()))
                    .or_default()
                    .push((t.index, t.guid.clone(), r.handle.clone()));
            }
        }
        for ((lineage, _, _), mut members) in groups {
            if members.len() < 2 {
                continue;
            }
            members.sort();
            let mut seen = Vec::new();
            for (_, guid, handle) in members {
                let Some(t) = self.tab(&handle) else { continue };
                let signature = (
                    t.title.clone(),
                    t.url.clone(),
                    t.split_partner_guid.clone(),
                    t.split_pane_guids.clone(),
                    // The legacy client tells copies apart by it, also
                    // outside a split.
                    t.layout.clone(),
                );
                if seen.contains(&signature) {
                    self.drop_record(&handle, reason, Action::DroppedNotShown);
                    continue;
                }
                if !seen.is_empty() {
                    let id = derived(&[b"pin-variant", lineage.as_bytes(), guid.as_bytes()]);
                    self.edit_tab(&handle, reason, |t| t.pin_lineage_id = Some(id));
                }
                seen.push(signature);
            }
        }
    }

    /// Replaces each date of the record that the core cannot store or stamp
    /// with the record's creation or update date, else the reference date.
    fn fix_dates(&mut self, handle: &[u8], reason: RefusalReason) {
        self.edit_body(handle, reason, |body| {
            let fix = |dates: &mut [&mut u64]| {
                let fallback = dates.iter().map(|d| **d).find(|d| usable(*d)).unwrap_or(0);
                for d in dates.iter_mut() {
                    if !usable(**d) {
                        **d = fallback;
                    }
                }
            };
            match body {
                Body::MacProfile(p) => {
                    if p.created_date.is_some_and(|d| !usable(d)) {
                        p.created_date = Some(0);
                    }
                }
                Body::MacSpace(MacSpace {
                    created_date,
                    updated_date,
                    ..
                }) => fix(&mut [created_date, updated_date]),
                Body::MacTab(t) => {
                    let mut base = [t.created_date, t.updated_date];
                    fix(&mut base.each_mut());
                    let fallback = base[0];
                    [t.created_date, t.updated_date] = base;
                    for d in [
                        &mut t.last_seen,
                        &mut t.content_updated_date,
                        &mut t.location_updated_date,
                    ] {
                        if d.is_some_and(|v| !usable(v)) {
                            *d = Some(fallback);
                        }
                    }
                }
                Body::MacUrlRule(u) => {
                    if !usable(u.created_date) {
                        u.created_date = [u.content_updated_date, u.target_updated_date]
                            .into_iter()
                            .flatten()
                            .find(|d| usable(*d))
                            .unwrap_or(0);
                    }
                    let fallback = u.created_date;
                    for d in [
                        &mut u.content_updated_date,
                        &mut u.target_updated_date,
                        &mut u.deleted_date,
                    ] {
                        if d.is_some_and(|v| !usable(v)) {
                            *d = Some(fallback);
                        }
                    }
                }
                _ => {}
            }
        });
    }

    /// Drops a bookmark or folder and every row under it in its own list
    /// (the legacy list shows none of them).
    fn drop_subtree(&mut self, handle: &[u8], reason: RefusalReason) {
        let Some(top) = self.tab(handle).cloned() else {
            return;
        };
        let list = self.list_of(&top);
        let mut children: BTreeMap<&[u8], Vec<&[u8]>> = BTreeMap::new();
        for r in &self.records {
            if let Body::MacTab(t) = &r.body
                && let Some(parent) = t.parent.as_deref()
                && bookmarkish(t)
                && self.list_of(t) == list
            {
                children.entry(parent).or_default().push(&r.handle);
            }
        }
        let mut doomed = vec![handle.to_vec()];
        let mut seen: BTreeSet<Vec<u8>> = doomed.iter().cloned().collect();
        let mut index = 0;
        while index < doomed.len() {
            for child in children
                .remove(doomed[index].as_slice())
                .unwrap_or_default()
            {
                if seen.insert(child.to_vec()) {
                    doomed.push(child.to_vec());
                }
            }
            index += 1;
        }
        for h in doomed {
            self.drop_record(&h, reason, Action::DroppedNotShown);
        }
    }

    /// Places every bookmark list as the legacy sidebar shows it
    /// (`BookmarkManager.mappedModels`): the root is the list's first
    /// parentless folder in fetch order (creation date); every other
    /// parentless row and every row whose parent is outside the list is
    /// shown at the top level, before the root's own children, parentless
    /// rows first. The root pointers name the roots so chosen.
    fn fix_tree(&mut self, reason: RefusalReason, refused: &BTreeSet<Vec<u8>>) {
        let mut lists: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for (index, r) in self.records.iter().enumerate() {
            if let Body::MacTab(t) = &r.body
                && bookmarkish(t)
                && let Some(list) = self.list_of(t)
            {
                lists.entry(list).or_default().push(index);
            }
        }
        let mut roots: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
        for (list, members) in lists {
            let tab = |i: usize| match &self.records[i].body {
                Body::MacTab(t) => t,
                _ => unreachable!("a list holds tabs"),
            };
            let handles: BTreeSet<&[u8]> = members
                .iter()
                .map(|i| self.records[*i].handle.as_slice())
                .collect();
            let root = members
                .iter()
                .copied()
                .filter(|i| tab(*i).kind == FOLDER && tab(*i).parent.is_none())
                .min_by(|a, b| self.drawn_before(&self.records[*a], &self.records[*b]))
                .map(|i| self.records[i].handle.clone());
            let mut top: Vec<(u8, usize)> = Vec::new();
            let mut first_child = i64::MAX;
            for &i in &members {
                let t = tab(i);
                if Some(&self.records[i].handle) == root.as_ref() {
                    continue;
                }
                match t.parent.as_deref() {
                    None => top.push((0, i)),
                    Some(p) if !handles.contains(p) => top.push((1, i)),
                    Some(p) if Some(p) == root.as_deref() => first_child = first_child.min(t.index),
                    Some(_) => {}
                }
            }
            if top.is_empty() {
                if let Some(root) = root {
                    roots.insert(list, root);
                }
                continue;
            }
            let root = match root {
                Some(root) => root,
                None => self.add_root(&list, &members),
            };
            top.sort_by(|(a, i), (b, j)| {
                a.cmp(b)
                    .then_with(|| self.drawn_before(&self.records[*i], &self.records[*j]))
            });
            let base = if first_child == i64::MAX {
                top.len() as i64
            } else {
                first_child
            };
            let count = top.len() as i64;
            let moves: Vec<(Vec<u8>, i64)> = top
                .into_iter()
                .enumerate()
                .map(|(position, (_, i))| {
                    (
                        self.records[i].handle.clone(),
                        base.saturating_sub(count - position as i64),
                    )
                })
                .collect();
            for (handle, index) in moves {
                let root = root.clone();
                self.edit_tab(&handle, reason, |t| {
                    t.parent = Some(root);
                    t.index = index;
                });
            }
            roots.insert(list, root);
        }
        // Children lists follow the parents.
        let mut owned: BTreeMap<&[u8], Vec<Vec<u8>>> = BTreeMap::new();
        for r in &self.records {
            if let Body::MacTab(t) = &r.body
                && let Some(parent) = &t.parent
            {
                owned.entry(parent).or_default().push(r.handle.clone());
            }
        }
        let parents: Vec<(Vec<u8>, Vec<Vec<u8>>)> = self
            .records
            .iter()
            .filter(|r| matches!(&r.body, Body::MacTab(_)))
            .map(|r| {
                let children = owned.remove(r.handle.as_slice()).unwrap_or_default();
                (r.handle.clone(), children)
            })
            .collect();
        for (handle, children) in parents {
            let same = self.tab(&handle).is_some_and(|t| {
                t.children.len() == children.len()
                    && t.children.iter().collect::<BTreeSet<_>>()
                        == children.iter().collect::<BTreeSet<_>>()
            });
            if !same {
                self.edit_tab(&handle, reason, |t| t.children = children);
            }
        }
        // Every list with a root is named by the pointer of its Space or, for
        // the default Space, of its Profile (the legacy sidebar never reads
        // them). Any other pointer stays, unless it was refused or names a
        // row which is no root any more.
        let stale = |pointer: &Option<Vec<u8>>| {
            pointer.as_deref().is_some_and(|p| {
                self.tab(p)
                    .is_none_or(|t| t.parent.is_some() || t.kind != FOLDER)
            })
        };
        let pointers: Vec<(Vec<u8>, Option<Vec<u8>>)> = self
            .records
            .iter()
            .filter_map(|r| {
                let (list, pointer) = match &r.body {
                    Body::MacSpace(s) => {
                        ((s.profile_id.clone(), s.space_id.clone()), &s.bookmark_root)
                    }
                    Body::MacProfile(p) => (
                        (p.profile_id.clone(), DEFAULT_SPACE.to_owned()),
                        &p.bookmark_root,
                    ),
                    _ => return None,
                };
                let root = roots.get(&list).cloned();
                let wrong = match &root {
                    Some(_) => *pointer != root,
                    None => refused.contains(&r.handle) || stale(pointer),
                };
                wrong.then(|| (r.handle.clone(), root))
            })
            .collect();
        for (handle, root) in pointers {
            self.edit_body(&handle, reason, |b| match b {
                Body::MacSpace(s) => s.bookmark_root = root,
                Body::MacProfile(p) => p.bookmark_root = root,
                _ => {}
            });
        }
    }

    /// A root folder for a list without a parentless folder, so that the
    /// rows that the legacy list shows at its top level have a place.
    fn add_root(&mut self, list: &(String, String), members: &[usize]) -> Vec<u8> {
        let template = match &self.records[members[0]].body {
            Body::MacTab(t) => (**t).clone(),
            _ => unreachable!("a list holds tabs"),
        };
        let earliest = members
            .iter()
            .filter_map(|i| match &self.records[*i].body {
                Body::MacTab(t)
                    if self.manifest.source_kind == crate::legacy_export::SourceKind::Windows
                        || usable(t.created_date) =>
                {
                    Some(t.created_date)
                }
                _ => None,
            })
            .min_by(|a, b| self.date_order(*a, *b))
            .unwrap_or(0);
        let guid = derived(&[b"root", list.0.as_bytes(), list.1.as_bytes()]);
        let handle = format!("normalized/root/{guid}").into_bytes();
        self.moved.set(true);
        self.records.push(Record {
            handle: handle.clone(),
            body: Body::MacTab(Box::new(MacTab {
                guid,
                title: String::new(),
                index: 0,
                url: String::new(),
                favicon: None,
                created_date: earliest,
                updated_date: earliest,
                kind: FOLDER,
                override_title: None,
                is_openned: false,
                is_created_by_chromium: false,
                need_update_meta_data: false,
                space_id: Some(list.1.clone()),
                profile_id: Some(list.0.clone()),
                secondary_url: None,
                secondary_title: None,
                split_extra_panes: None,
                split_partner_guid: None,
                split_pane_guids: None,
                layout: None,
                last_seen: None,
                pin_lineage_id: None,
                is_pinned_tab_dormant: false,
                sync_id: None,
                content_updated_date: None,
                location_updated_date: None,
                parent: None,
                children: Vec::new(),
                ..template
            })),
            extensions: Vec::new(),
        });
        self.changes += 1;
        handle
    }
}
