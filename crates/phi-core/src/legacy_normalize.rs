//! The normalization of a legacy Mac export before its import (import as
//! shown, the owner's decision of 2026-12-15; `docs/import-as-shown.md`).
//!
//! The import shows what the legacy client showed. A sealed export that the
//! planner would refuse is not refused as a whole: [`normalize`] builds a
//! normalized copy that the legacy client would have shown the same way, and
//! counts what it changed. It is one deterministic, pure function of the
//! sealed export (and of the account, which decides whether the device's
//! settings are proven): the build and the verification both call it, so a
//! restart cannot decide differently. New identities are derived from the
//! export, never random. The sealed export, its digest and the journal stay
//! unchanged.
//!
//! The planner stays the judge: the normalization plans the export, repairs
//! each record and sync entry that a refusal names by the rule of its reason
//! (the legacy client's own selection or fallback), and plans again until
//! nothing is refused. A reason without a repair, or a repair that changes
//! nothing, drops the refused record ("dropped although shown" for content,
//! the bookkeeping otherwise), but never a Profile or a Space, whose content
//! would go with it. The planner's refusal remains the backstop behind the
//! normalization.
//!
//! Every source record ends with one outcome: imported unchanged, repaired or
//! dropped; a sync entry (a cursor, a mapping) that is dropped or changed is
//! counted on its own. Nothing is dropped without a count.
use crate::legacy_export::{
    Body, DefaultsDomain, FileKind, FilePart, MacProfile, MacTab, Manifest, Record,
};
use crate::legacy_import::{self, Context, Faults, RefusalReason, RefusedRecordKind};
use crate::timestamp::LocalTimestamp;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[path = "legacy_normalize_sync.rs"]
mod sync_parts;
pub use sync_parts::plist_data;

/// What the normalization did with a record or sync entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Action {
    /// Dropped: the legacy client did not show it.
    DroppedNotShown,
    /// Kept, changed to what the legacy client showed or to its fallback.
    Repaired,
    /// Sync bookkeeping that was wrong or named nothing, dropped; the
    /// content stays.
    BookkeepingDropped,
    /// Dropped although the legacy client showed it: the core cannot hold it.
    DroppedAlthoughShown,
    /// A deletion that the account still awaited, given up: the core cannot
    /// hold it.
    PendingDeletionGivenUp,
}
impl Action {
    pub const ALL: [Self; 5] = [
        Self::DroppedNotShown,
        Self::Repaired,
        Self::BookkeepingDropped,
        Self::DroppedAlthoughShown,
        Self::PendingDeletionGivenUp,
    ];
    /// The host schema's `MigrationDispositionAction` value.
    pub fn code(self) -> i64 {
        match self {
            Self::DroppedNotShown => 1,
            Self::Repaired => 2,
            Self::BookkeepingDropped => 3,
            Self::DroppedAlthoughShown => 4,
            Self::PendingDeletionGivenUp => 5,
        }
    }
    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code)
    }
}

/// The count of the records or sync entries of one record kind that one
/// action took for one reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Disposition {
    pub reason: RefusalReason,
    pub record: RefusedRecordKind,
    pub action: Action,
    pub count: u64,
}

/// A normalized export.
#[derive(Clone, Debug)]
pub struct Normalized {
    pub manifest: Manifest,
    pub records: Vec<Record>,
    /// In `(reason, record kind, action)` order.
    pub dispositions: Vec<Disposition>,
    /// The outcome of each source record that was not imported unchanged, by
    /// handle: `(reason, action)`; a dropped record's outcome is its drop.
    pub outcomes: BTreeMap<Vec<u8>, (RefusalReason, Action)>,
    /// The sync entries that were dropped or changed, by `(part, key)`.
    pub entries: BTreeMap<(String, String), (RefusalReason, RefusedRecordKind, Action)>,
}

/// Reasons of the Pin grid's split groups and of equal Pins, which compare
/// the groups.
const GROUPS: [RefusalReason; 6] = [
    RefusalReason::SplitPartnerMissing,
    RefusalReason::SplitPartnerKindMismatch,
    RefusalReason::SplitPairMismatch,
    RefusalReason::SplitPartnerShared,
    RefusalReason::PinLineageDuplicate,
    RefusalReason::UnpublishedPinIntentRefused,
];

/// Rounds of planning before the normalization drops every refused record
/// outright, and before it gives up (the planner's refusal then stands).
const ESCALATE: usize = 24;
const ROUNDS: usize = 48;

/// How much of the legacy sync state a normalized copy keeps. The planner
/// judges what it reads; the store's own mount judges more (the order of a
/// cursor's fields, the mappings against the cursors), and a store that it
/// refuses would cost the user every row. So the build tries these in the
/// order of [`SyncKept::ALL`] and takes the first whose target mounts; the
/// verification finds the same one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncKept {
    All,
    /// Without the cursors of these tables: their rows are matched again at
    /// the full replay, as after a table that the legacy client discarded.
    Without(&'static [&'static str]),
    /// None: the store of an account that has to be set up again. The last
    /// step, so a cursor table is never kept back at the cost of the rows. The
    /// enrollment goes with what can block it (a required setup above all).
    Nothing,
}
impl SyncKept {
    pub const ALL: [Self; 7] = {
        use crate::legacy_sync::{OWNED_FILES, SPACE_TABLE_KEY};
        [
            Self::All,
            Self::Without(&[OWNED_FILES[0]]),
            Self::Without(&[OWNED_FILES[1]]),
            Self::Without(&[OWNED_FILES[2]]),
            Self::Without(&[SPACE_TABLE_KEY]),
            Self::Without(&[
                OWNED_FILES[0],
                OWNED_FILES[1],
                OWNED_FILES[2],
                SPACE_TABLE_KEY,
            ]),
            Self::Nothing,
        ]
    };
}

/// The normalized copy of the sealed export `records` with its `manifest`
/// (see the module). `account` is the build's account (the planner's
/// [`Context::account`]).
pub fn normalize(manifest: &Manifest, records: &[Record], account: Option<&str>) -> Normalized {
    normalize_keeping(manifest, records, account, SyncKept::All)
}

/// [`normalize`] with only the part `kept` of the legacy sync state.
pub fn normalize_keeping(
    manifest: &Manifest,
    records: &[Record],
    account: Option<&str>,
    kept: SyncKept,
) -> Normalized {
    let mut work = Work {
        manifest: manifest.clone(),
        records: records.to_vec(),
        source: records
            .iter()
            .map(|r| (r.handle.clone(), RefusedRecordKind::of(r)))
            .collect(),
        outcomes: BTreeMap::new(),
        entries: BTreeMap::new(),
        dates: records
            .iter()
            .filter_map(|r| match &r.body {
                Body::MacTab(t) => Some((r.handle.clone(), t.created_date)),
                _ => None,
            })
            .collect(),
        positions: RefCell::default(),
        moved: Cell::new(true),
        changes: 0,
    };
    let context = Context { now: 0, account };
    work.keep_sync(kept);
    work.stray_settings();
    work.pane_titles();
    work.dormant_pins();
    // The split groups are formed once, from the Pins that are left when every
    // other repair is done: a repaired owner or a dropped copy changes them.
    let mut grouped = false;
    for round in 0..ROUNDS {
        let plan = legacy_import::faults_at(&work.manifest, &work.records, context);
        let accepted = plan.is_ok();
        if accepted && grouped {
            break;
        }
        let mut faults = plan.err().map(|(_, faults)| faults).unwrap_or_default();
        if !grouped {
            faults
                .records
                .retain(|(reason, _)| !GROUPS.contains(reason));
            if faults.records.is_empty() && faults.entries.is_empty() {
                grouped = true;
                let before = work.changes;
                work.pin_grid();
                if accepted && work.changes == before {
                    break;
                }
                continue;
            }
        }
        let before = work.changes;
        if round < ESCALATE {
            work.repair(&faults);
        }
        if work.changes == before {
            work.escalate(&faults);
        }
    }
    work.sibling_order();
    work.identities_without_state();
    work.finish()
}

pub(crate) struct Work {
    manifest: Manifest,
    records: Vec<Record>,
    /// The handles of the sealed export's records, with their kinds.
    source: BTreeMap<Vec<u8>, RefusedRecordKind>,
    outcomes: BTreeMap<Vec<u8>, (RefusalReason, Action)>,
    entries: BTreeMap<(String, String), (RefusalReason, RefusedRecordKind, Action)>,
    /// The creation date of each Tab row of the sealed export: the legacy
    /// sidebar orders by it, also where the core cannot store it.
    dates: BTreeMap<Vec<u8>, u64>,
    /// The positions of the records by handle (see [`Work::index`]), and
    /// whether a record was added or removed since they were read.
    positions: RefCell<HashMap<Vec<u8>, usize>>,
    moved: Cell<bool>,
    changes: u64,
}

/// Tab kinds of the legacy store (`TabDataType`).
const PIN: i64 = 1;
const BOOKMARK: i64 = 2;
const FOLDER: i64 = 3;
const DEFAULT_SPACE: &str = "default-space";

fn bookmarkish(t: &MacTab) -> bool {
    matches!(t.kind, BOOKMARK | FOLDER)
}

/// A derived identity: a lowercase UUID-shaped hash of `parts`, stable for
/// the export and distinct for each source record that it is derived from.
fn derived(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"phi-import-as-shown");
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let hex: String = hasher.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Whether the core stores `bits` (an Apple reference date) and derives its
/// stamps.
fn usable(bits: u64) -> bool {
    LocalTimestamp::from_apple_reference_bits(bits)
        .ok()
        .is_some_and(|d| {
            legacy_import::rule_ms(d).is_some()
                && legacy_import::first_publication_stamp(d).is_some()
        })
}

impl Work {
    fn index(&self, handle: &[u8]) -> Option<usize> {
        let at = |index: &usize| self.records.get(*index).is_some_and(|r| r.handle == handle);
        let known = self.positions.borrow().get(handle).copied();
        if let Some(index) = known {
            // A removal only moves the later records towards the front.
            let last = (index + 1).min(self.records.len());
            let near = last.saturating_sub(512)..last;
            if let Some(index) = near.rev().find(at) {
                return Some(index);
            }
        }
        // Absent, or too far away: the positions are read again if a record
        // moved since.
        if !self.moved.get() {
            return None;
        }
        let mut positions = self.positions.borrow_mut();
        positions.clear();
        for (index, r) in self.records.iter().enumerate() {
            positions.entry(r.handle.clone()).or_insert(index);
        }
        self.moved.set(false);
        positions.get(handle).copied()
    }

    /// The first thing that happened to a record is its outcome; only its drop
    /// replaces it.
    fn mark(&mut self, handle: &[u8], reason: RefusalReason, action: Action) {
        if !self.source.contains_key(handle) {
            return;
        }
        self.outcomes
            .entry(handle.to_vec())
            .or_insert((reason, action));
    }

    fn drop_record(&mut self, handle: &[u8], reason: RefusalReason, action: Action) {
        if let Some(index) = self.index(handle) {
            self.records.remove(index);
            self.moved.set(true);
            // What happened to the record before it was dropped no longer
            // counts.
            self.outcomes.remove(handle);
            self.mark(handle, reason, action);
            self.changes += 1;
        }
    }

    fn date_order(&self, a: u64, b: u64) -> std::cmp::Ordering {
        if self.manifest.source_kind == crate::legacy_export::SourceKind::Windows {
            (a as i64).cmp(&(b as i64))
        } else {
            f64::from_bits(a).total_cmp(&f64::from_bits(b))
        }
    }

    /// The order of two bookmark rows of one list as the legacy sidebar draws
    /// them: the index, then the fetch order (creation date); where that is
    /// undefined, the export's own order, which is the handles'.
    fn drawn_before(&self, a: &Record, b: &Record) -> std::cmp::Ordering {
        let index = |r: &Record| match &r.body {
            Body::MacTab(t) => t.index,
            _ => 0,
        };
        let date = |r: &Record| self.dates.get(&r.handle).copied().unwrap_or(0);
        index(a)
            .cmp(&index(b))
            .then(self.date_order(date(a), date(b)))
            .then(a.handle.cmp(&b.handle))
    }

    fn tab(&self, handle: &[u8]) -> Option<&MacTab> {
        match &self.index(handle).map(|i| &self.records[i].body) {
            Some(Body::MacTab(t)) => Some(t),
            _ => None,
        }
    }

    fn tab_mut(&mut self, handle: &[u8]) -> Option<&mut MacTab> {
        let index = self.index(handle)?;
        match &mut self.records[index].body {
            Body::MacTab(t) => Some(t),
            _ => None,
        }
    }

    fn profile_by_handle(&self, handle: &[u8]) -> Option<&MacProfile> {
        match &self.index(handle).map(|i| &self.records[i].body) {
            Some(Body::MacProfile(p)) => Some(p),
            _ => None,
        }
    }

    /// Changes the tab `handle` with `edit`, counting a repair for `reason`
    /// when it changed.
    fn edit_tab(&mut self, handle: &[u8], reason: RefusalReason, edit: impl FnOnce(&mut MacTab)) {
        let Some(tab) = self.tab_mut(handle) else {
            return;
        };
        let before = tab.clone();
        edit(tab);
        if *tab != before {
            self.changes += 1;
            self.mark(handle, reason, Action::Repaired);
        }
    }

    fn edit_body(&mut self, handle: &[u8], reason: RefusalReason, edit: impl FnOnce(&mut Body)) {
        let Some(index) = self.index(handle) else {
            return;
        };
        let before = self.records[index].body.clone();
        edit(&mut self.records[index].body);
        if self.records[index].body != before {
            self.changes += 1;
            self.mark(handle, reason, Action::Repaired);
        }
    }

    /// The bookmark list `(profileId, spaceId)` that shows a bookmark or
    /// folder: its Profile relationship and its `spaceId`
    /// (`LocalStore.bookmarksPublisher`).
    fn list_of(&self, t: &MacTab) -> Option<(String, String)> {
        let profile = self.profile_by_handle(t.profile.as_deref()?)?;
        Some((profile.profile_id.clone(), t.space_id.clone()?))
    }

    /// Whether the earlier record (in record order) of a group of
    /// duplicates is not `handle`, by `key`.
    fn later_duplicate<K: Eq>(&self, handle: &[u8], key: impl Fn(&Record) -> Option<K>) -> bool {
        let Some(mine) = self.index(handle).and_then(|i| key(&self.records[i])) else {
            return false;
        };
        self.records
            .iter()
            .take_while(|r| r.handle != handle)
            .any(|r| key(r).as_ref() == Some(&mine))
    }

    fn finish(self) -> Normalized {
        let mut counts: BTreeMap<(i64, i64, i64), Disposition> = BTreeMap::new();
        let mut add = |reason: RefusalReason, record: RefusedRecordKind, action: Action| {
            counts
                .entry((reason.code(), record.code(), action.code()))
                .or_insert(Disposition {
                    reason,
                    record,
                    action,
                    count: 0,
                })
                .count += 1;
        };
        // A record's kind is its kind in the sealed export.
        for (handle, (reason, action)) in &self.outcomes {
            let kind = self.source[handle];
            add(*reason, kind, *action);
        }
        for (reason, kind, action) in self.entries.values() {
            add(*reason, *kind, *action);
        }
        let mut manifest = self.manifest;
        for (kind, count) in &mut manifest.counts {
            *count = self
                .records
                .iter()
                .filter(|r| r.body.kind() == *kind)
                .count() as u64;
        }
        Normalized {
            manifest,
            records: self.records,
            dispositions: counts.into_values().collect(),
            outcomes: self.outcomes,
            entries: self.entries,
        }
    }
}

#[path = "legacy_normalize_content.rs"]
mod content;

#[cfg(test)]
#[path = "legacy_normalize_tests.rs"]
mod tests;
