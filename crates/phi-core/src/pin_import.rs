//! The import of another browser's pinned entries (M5, 2026-11-17), as the
//! Mac client's Migration from Arc and Zen writes them: every listed owner
//! gets one copy of every entry, in entry order, as `CreatePins` creates it
//! for that owner. The copies of one entry share one lineage, and the second
//! pages of a split entry share another, so that a later widening of the Pin
//! scope collapses them as it collapses the copies of one Pin. The core mints
//! every identity; the host supplies none.
//!
//! As `ImportBookmarks` does, the command skips an entry whose URL the
//! creation check refuses and drops a second page whose URL it refuses, and
//! reports both; which entries those are follows from the request alone.
use super::{Create, NewPin, Owner};
use crate::{
    bookmarks::{creation::UrlInput, import::RowFate},
    commands::Rejection,
    ids::{Generation, LocalTabId, OperationId, StoreId, generate_local_tab_id},
};
use std::collections::BTreeSet;

/// The most rows that one command may plan: entries times owners times two
/// (an entry with a second page is two Pins). Pins are appended to each
/// owner's collection, and an append ranks after the last Pin, so ranks grow
/// with each owner's count; the bound of the other Pin and bookmark batches
/// (1,000) is used for the same reason. Legacy has no bound.
pub const MAX_IMPORTED_PIN_ROWS: usize = 1_000;

/// The second page of a split entry: its own Pin, linked to the first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecondPage {
    pub title: String,
    pub url: UrlInput,
}

/// One entry: the members that `CreatePins` takes for a Pin, and an optional
/// second page with the pair's layout. A layout needs a second page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedPin {
    pub title: String,
    pub url: UrlInput,
    pub second: Option<SecondPage>,
    pub layout: Option<String>,
}

/// An owner that gets a copy of every entry, with what `CreatePins` needs for
/// it: the scope generation and the index among its Pins (absence appends).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyOwner {
    pub owner: Owner,
    pub scope_generation: Generation,
    pub index: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportPins {
    pub entries: Vec<ImportedPin>,
    pub owners: Vec<CopyOwner>,
}

/// One owner's `CreatePins`, and for each of its entries the entry it copies
/// and whether it is the second page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerCopies {
    pub owner: usize,
    pub create: Create,
    pub rows: Vec<(usize, bool)>,
}

impl ImportPins {
    /// The fate of each entry, from the request alone: skipped for every
    /// owner, or kept with its second page dropped.
    pub fn fates(&self) -> Vec<RowFate> {
        self.entries
            .iter()
            .map(|entry| {
                if entry.url.resolve().is_err() {
                    RowFate {
                        skipped: true,
                        second_pane_dropped: false,
                    }
                } else {
                    RowFate {
                        skipped: false,
                        second_pane_dropped: entry
                            .second
                            .as_ref()
                            .is_some_and(|second| second.url.resolve().is_err()),
                    }
                }
            })
            .collect()
    }

    /// The checks of the request alone: an empty list of entries or owners,
    /// the bound, a layout without a second page, two owners that are one
    /// owner, and owners of different scopes.
    pub fn check(&self) -> Result<(), Rejection> {
        if self.entries.is_empty() || self.owners.is_empty() {
            return Err(Rejection::InvalidState);
        }
        if self
            .entries
            .len()
            .checked_mul(self.owners.len())
            .and_then(|n| n.checked_mul(2))
            .is_none_or(|rows| rows > MAX_IMPORTED_PIN_ROWS)
        {
            return Err(Rejection::InvalidState);
        }
        if self
            .entries
            .iter()
            .any(|e| e.layout.is_some() && e.second.is_none())
        {
            return Err(Rejection::InvalidState);
        }
        let mut keys = BTreeSet::new();
        for owner in &self.owners {
            if !keys.insert(owner.owner.canonical_key())
                || owner.owner.scope() != self.owners[0].owner.scope()
            {
                return Err(Rejection::InvalidState);
            }
        }
        Ok(())
    }

    /// The ordinal of a row's physical ID: two for each entry and owner, the
    /// first page and the second.
    pub fn row_ordinal(&self, entry: usize, owner: usize, second: bool) -> u64 {
        ((entry * self.owners.len() + owner) * 2 + usize::from(second)) as u64
    }

    /// The ordinal of a lineage: two for each entry, the first page's and the
    /// second page's, shared by the entry's copies across the owners.
    pub fn lineage_ordinal(entry: usize, second: bool) -> u64 {
        (entry * 2 + usize::from(second)) as u64
    }

    /// Every row that the request names, written or not, in answer order:
    /// for each entry, for each owner, the first page and, when the entry has
    /// one, the second. Skipped entries and dropped pages are included.
    pub fn rows(&self) -> Vec<(usize, usize, bool)> {
        let mut rows = Vec::new();
        for (entry, pin) in self.entries.iter().enumerate() {
            for owner in 0..self.owners.len() {
                rows.push((entry, owner, false));
                if pin.second.is_some() {
                    rows.push((entry, owner, true));
                }
            }
        }
        rows
    }

    /// The planned IDs of `rows`.
    pub fn planned(&self, store: StoreId, operation: OperationId) -> Vec<LocalTabId> {
        self.rows()
            .into_iter()
            .map(|(entry, owner, second)| {
                generate_local_tab_id(store, operation, self.row_ordinal(entry, owner, second))
            })
            .collect()
    }

    /// Each owner's `CreatePins` for the kept entries, in entry order: a
    /// split entry as a linked pair, a dropped second page left out. An owner
    /// gets none when every entry is skipped.
    pub fn creates(&self) -> Vec<OwnerCopies> {
        let fates = self.fates();
        self.owners
            .iter()
            .enumerate()
            .filter_map(|(index, owner)| {
                let mut entries = Vec::new();
                let mut rows = Vec::new();
                for (entry, pin) in self.entries.iter().enumerate() {
                    if fates[entry].skipped {
                        continue;
                    }
                    let first = entries.len();
                    match pin
                        .second
                        .as_ref()
                        .filter(|_| !fates[entry].second_pane_dropped)
                    {
                        // Imports stay solos and pairs (wider splits: no
                        // other browser's import has more panes).
                        None => entries.push(NewPin {
                            title: pin.title.clone(),
                            url: pin.url.clone(),
                            partner: None,
                            layout: None,
                            panes: Vec::new(),
                        }),
                        Some(second) => {
                            entries.push(NewPin {
                                title: pin.title.clone(),
                                url: pin.url.clone(),
                                partner: Some(first + 1),
                                layout: pin.layout.clone(),
                                panes: Vec::new(),
                            });
                            entries.push(NewPin {
                                title: second.title.clone(),
                                url: second.url.clone(),
                                partner: Some(first),
                                layout: pin.layout.clone(),
                                panes: Vec::new(),
                            });
                            rows.push((entry, false));
                            rows.push((entry, true));
                            continue;
                        }
                    }
                    rows.push((entry, false));
                }
                (!entries.is_empty()).then(|| OwnerCopies {
                    owner: index,
                    create: Create {
                        owner: owner.owner.clone(),
                        scope_generation: owner.scope_generation,
                        entries,
                        index: owner.index,
                    },
                    rows,
                })
            })
            .collect()
    }
}
