//! Atomic local URL-rule planning. Import claims and remote collapse are separate.
use crate::{
    commands::Rejection,
    ids::{LocalRuleId, LocalSpaceId},
    normalize,
    rank::{self, RankedItem, StoredRank},
    text,
};
use std::collections::{BTreeMap, BTreeSet};

#[path = "rules_adoption.rs"]
pub mod adoption;
#[path = "rules_convergence.rs"]
pub mod convergence;
#[path = "rules_guards.rs"]
pub mod guards;
#[path = "rules_landing.rs"]
pub mod landing;
#[path = "rules_normalization.rs"]
pub mod normalization;
#[path = "rules_partners.rs"]
pub mod partners;
#[path = "rules_quiescence.rs"]
pub mod quiescence;
#[path = "rules_retention.rs"]
pub mod retention;
#[path = "rules_selection.rs"]
pub mod selection;
#[path = "rules_stamps.rs"]
pub mod stamps;
#[path = "rules_tail.rs"]
pub mod tail;
#[path = "rules_transfer.rs"]
pub mod transfer;

/// Whether `host` is an App rule host, `app:<bundle id>` (Mac 48d4c4a6
/// `URLRuleKind.isSourceAppHost`). Swift `Character` semantics: more than four
/// extended grapheme clusters, the first four lowercasing to `app:`, and no
/// later cluster equal to `:`. App rules match the sending application of an
/// external open, never a URL; a host must not route them as URL hosts.
pub fn is_source_app_host(host: &str) -> bool {
    use unicode_segmentation::UnicodeSegmentation;
    const PREFIX: usize = 4;
    let mut clusters = host.graphemes(true);
    let prefix: String = clusters.by_ref().take(PREFIX).collect();
    let rest: Vec<&str> = clusters.collect();
    prefix.graphemes(true).count() == PREFIX
        && !rest.is_empty()
        && prefix.to_lowercase() == "app:"
        && !rest.contains(&":")
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Target {
    Default,
    Space(LocalSpaceId),
    Kiosk,
    /// Generic routing destination, not a persisted or runtime private Space.
    Incognito,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Content {
    pub host: String,
    pub path: Option<String>,
    pub ask: bool,
}
impl Content {
    /// The spelling that a creation or an edit stores.
    pub fn normalized(&self) -> Self {
        Self {
            host: normalize::host(&self.host),
            path: normalize::path_prefix(self.path.as_deref()),
            ask: self.ask,
        }
    }
    fn apply(&self, current: &mut Self) {
        let next = self.normalized();
        if !text::content_equal(&current.host, &next.host) {
            current.host = next.host;
        }
        let same_path = match (&current.path, &next.path) {
            (None, None) => true,
            (Some(a), Some(b)) => text::content_equal(a, b),
            _ => false,
        };
        if !same_path {
            current.path = next.path;
        }
        current.ask = next.ask;
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub content: Content,
    pub target: Target,
    pub order: i64,
    pub deleted: bool,
    pub pending: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub id: LocalRuleId,
    pub state: State,
    pub rank: Option<StoredRank>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Edit {
    pub id: LocalRuleId,
    pub content: Option<Content>,
    pub target: Option<Target>,
    pub index: Option<i64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Create {
    pub content: Content,
    pub target: Target,
    pub index: Option<i64>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Request {
    pub edits: Vec<Edit>,
    pub creates: Vec<Create>,
    pub deletes: Vec<LocalRuleId>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RankEdit {
    pub value: String,
    pub derived: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub id: LocalRuleId,
    pub next: State,
    pub inserted: bool,
    pub content_changed: bool,
    pub target_changed: bool,
    pub newly_deleted: bool,
    pub rank: Option<RankEdit>,
}

/// Plan under the serialized account owner. `allocated` contains core-generated
/// local IDs, one per create; callers cannot use this helper as a mapping claim.
/// The transaction must additionally validate target availability and preserve
/// dates/identities/merge evidence not represented by this local edit snapshot.
pub fn plan(
    rows: &[Row],
    request: &Request,
    allocated: &[LocalRuleId],
) -> Result<Vec<Change>, Rejection> {
    if allocated.len() != request.creates.len() {
        return Err(Rejection::InvalidState);
    }
    let mut before = BTreeMap::new();
    let mut work = BTreeMap::new();
    for row in rows {
        if before.insert(row.id.clone(), row).is_some() {
            return Err(Rejection::InvalidState);
        }
        work.insert(
            row.id.clone(),
            Change {
                id: row.id.clone(),
                next: row.state.clone(),
                inserted: false,
                content_changed: false,
                target_changed: false,
                newly_deleted: false,
                rank: None,
            },
        );
    }
    let mut edited = BTreeSet::new();
    let mut touched = BTreeSet::new();
    let mut placements = BTreeMap::new();
    for edit in &request.edits {
        if !edited.insert(edit.id.clone()) {
            return Err(Rejection::InvalidState);
        }
        let row = work.get_mut(&edit.id).ok_or(Rejection::NotFound)?;
        if row.next.deleted {
            return Err(Rejection::InvalidState);
        }
        touched.insert(row.next.target.clone());
        if let Some(content) = &edit.content {
            content.apply(&mut row.next.content);
            row.content_changed = row.next.content != before[&edit.id].state.content;
        }
        if let Some(target) = &edit.target {
            row.target_changed = row.next.target != *target;
            row.next.target = target.clone();
            touched.insert(target.clone());
        }
        row.next.pending |= row.content_changed || row.target_changed;
        if let Some(index) = edit.index {
            placements.insert(edit.id.clone(), index);
        }
    }
    for (create, id) in request.creates.iter().zip(allocated) {
        if work.contains_key(id) {
            return Err(Rejection::InvalidState);
        }
        work.insert(
            id.clone(),
            Change {
                id: id.clone(),
                next: State {
                    content: create.content.normalized(),
                    target: create.target.clone(),
                    order: i64::MAX,
                    deleted: false,
                    pending: true,
                },
                inserted: true,
                content_changed: true,
                target_changed: true,
                newly_deleted: false,
                rank: None,
            },
        );
        touched.insert(create.target.clone());
        if let Some(index) = create.index {
            placements.insert(id.clone(), index);
        }
    }
    for id in &request.deletes {
        if let Some(row) = work.get_mut(id)
            && !row.next.deleted
        {
            row.next.deleted = true;
            row.newly_deleted = true;
            touched.insert(row.next.target.clone());
        }
    }
    for target in touched {
        let live: Vec<_> = work
            .values()
            .filter(|r| !r.next.deleted && r.next.target == target)
            .map(|r| r.id.clone())
            .collect();
        let mut sequence: Vec<_> = live
            .iter()
            .filter(|id| !placements.contains_key(*id))
            .cloned()
            .collect();
        sequence.sort_by(|a, b| (work[a].next.order, a).cmp(&(work[b].next.order, b)));
        let mut placed: Vec<_> = live
            .iter()
            .filter(|id| placements.contains_key(*id))
            .cloned()
            .collect();
        placed.sort_by(|a, b| (placements[a], a).cmp(&(placements[b], b)));
        for id in placed {
            let position = usize::try_from(placements[&id].max(0))
                .unwrap_or(usize::MAX)
                .min(sequence.len());
            sequence.insert(position, id);
        }
        for (index, id) in sequence.iter().enumerate() {
            let row = work.get_mut(id).ok_or(Rejection::InvalidState)?;
            let index = i64::try_from(index).map_err(|_| Rejection::InvalidState)?;
            if row.next.order != index {
                row.next.order = index;
                row.next.pending |= edited.contains(id);
            }
        }
        // Removing rows only densifies local indices. Content-only/no-op edits
        // cannot incidentally repair ranks or create new sync intent.
        let members: BTreeSet<_> = sequence.iter().cloned().collect();
        let mut previous: Vec<_> = rows
            .iter()
            .filter(|r| !r.state.deleted && r.state.target == target && members.contains(&r.id))
            .collect();
        previous.sort_by(|a, b| (a.state.order, &a.id).cmp(&(b.state.order, &b.id)));
        if previous.iter().map(|r| &r.id).eq(sequence.iter()) {
            continue;
        }
        let mut ranked = Vec::new();
        let mut seen_ranks = BTreeSet::new();
        for id in &sequence {
            let old = before.get(id);
            let value = old
                .and_then(|r| r.rank.as_ref())
                .map(|r| r.legal_value().ok_or(Rejection::InvalidRank))
                .transpose()?;
            let same_target = old.is_some_and(|r| r.state.target == target);
            // New requested ordering must be unambiguous even if imported rows
            // share ranks and local IDs differ from their global sync IDs.
            let value = value.filter(|v| same_target && seen_ranks.insert((*v).to_owned()));
            ranked.push(RankedItem {
                uuid: id.as_str().into(),
                rank: value.map(str::to_owned),
            });
        }
        let ranks = rank::assign(&ranked).map_err(|_| Rejection::InvalidRank)?;
        for (id, value) in ranks {
            let id = LocalRuleId::new(id).map_err(|_| Rejection::InvalidState)?;
            let row = work.get_mut(&id).ok_or(Rejection::InvalidState)?;
            let old = before.get(&id);
            row.rank = Some(RankEdit {
                value,
                derived: !row.inserted
                    && !row.target_changed
                    && !placements.contains_key(&id)
                    && old.is_some_and(|r| r.rank.is_none()),
            });
        }
    }
    Ok(work
        .into_values()
        .filter(|row| row.inserted || row.rank.is_some() || before[&row.id].state != row.next)
        .collect())
}
