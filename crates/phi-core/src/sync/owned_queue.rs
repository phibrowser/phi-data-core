//! Native owned-item queue priorities and the soft whole-subtree budget.
//!
//! A selection is not dispatch authorization. The Store separately verifies
//! accepted parent/owner dependencies, exact deletion decisions, held work and
//! current admission before each bounded request. In particular, listing a live
//! parent before its child does not make an unacknowledged parent acceptable.
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Graph {
    pub candidates: Vec<String>,
    /// Only candidate children have entries. Live parents must be candidates;
    /// deletion parents may also name an existing cursor outside the candidate
    /// set, grouping its selected descendants without dispatching that cursor.
    /// The caller extracts same-kind dependencies; containing owners are distinct.
    pub parents: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection {
    pub tombstones: Vec<String>,
    pub live: Vec<String>,
    pub remaining: usize,
    /// Unique rejected descendants of selected ancestors. These are notification
    /// candidates, not persisted B8 proofs. The Store must capture and recheck
    /// the exact three-rejection decisions before using the exception.
    pub exception_descendants: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Limit,
    EmptyIdentity,
    DuplicateCandidate,
    AmbiguousIdentity,
    OverlappingPhases,
    InvalidGraph,
    Cycle,
}

const MAX_CANDIDATES: usize = 200_000;

struct Indexed<'a> {
    ids: Vec<&'a str>,
    parents: Vec<Option<usize>>,
    roots: Vec<&'a str>,
    depths: Vec<usize>,
    ascending: Vec<usize>,
}

impl<'a> Indexed<'a> {
    fn new(
        graph: &'a Graph,
        live: bool,
        canonical: &BTreeMap<&str, String>,
    ) -> Result<Self, Refusal> {
        let ids: Vec<_> = graph.candidates.iter().map(String::as_str).collect();
        let index: BTreeMap<_, _> = ids.iter().enumerate().map(|(n, id)| (*id, n)).collect();
        if index.len() != ids.len() {
            return Err(Refusal::DuplicateCandidate);
        }
        for (child, parent) in &graph.parents {
            if !index.contains_key(child.as_str()) || (live && !index.contains_key(parent.as_str()))
            {
                return Err(Refusal::InvalidGraph);
            }
        }
        let parents: Vec<_> = ids
            .iter()
            .map(|id| {
                graph
                    .parents
                    .get(*id)
                    .and_then(|p| index.get(p.as_str()))
                    .copied()
            })
            .collect();
        let mut roots = ids.clone();
        let mut depths = vec![0; ids.len()];
        let mut state = vec![0_u8; ids.len()];
        for start in 0..ids.len() {
            if state[start] == 2 {
                continue;
            }
            let mut path = Vec::new();
            let mut cursor = start;
            loop {
                match state[cursor] {
                    2 => break,
                    1 => return Err(Refusal::Cycle),
                    _ => {}
                }
                state[cursor] = 1;
                path.push(cursor);
                if let Some(parent) = parents[cursor] {
                    cursor = parent;
                } else {
                    if let Some(external) = graph.parents.get(ids[cursor]) {
                        roots[cursor] = external;
                        depths[cursor] = 1;
                    }
                    state[cursor] = 2;
                    break;
                }
            }
            // Each path is completed once. Neither depth nor root lookup walks
            // an already completed ancestor chain again.
            for node in path.into_iter().rev() {
                if state[node] == 2 {
                    continue;
                }
                let parent = parents[node].ok_or(Refusal::InvalidGraph)?;
                roots[node] = roots[parent];
                depths[node] = depths[parent] + 1;
                state[node] = 2;
            }
        }
        let mut ascending: Vec<_> = (0..ids.len()).collect();
        ascending.sort_by(|a, b| {
            depths[*a]
                .cmp(&depths[*b])
                .then_with(|| canonical[ids[*a]].cmp(&canonical[ids[*b]]))
        });
        Ok(Self {
            ids,
            parents,
            roots,
            depths,
            ascending,
        })
    }
}

/// Freeze native queue selection, including its oversized-first-group exception
/// and possible starvation by a repeatedly eligible earlier group. Requests
/// still require a maximum of 25 entries; this function does not build requests.
///
/// Graph walks visit each edge once; sorting uses cached canonical spellings.
/// Traversal is iterative with linear graph storage and bounded input text.
/// Reject unsupported identity aliases without rewriting or collapsing evidence.
pub fn select(
    live: &Graph,
    deleted: &Graph,
    deletion_rejections: &BTreeMap<String, u32>,
    budget: usize,
) -> Result<Selection, Refusal> {
    if live
        .candidates
        .len()
        .saturating_add(deleted.candidates.len())
        > MAX_CANDIDATES
    {
        return Err(Refusal::Limit);
    }
    if live.parents.len() > live.candidates.len()
        || deleted.parents.len() > deleted.candidates.len()
        || deletion_rejections.len() != deleted.candidates.len()
    {
        return Err(Refusal::InvalidGraph);
    }
    let mut bytes = 0usize;
    let mut canonical = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    for value in live
        .candidates
        .iter()
        .chain(&deleted.candidates)
        .chain(
            live.parents
                .iter()
                .chain(&deleted.parents)
                .flat_map(|(a, b)| [a, b]),
        )
        .chain(deletion_rejections.keys())
    {
        if value.is_empty() {
            return Err(Refusal::EmptyIdentity);
        }
        bytes = bytes.checked_add(value.len()).ok_or(Refusal::Limit)?;
        if bytes > crate::wire::MAX_MESSAGE_BYTES {
            return Err(Refusal::Limit);
        }
        if canonical.contains_key(value.as_str()) {
            continue;
        }
        let normalized: String = value.nfc().collect();
        if aliases.insert(normalized.clone(), value.as_str()).is_some() {
            return Err(Refusal::AmbiguousIdentity);
        }
        canonical.insert(value.as_str(), normalized);
    }
    let live = Indexed::new(live, true, &canonical)?;
    let deleted = Indexed::new(deleted, false, &canonical)?;
    if deleted
        .ids
        .iter()
        .any(|id| !deletion_rejections.contains_key(*id))
    {
        return Err(Refusal::InvalidGraph);
    }
    let deleted_ids: BTreeSet<_> = deleted.ids.iter().copied().collect();
    if live.ids.iter().any(|id| deleted_ids.contains(id)) {
        return Err(Refusal::OverlappingPhases);
    }

    // An ancestor is blocked by ANY not-given-up candidate descendant, even
    // through an intermediate descendant which has itself reached three rejects.
    let mut blocked = vec![false; deleted.ids.len()];
    for node in deleted.ascending.iter().rev().copied() {
        if let Some(parent) = deleted.parents[node] {
            blocked[parent] |= blocked[node] || deletion_rejections[deleted.ids[node]] < 3;
        }
    }
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (node, blocked) in blocked.iter().enumerate() {
        if !blocked {
            groups.entry(deleted.roots[node]).or_default().push(node);
        }
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_by(|(a, _), (b, _)| canonical[a].cmp(&canonical[b]));
    let mut chosen = vec![false; deleted.ids.len()];
    let mut tombstones = Vec::new();
    for (_, mut members) in groups {
        members.sort_by(|a, b| {
            deleted.depths[*b]
                .cmp(&deleted.depths[*a])
                .then_with(|| canonical[deleted.ids[*a]].cmp(&canonical[deleted.ids[*b]]))
        });
        // Both counts are bounded by MAX_CANDIDATES, including budget=usize::MAX.
        if !tombstones.is_empty() && tombstones.len() + members.len() > budget {
            continue;
        }
        for node in members {
            tombstones.push(deleted.ids[node].to_owned());
            chosen[node] = true;
        }
    }
    let mut selected_ancestor = vec![false; deleted.ids.len()];
    let mut exception_descendants = Vec::new();
    for node in &deleted.ascending {
        if let Some(parent) = deleted.parents[*node] {
            selected_ancestor[*node] = chosen[parent] || selected_ancestor[parent];
        }
        if selected_ancestor[*node] && deletion_rejections[deleted.ids[*node]] >= 3 {
            exception_descendants.push(deleted.ids[*node].to_owned());
        }
    }
    exception_descendants.sort_by(|a, b| canonical[a.as_str()].cmp(&canonical[b.as_str()]));
    let remaining = budget.saturating_sub(tombstones.len());
    let mut admitted = vec![false; live.ids.len()];
    let mut live_slice = Vec::new();
    for node in live.ascending {
        if live_slice.len() == remaining {
            break;
        }
        if live.parents[node].is_some_and(|p| !admitted[p]) {
            continue;
        }
        live_slice.push(live.ids[node].to_owned());
        admitted[node] = true;
    }
    Ok(Selection {
        tombstones,
        remaining: remaining - live_slice.len(),
        live: live_slice,
        exception_descendants,
    })
}
