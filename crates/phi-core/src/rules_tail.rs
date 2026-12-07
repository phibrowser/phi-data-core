//! Post-landing URL-rule reduction and pointer composition. This is a read-only
//! plan over one serialized snapshot, not a write authorization. The Store owns
//! pre-landing quiescence capture, effective-stamp sources and atomic execution.
use super::{
    convergence::{self, ContentWrite, Error, MAX_ROWS, Row, SoftDelete, Validation},
    partners::{self, Signature},
    stamps,
};
use crate::{
    ids::{LocalSpaceId, RuleUuid},
    text,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub row: Row,
    pub pending_local_edit: bool,
    pub deleted: bool,
}
pub struct Input<'a> {
    pub rows: &'a [State],
    pub captured_at_rest: &'a BTreeSet<RuleUuid>,
    pub landed: &'a BTreeSet<RuleUuid>,
    pub published: &'a BTreeSet<RuleUuid>,
    pub before: &'a BTreeMap<RuleUuid, Signature>,
    /// Already selected by `stamps::effective` from this page's staged values,
    /// rebaselines and cursors. Preserve these original carriers for execution.
    pub account_stamps: &'a BTreeMap<RuleUuid, stamps::Effective>,
    pub converge_allowed: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Op {
    Content(ContentWrite),
    Delete(SoftDelete),
    Partner {
        identity: RuleUuid,
        partner: Option<RuleUuid>,
    },
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    /// Content, deletion, singleton clear, then pointer assignment; each phase
    /// is ordered by native identity order. Do not sort this combined list.
    pub ops: Vec<Op>,
    pub collapsed: usize,
    pub buckets: BTreeSet<LocalSpaceId>,
    pub changed_routing: bool,
}

pub fn plan(input: Input<'_>) -> Result<Plan, Error> {
    if [
        input.rows.len(),
        input.captured_at_rest.len(),
        input.landed.len(),
        input.published.len(),
        input.before.len(),
        input.account_stamps.len(),
    ]
    .into_iter()
    .any(|n| n > MAX_ROWS)
    {
        return Err(Error::Limit);
    }
    let mut validation = Validation::default();
    validation.row_refs(input.rows.iter().map(|r| &r.row))?;
    for id in input
        .captured_at_rest
        .iter()
        .chain(input.landed)
        .chain(input.published)
        .chain(input.before.keys())
        .chain(input.account_stamps.keys())
    {
        validation.identity(id)?;
    }
    // Never add a row just because this page made it look clean. Cursor-side
    // and same-page tombstone exclusions survive until a new pre-pass capture.
    let candidates = input
        .rows
        .iter()
        .filter(|s| !s.deleted && !s.pending_local_edit)
        .filter_map(|s| s.row.identity.as_ref())
        .filter(|id| input.captured_at_rest.contains(*id))
        .cloned()
        .collect();
    let live: Vec<_> = input
        .rows
        .iter()
        .filter(|s| !s.deleted)
        .map(|s| s.row.clone())
        .collect();
    let content_stamps = input
        .account_stamps
        .iter()
        .filter_map(|(id, units)| units.content.map(|stamp| (id.clone(), stamp.date)))
        .collect();
    let mut convergence = if input.converge_allowed {
        convergence::plan(&live, &candidates, &content_stamps)?
    } else {
        convergence::Plan::default()
    };
    let collapsed: BTreeSet<_> = convergence.deletes.iter().map(|d| &d.identity).collect();
    let after: Vec<_> = live
        .iter()
        .filter(|r| !r.identity.as_ref().is_some_and(|id| collapsed.contains(id)))
        .cloned()
        .collect();
    // Both pointer passes see original pointer values plus each other's writes,
    // before singleton clears are physically applied. Anchor domain is `live`.
    let pointers = partners::plan(
        &after,
        Some(&live),
        input.landed,
        input.published,
        input.before,
    )?;
    let mut result = Plan {
        collapsed: convergence.deletes.len(),
        buckets: convergence.buckets,
        changed_routing: !convergence.deletes.is_empty() || !convergence.content.is_empty(),
        ops: Vec::new(),
    };
    convergence
        .content
        .sort_by(|a, b| text::source_order(a.identity.as_str(), b.identity.as_str()));
    convergence
        .deletes
        .sort_by(|a, b| text::source_order(a.identity.as_str(), b.identity.as_str()));
    convergence
        .cleared
        .sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
    result
        .ops
        .extend(convergence.content.into_iter().map(Op::Content));
    result
        .ops
        .extend(convergence.deletes.into_iter().map(Op::Delete));
    result
        .ops
        .extend(convergence.cleared.into_iter().map(|identity| Op::Partner {
            identity,
            partner: None,
        }));
    let mut pointers: Vec<_> = pointers.into_iter().collect();
    pointers.sort_by(|(a, _), (b, _)| text::source_order(a.as_str(), b.as_str()));
    result
        .ops
        .extend(pointers.into_iter().map(|(identity, partner)| Op::Partner {
            identity,
            partner: Some(partner),
        }));
    Ok(result)
}
