//! Local pin planning against an immutable, account-owned snapshot.
//!
//! These plans are not admission capabilities. The store must check owner
//! inventory, repair reservations and publication identities in its transaction.
//! Copy instructions reference entire source rows: adapters must not rebuild a
//! partial row and lose assets, edit times, unknown fields or local metadata.
use crate::{
    bookmarks::creation::UrlInput,
    commands::SpaceRef,
    ids::{LocalProfileId, LocalTabId, PinLineage},
    rank::{self, RankedItem, StoredRank},
    text,
};
use std::collections::BTreeSet;

#[path = "pins_split.rs"]
mod split;
pub use split::{BindingLayout, SetPinSplit, SplitBinding, plan_split};
#[path = "pin_conversion.rs"]
pub mod conversion;
#[path = "pin_guest.rs"]
pub mod guest;
#[path = "pin_import.rs"]
pub mod import;
#[path = "pin_landing.rs"]
pub mod landing;
#[path = "pin_materialization.rs"]
pub mod materialization;
#[path = "pins_scope.rs"]
pub mod scope;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    App,
    Profile,
    Space,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Owner {
    App,
    Profile(LocalProfileId),
    Space {
        profile: LocalProfileId,
        space: SpaceRef,
    },
}
impl Owner {
    pub fn scope(&self) -> Scope {
        match self {
            Self::App => Scope::App,
            Self::Profile(_) => Scope::Profile,
            Self::Space { .. } => Scope::Space,
        }
    }
    /// Local identity key. Default-Space aliases deliberately share one key;
    /// Profile context does not create a separate pin identity namespace.
    pub fn canonical_key(&self) -> (u8, &str) {
        match self {
            Self::App => (0, ""),
            Self::Profile(profile) => (1, profile.as_str()),
            Self::Space {
                space: SpaceRef::Default,
                ..
            } => (2, "default-space"),
            Self::Space {
                space: SpaceRef::Space(space),
                ..
            } => (2, space.as_str()),
        }
    }
}
impl Scope {
    pub fn owner(self, profile: LocalProfileId, space: SpaceRef) -> Owner {
        match self {
            Self::App => Owner::App,
            Self::Profile => Owner::Profile(profile),
            Self::Space => Owner::Space { profile, space },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub id: LocalTabId,
    pub lineage: PinLineage,
    pub owner: Owner,
    pub dormant: bool,
    pub index: i64,
    pub split_partner: Option<LocalTabId>,
    /// Membership in a pinned split of three or four panes: the anchor (the
    /// member in pane 0) and this row's pane slot (0–3). A pair keeps the
    /// partner-link form and has no unit. The command planners treat a unit
    /// as one whole (`Snapshot::unit`); scope conversion places it whole or
    /// blocks, and landing, repairs and late deaths re-form the rest of a unit
    /// a member leaves ([`reform_unit`], slice 4).
    pub split_unit: Option<(LocalTabId, u8)>,
    pub rank: Option<StoredRank>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidSnapshot,
    InactiveOwner,
    SourceNotFound,
    SplitPartnerNotFound,
    /// Includes external inbound references, self-links and competing partners,
    /// a unit of three or four panes that is not whole and consistent, and a
    /// partner hint on or naming such a unit's member. A future executor must
    /// retain evidence, not silently rewrite the graph.
    AmbiguousSplit,
    IdentityConflict {
        lineage: PinLineage,
        owner: Owner,
    },
    InvalidAllocation,
    InvalidRank,
    InvalidEdit,
    InvalidUrl,
}

pub struct Snapshot<'a> {
    rows: &'a [Row],
    scope: Scope,
}
impl<'a> Snapshot<'a> {
    /// The same validated unit order used by transfer planning and allocation.
    pub fn transfer_unit(&self, command: &Transfer) -> Result<Vec<LocalTabId>, Error> {
        let source = self.collection(&command.source)?;
        Ok(self
            .unit(&source, &command.id, command.partner_hint.as_ref(), false)?
            .into_iter()
            .map(|r| r.id.clone())
            .collect())
    }
    pub fn new(rows: &'a [Row], scope: Scope) -> Result<Self, Error> {
        let mut ids = BTreeSet::new();
        if rows.iter().any(|row| !ids.insert(&row.id)) {
            return Err(Error::InvalidSnapshot);
        }
        Ok(Self { rows, scope })
    }
    fn collection(&self, owner: &Owner) -> Result<Vec<&'a Row>, Error> {
        if owner.scope() != self.scope {
            return Err(Error::InactiveOwner);
        }
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .filter(|r| &r.owner == owner && !r.dormant)
            .collect();
        rows.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
        let mut lineages = BTreeSet::new();
        for row in &rows {
            if !lineages.insert(crate::pin_identity::local_lineage_key(row.lineage.as_str())) {
                return Err(Error::IdentityConflict {
                    lineage: row.lineage.clone(),
                    owner: owner.clone(),
                });
            }
        }
        Ok(rows)
    }
    /// The complete stored unit of `id` in grid order (index, then ID): the
    /// row alone, the row and its partner, or every member of its split of
    /// three or four panes. A partner `hint` is pair-only: on or naming a
    /// member of a wider unit it is `AmbiguousSplit`.
    fn unit(
        &self,
        rows: &[&'a Row],
        id: &LocalTabId,
        hint: Option<&LocalTabId>,
        deleting: bool,
    ) -> Result<Vec<&'a Row>, Error> {
        let source = *rows
            .iter()
            .find(|r| &r.id == id)
            .ok_or(Error::SourceNotFound)?;
        if let Some((anchor, _)) = &source.split_unit {
            if hint.is_some() {
                return Err(Error::AmbiguousSplit);
            }
            return self.wide(rows, anchor);
        }
        if hint.is_some_and(|h| {
            self.rows
                .iter()
                .any(|r| &r.id == h && r.split_unit.is_some())
        }) {
            return Err(Error::AmbiguousSplit);
        }
        let mut unit = vec![source];
        let partner_id = hint.or(source.split_partner.as_ref());
        let partner = match partner_id {
            Some(partner) if partner == id => return Err(Error::AmbiguousSplit),
            Some(partner) => match rows.iter().find(|r| &r.id == partner) {
                Some(row) => Some(*row),
                None if deleting && hint.is_none() => None,
                None => return Err(Error::SplitPartnerNotFound),
            },
            None => self
                .rows
                .iter()
                .find(|r| r.split_partner.as_ref() == Some(id)),
        };
        if let Some(partner) = partner {
            if partner.owner != source.owner
                || partner.split_unit.is_some()
                || partner.dormant
                || source
                    .split_partner
                    .as_ref()
                    .is_some_and(|p| p != &partner.id)
                || partner.split_partner.as_ref().is_some_and(|p| p != id)
            {
                return Err(Error::AmbiguousSplit);
            }
            unit.push(partner);
        }
        // Even dormant/inactive rows may hold a reference. No touched reference
        // may be silently orphaned by moving, deleting or rewiring this unit.
        for row in self.rows {
            if unit.iter().any(|member| member.id == row.id) {
                continue;
            }
            if row
                .split_partner
                .as_ref()
                .is_some_and(|p| unit.iter().any(|member| &member.id == p))
                || row
                    .split_unit
                    .as_ref()
                    .is_some_and(|(a, _)| unit.iter().any(|member| &member.id == a))
            {
                return Err(Error::AmbiguousSplit);
            }
        }
        unit.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
        Ok(unit)
    }
    /// Every member of the split of three or four panes anchored at `anchor`,
    /// in grid order. The unit must be whole and consistent in the active
    /// collection `rows`: three or four members, slots exactly `0..n`, the
    /// anchor in slot 0, no member with a partner link, and no row of any
    /// owner or dormancy linking a member as partner or naming a member other
    /// than the anchor as its anchor.
    fn wide(&self, rows: &[&'a Row], anchor: &LocalTabId) -> Result<Vec<&'a Row>, Error> {
        let mut members: Vec<&'a Row> = Vec::new();
        for row in self.rows {
            if row.split_unit.as_ref().is_some_and(|(a, _)| a == anchor) {
                members.push(
                    *rows
                        .iter()
                        .find(|r| r.id == row.id)
                        .ok_or(Error::AmbiguousSplit)?,
                );
            }
        }
        members.sort_by_key(|r| r.split_unit.as_ref().map(|(_, slot)| *slot));
        if !(3..=4).contains(&members.len())
            || members.iter().enumerate().any(|(index, r)| {
                r.split_unit.as_ref().map(|(_, slot)| usize::from(*slot)) != Some(index)
            })
            || &members[0].id != anchor
            || members.iter().any(|r| r.split_partner.is_some())
            || self.rows.iter().any(|row| {
                row.split_partner
                    .as_ref()
                    .is_some_and(|p| members.iter().any(|m| &m.id == p))
                    || row
                        .split_unit
                        .as_ref()
                        .is_some_and(|(a, _)| a != anchor && members.iter().any(|m| &m.id == a))
            })
        {
            return Err(Error::AmbiguousSplit);
        }
        members.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
        Ok(members)
    }
}

/// Pane order of a stored unit: its members sorted by slot; empty for a solo
/// or a pair (a pair has no pane order).
fn pane_order(unit: &[&Row]) -> Vec<LocalTabId> {
    let mut panes: Vec<_> = unit
        .iter()
        .filter_map(|r| r.split_unit.as_ref().map(|(_, slot)| (*slot, r.id.clone())))
        .collect();
    panes.sort();
    panes.into_iter().map(|(_, id)| id).collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Placement {
    pub id: LocalTabId,
    pub index: i64,
    pub rank: Option<String>,
    pub rank_changed: bool,
    /// A missing old rank is derived with stamp zero; changing an existing rank
    /// is command intent. Publication must never allocate a fresh edit stamp.
    pub rank_derived: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Copy {
    pub source: LocalTabId,
    pub id: LocalTabId,
    pub owner: Owner,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    pub id: LocalTabId,
    pub partner: LocalTabId,
}
/// A row's membership in a split of three or four panes: its anchor (the
/// member in pane 0) and its pane slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub id: LocalTabId,
    pub anchor: LocalTabId,
    pub slot: u8,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferPlan {
    /// Empty for a same-owner reorder. Copy every non-identity source field,
    /// then apply target ownership, placement and remapped links atomically.
    /// Copies are in the unit's grid order (index, then ID) of the source
    /// rows, the order of the allocated IDs and of the copies' placement.
    pub copies: Vec<Copy>,
    pub removed: Vec<LocalTabId>,
    pub links: Vec<Link>,
    /// Cross-owner copies of a split of three or four panes: each copy's
    /// remapped anchor (the copy of the source anchor) and its unchanged slot.
    /// The copy is written with these instead of the source's anchor.
    pub memberships: Vec<Membership>,
    pub placements: Vec<Placement>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub id: LocalTabId,
    pub source: Owner,
    pub target: Owner,
    pub partner_hint: Option<LocalTabId>,
    pub index: i64,
    pub index_includes_source: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferRequest {
    pub transfer: Transfer,
    pub scope_generation: crate::ids::Generation,
}
fn clamp(index: i64, count: usize) -> usize {
    usize::try_from(index.max(0))
        .unwrap_or(usize::MAX)
        .min(count)
}
fn placements(order: &[(LocalTabId, Option<&Row>)]) -> Result<Vec<Placement>, Error> {
    let ranked = order
        .iter()
        .map(|(id, row)| {
            Ok(RankedItem {
                uuid: id.as_str().into(),
                rank: row
                    .and_then(|r| r.rank.as_ref())
                    .map(|r| r.legal_value().map(str::to_owned).ok_or(Error::InvalidRank))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let ranks = rank::assign(&ranked).map_err(|_| Error::InvalidRank)?;
    let mut result = Vec::new();
    for (index, (id, old)) in order.iter().enumerate() {
        let index = i64::try_from(index).map_err(|_| Error::InvalidSnapshot)?;
        let previous = old
            .and_then(|r| r.rank.as_ref())
            .and_then(StoredRank::legal_value);
        let rank = ranks.get(id.as_str()).map(String::as_str).or(previous);
        if old.is_none_or(|r| r.index != index) || rank != previous {
            result.push(Placement {
                id: id.clone(),
                index,
                rank: rank.map(str::to_owned),
                rank_changed: rank != previous,
                rank_derived: old.is_some() && previous.is_none(),
            });
        }
    }
    Ok(result)
}

/// `allocated` comes from the core's operation-scoped allocator, in selected
/// unit order. Empty for same-owner moves. This checks pin-row collisions; the
/// executor must also check every other tab-ID family and all reserved/history/
/// prepared wire identities in the same transaction.
pub fn plan_transfer(
    snapshot: &Snapshot<'_>,
    command: &Transfer,
    allocated: &[LocalTabId],
) -> Result<Option<TransferPlan>, Error> {
    let source = snapshot.collection(&command.source)?;
    let target = snapshot.collection(&command.target)?;
    let unit = snapshot.unit(&source, &command.id, command.partner_hint.as_ref(), false)?;
    let same_owner = command.source == command.target;
    if allocated.len() != if same_owner { 0 } else { unit.len() } {
        return Err(Error::InvalidAllocation);
    }
    let mut allocated_set = BTreeSet::new();
    for id in allocated {
        if !allocated_set.insert(id) || snapshot.rows.iter().any(|r| &r.id == id) {
            return Err(Error::InvalidAllocation);
        }
    }
    if !same_owner {
        for row in &unit {
            if snapshot.rows.iter().any(|r| {
                r.owner.canonical_key() == command.target.canonical_key()
                    && crate::pin_identity::local_lineage_key(r.lineage.as_str())
                        == crate::pin_identity::local_lineage_key(row.lineage.as_str())
            }) {
                return Err(Error::IdentityConflict {
                    lineage: row.lineage.clone(),
                    owner: command.target.clone(),
                });
            }
        }
    }
    let selected: BTreeSet<_> = unit.iter().map(|r| &r.id).collect();
    let mut order: Vec<_> = target
        .iter()
        .filter(|r| !same_owner || !selected.contains(&r.id))
        .map(|r| (r.id.clone(), Some(*r)))
        .collect();
    let mut index = clamp(command.index, target.len());
    if same_owner && command.index_includes_source {
        index -= target[..index]
            .iter()
            .filter(|r| selected.contains(&r.id))
            .count();
    }
    index = index.min(order.len());
    let ids: Vec<_> = if same_owner {
        unit.iter().map(|r| r.id.clone()).collect()
    } else {
        allocated.to_vec()
    };
    order.splice(
        index..index,
        ids.iter()
            .zip(&unit)
            .map(|(id, row)| (id.clone(), Some(*row))),
    );
    let links: Vec<_> = if unit.len() == 2 {
        (0..2)
            .filter(|&i| !same_owner || unit[i].split_partner.as_ref() != Some(&ids[1 - i]))
            .map(|i| Link {
                id: ids[i].clone(),
                partner: ids[1 - i].clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    // A wider unit keeps its pane order: each copy gets the copy of the source
    // anchor and its own slot. Same-owner moves keep the physical rows.
    let memberships: Vec<_> = if same_owner {
        Vec::new()
    } else {
        unit.iter()
            .zip(&ids)
            .filter_map(|(row, id)| {
                let (anchor, slot) = row.split_unit.as_ref()?;
                let at = unit.iter().position(|r| &r.id == anchor)?;
                Some(Membership {
                    id: id.clone(),
                    anchor: ids[at].clone(),
                    slot: *slot,
                })
            })
            .collect()
    };
    if !same_owner && memberships.len() != unit.iter().filter(|r| r.split_unit.is_some()).count() {
        return Err(Error::AmbiguousSplit);
    }
    if same_owner
        && links.is_empty()
        && target
            .iter()
            .map(|r| &r.id)
            .eq(order.iter().map(|(id, _)| id))
    {
        return Ok(None);
    }
    let mut placement = placements(&order)?;
    // Copied rows must be placed even when their numerical position/rank is
    // unchanged; the new row has no pre-existing placement in the target.
    for id in allocated {
        if !placement.iter().any(|p| &p.id == id) {
            let at = order
                .iter()
                .position(|(row_id, _)| row_id == id)
                .ok_or(Error::InvalidAllocation)?;
            let old = order[at].1.ok_or(Error::InvalidSnapshot)?;
            placement.push(Placement {
                id: id.clone(),
                index: i64::try_from(at).map_err(|_| Error::InvalidSnapshot)?,
                rank: old
                    .rank
                    .as_ref()
                    .and_then(StoredRank::legal_value)
                    .map(str::to_owned),
                rank_changed: false,
                rank_derived: false,
            });
        }
    }
    if !same_owner {
        let remaining: Vec<_> = source
            .iter()
            .filter(|r| !selected.contains(&r.id))
            .map(|r| (r.id.clone(), Some(*r)))
            .collect();
        placement.extend(placements(&remaining)?);
    }
    Ok(Some(TransferPlan {
        copies: if same_owner {
            Vec::new()
        } else {
            unit.iter()
                .zip(&ids)
                .map(|(row, id)| Copy {
                    source: row.id.clone(),
                    id: id.clone(),
                    owner: command.target.clone(),
                })
                .collect()
        },
        removed: if same_owner {
            Vec::new()
        } else {
            unit.iter().map(|r| r.id.clone()).collect()
        },
        links,
        memberships,
        placements: placement,
    }))
}

/// The split form a surviving member of a unit takes when one pane of the unit
/// is deleted (`DeletePin` with `only_this_pane`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Relink {
    pub id: LocalTabId,
    /// The other member of the pair that two survivors form.
    pub partner: Option<LocalTabId>,
    /// The compacted membership of three survivors.
    pub unit: Option<(LocalTabId, u8)>,
    /// A sole survivor becomes a solo and its local layout is cleared.
    pub clear_layout: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletePlan {
    pub removed: Vec<LocalTabId>,
    pub placements: Vec<Placement>,
    /// Empty unless one pane of a split is deleted: the survivors' new forms.
    pub relinks: Vec<Relink>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delete {
    pub id: LocalTabId,
    pub owner: Owner,
    pub scope_generation: crate::ids::Generation,
    /// Delete only this pane of its split and re-form the rest in the same
    /// transaction; without it, the complete unit is deleted.
    pub only_this_pane: bool,
}
pub fn plan_delete_unit(
    snapshot: &Snapshot<'_>,
    owner: &Owner,
    id: &LocalTabId,
) -> Result<DeletePlan, Error> {
    let rows = snapshot.collection(owner)?;
    let unit = snapshot.unit(&rows, id, None, true)?;
    let removed: Vec<_> = unit.iter().map(|r| r.id.clone()).collect();
    let remaining: Vec<_> = rows
        .iter()
        .filter(|r| !removed.contains(&r.id))
        .map(|r| (r.id.clone(), Some(*r)))
        .collect();
    Ok(DeletePlan {
        removed,
        placements: placements(&remaining)?,
        relinks: Vec::new(),
    })
}

/// `DeletePin` with `only_this_pane`: deletes the named row only and re-forms
/// the rest of its stored unit. Four panes leave a unit of three (slots
/// compacted in pane order, the anchor re-pointed to the new pane 0 when pane
/// 0 left); three leave a pair; a pair leaves a solo whose layout is cleared.
/// A solo, or a pair member whose partner is missing, is deleted alone, as the
/// whole-unit deletion deletes it.
pub fn plan_delete_pane(
    snapshot: &Snapshot<'_>,
    owner: &Owner,
    id: &LocalTabId,
) -> Result<DeletePlan, Error> {
    let rows = snapshot.collection(owner)?;
    let unit = snapshot.unit(&rows, id, None, true)?;
    let survivors: Vec<_> = if unit.iter().any(|r| r.split_unit.is_some()) {
        pane_order(&unit)
    } else {
        unit.iter().map(|r| r.id.clone()).collect()
    }
    .into_iter()
    .filter(|member| member != id)
    .collect();
    let relinks = match survivors.as_slice() {
        [] => Vec::new(),
        [only] => vec![Relink {
            id: only.clone(),
            partner: None,
            unit: None,
            clear_layout: true,
        }],
        [first, second] => vec![
            Relink {
                id: first.clone(),
                partner: Some(second.clone()),
                unit: None,
                clear_layout: false,
            },
            Relink {
                id: second.clone(),
                partner: Some(first.clone()),
                unit: None,
                clear_layout: false,
            },
        ],
        panes => panes
            .iter()
            .zip(0_u8..)
            .filter(|(member, slot)| {
                unit.iter()
                    .any(|r| &r.id == *member && r.split_unit != Some((panes[0].clone(), *slot)))
            })
            .map(|(member, slot)| Relink {
                id: member.clone(),
                partner: None,
                unit: Some((panes[0].clone(), slot)),
                clear_layout: false,
            })
            .collect(),
    };
    let remaining: Vec<_> = rows
        .iter()
        .filter(|r| &r.id != id)
        .map(|r| (r.id.clone(), Some(*r)))
        .collect();
    Ok(DeletePlan {
        removed: vec![id.clone()],
        placements: placements(&remaining)?,
        relinks,
    })
}

/// The new membership of every remaining member of a split of three or four
/// panes after `leaving` members left it (wider splits, slice 4: landing,
/// late deaths). `members` is the unit in slot order. Three or more remaining
/// members stay a unit, slots compacted in pane order and the first remaining
/// member as anchor; two or one become solos (`None`). The caller clears a
/// new solo's layout and writes no split intent. Empty when nobody leaves.
pub fn reform_unit(
    members: &[LocalTabId],
    leaving: impl Fn(&LocalTabId) -> bool,
) -> Vec<(LocalTabId, Option<(LocalTabId, u8)>)> {
    if !members.iter().any(&leaving) {
        return vec![];
    }
    let rest: Vec<_> = members.iter().filter(|id| !leaving(id)).collect();
    rest.iter()
        .enumerate()
        .map(|(slot, id)| {
            let unit = (rest.len() >= 3).then(|| ((*rest[0]).clone(), slot as u8));
            ((*id).clone(), unit)
        })
        .collect()
}

/// Removes exactly one row, never its split partner (review R-g2-8, late
/// death propagation): the caller has already turned the partner into a
/// survivor that keeps its native-parity wait. Remaining rows are re-placed
/// like an ordinary deletion.
pub fn plan_delete_single(
    snapshot: &Snapshot<'_>,
    owner: &Owner,
    id: &LocalTabId,
) -> Result<DeletePlan, Error> {
    let rows = snapshot.collection(owner)?;
    match rows.iter().find(|r| &r.id == id) {
        None => return Err(Error::SourceNotFound),
        // Removing one member would leave a unit of two or fewer rows.
        Some(row) if row.split_unit.is_some() => return Err(Error::AmbiguousSplit),
        Some(_) => {}
    }
    let remaining: Vec<_> = rows
        .iter()
        .filter(|r| &r.id != id)
        .map(|r| (r.id.clone(), Some(*r)))
        .collect();
    Ok(DeletePlan {
        removed: vec![id.clone()],
        placements: placements(&remaining)?,
        relinks: Vec::new(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Content {
    pub title: String,
    pub url: String,
    pub needs_metadata: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Edit {
    pub id: LocalTabId,
    pub owner: Owner,
    pub scope_generation: crate::ids::Generation,
    pub title: Option<String>,
    pub url: Option<UrlInput>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditPlan {
    pub content: Content,
    pub content_changed: bool,
}
pub fn plan_edit(
    content: &Content,
    title: Option<&str>,
    url: Option<&UrlInput>,
) -> Result<Option<EditPlan>, Error> {
    if title.is_none() && url.is_none() {
        return Err(Error::InvalidEdit);
    }
    let mut next = content.clone();
    if let Some(title) = title
        && !text::content_equal(title, &next.title)
    {
        next.title = title.into();
    }
    if let Some(url) = url {
        next.url = url.resolve().map_err(|_| Error::InvalidUrl)?;
        next.needs_metadata = true;
    }
    if &next == content {
        return Ok(None);
    }
    let content_changed = next.title != content.title || next.url != content.url;
    Ok(Some(EditPlan {
        content: next,
        content_changed,
    }))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewPin {
    pub title: String,
    pub url: UrlInput,
    /// Index in this batch; pairs must be reciprocal and cannot reference self.
    pub partner: Option<usize>,
    pub layout: Option<String>,
    /// A split of three or four panes: the batch positions of every member in
    /// pane order, this entry included, stated identically by every member
    /// with an equal layout. Empty for a solo and a pair: a pair is always
    /// the `partner` form, so a list of two is refused.
    pub panes: Vec<usize>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Create {
    pub owner: Owner,
    pub scope_generation: crate::ids::Generation,
    pub entries: Vec<NewPin>,
    pub index: Option<i64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedPin {
    pub id: LocalTabId,
    pub lineage: PinLineage,
    pub owner: Owner,
    pub content: Content,
    pub partner: Option<LocalTabId>,
    pub layout: Option<String>,
    /// Membership in a created split of three or four panes: the created
    /// anchor (the entry in pane 0) and this row's slot.
    pub unit: Option<(LocalTabId, u8)>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatePlan {
    pub created: Vec<CreatedPin>,
    pub placements: Vec<Placement>,
}
/// The executor must additionally reserve every physical tab ID and historical,
/// prepared or repair identity before committing. No ordinal probing is allowed.
pub fn plan_create(
    snapshot: &Snapshot<'_>,
    command: &Create,
    allocated: &[(LocalTabId, PinLineage)],
) -> Result<CreatePlan, Error> {
    plan_create_with(snapshot, command, allocated, |url| {
        url.resolve().map_err(|_| Error::InvalidUrl)
    })
}
/// [`plan_create`] for Pins that a store already held (a guest transfer):
/// each URL is kept as the store held it, as an import keeps it, also one
/// that a new Pin could not be made with.
pub fn plan_create_retained(
    snapshot: &Snapshot<'_>,
    command: &Create,
    allocated: &[(LocalTabId, PinLineage)],
) -> Result<CreatePlan, Error> {
    plan_create_with(snapshot, command, allocated, |url| match url {
        UrlInput::UserText(raw) | UrlInput::Serialized(raw) => Ok(raw.clone()),
    })
}
fn plan_create_with(
    snapshot: &Snapshot<'_>,
    command: &Create,
    allocated: &[(LocalTabId, PinLineage)],
    resolve: impl Fn(&UrlInput) -> Result<String, Error>,
) -> Result<CreatePlan, Error> {
    if command.entries.is_empty() {
        return Err(Error::InvalidEdit);
    }
    let collection = snapshot.collection(&command.owner)?;
    if allocated.len() != command.entries.len() {
        return Err(Error::InvalidAllocation);
    }
    let mut ids = BTreeSet::new();
    let mut lineages = BTreeSet::new();
    for (id, lineage) in allocated {
        if !ids.insert(id) || snapshot.rows.iter().any(|r| &r.id == id) {
            return Err(Error::InvalidAllocation);
        }
        let key = crate::pin_identity::local_lineage_key(lineage.as_str());
        if !lineages.insert(key.clone())
            || snapshot.rows.iter().any(|r| {
                r.owner.canonical_key() == command.owner.canonical_key()
                    && crate::pin_identity::local_lineage_key(r.lineage.as_str()) == key
            })
        {
            return Err(Error::IdentityConflict {
                lineage: lineage.clone(),
                owner: command.owner.clone(),
            });
        }
    }
    let mut created = Vec::new();
    for (index, entry) in command.entries.iter().enumerate() {
        if !entry.panes.is_empty() {
            let members: BTreeSet<_> = entry.panes.iter().collect();
            // One encoding per shape: a pair is the partner form; every
            // member states the identical list and layout (no member wins).
            if entry.partner.is_some()
                || !(3..=4).contains(&entry.panes.len())
                || members.len() != entry.panes.len()
                || !members.contains(&index)
                || entry.panes.iter().any(|&p| {
                    command
                        .entries
                        .get(p)
                        .is_none_or(|m| m.panes != entry.panes || m.layout != entry.layout)
                })
            {
                return Err(Error::InvalidEdit);
            }
        } else if let Some(partner) = entry.partner {
            if partner == index
                || command
                    .entries
                    .get(partner)
                    .is_none_or(|p| p.partner != Some(index))
            {
                return Err(Error::AmbiguousSplit);
            }
        } else if entry.layout.is_some() {
            return Err(Error::AmbiguousSplit);
        }
        created.push(CreatedPin {
            id: allocated[index].0.clone(),
            lineage: allocated[index].1.clone(),
            owner: command.owner.clone(),
            content: Content {
                title: entry.title.clone(),
                url: resolve(&entry.url)?,
                needs_metadata: false,
            },
            partner: entry.partner.map(|i| allocated[i].0.clone()),
            layout: entry.layout.clone(),
            unit: entry.panes.iter().position(|&p| p == index).map(|slot| {
                (
                    allocated[entry.panes[0]].0.clone(),
                    u8::try_from(slot).unwrap_or(u8::MAX),
                )
            }),
        });
    }
    let mut order: Vec<_> = collection
        .iter()
        .map(|r| (r.id.clone(), Some(*r)))
        .collect();
    let index = command.index.map_or(order.len(), |i| clamp(i, order.len()));
    order.splice(index..index, created.iter().map(|p| (p.id.clone(), None)));
    Ok(CreatePlan {
        created,
        placements: placements(&order)?,
    })
}
