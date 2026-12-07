//! Lossless scope-conversion staging, before identity/claim/repair planning.
//!
//! Candidate groups reproduce native routing and visible-variant comparison.
//! They are not permission to collapse rows: all source IDs and partner edges
//! remain evidence for the finite identity and complete-component validation.
use super::*;
use crate::ids::{Generation, LocalSpaceId};
pub use crate::text::source_order;
use std::collections::BTreeMap;

#[path = "pins_scope_allocation.rs"]
pub mod allocation;
#[path = "pins_scope_index.rs"]
mod index;
#[path = "pins_scope_repair.rs"]
pub mod repair;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentSignature {
    pub title: String,
    pub url: String,
}
impl ContentSignature {
    pub fn equivalent(&self, other: &Self) -> bool {
        text::content_equal(&self.title, &other.title) && self.url == other.url
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VariantSignature {
    pub content: ContentSignature,
    pub partner_lineage: Option<String>,
    pub partner_content: Option<ContentSignature>,
    pub layout: Option<String>,
    /// The member lineages of the row's split of three or four panes in pane
    /// (slot) order, the row's own included; empty for a solo and a pair. The
    /// Mac's `splitPaneLineageIds` (574c20c4): order-sensitive, each element
    /// compared as `partner_lineage`. Under the local-only wire (target A) it
    /// is local state, never part of the wire-visible A11 signature.
    pub pane_lineages: Vec<String>,
    /// The row's wire class followed by its partner's (kind-31 v23, slice 4b):
    /// copies whose synced payloads differ beyond what the merge itself
    /// reconciles stay apart, as copies that differ in content. Empty under
    /// every earlier rule and for a row without a payload.
    pub wire_class: Vec<u8>,
}
fn optional_equal(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => text::content_equal(a, b),
        (None, None) => true,
        _ => false,
    }
}
impl VariantSignature {
    pub fn equivalent(&self, other: &Self) -> bool {
        self.content.equivalent(&other.content)
            && optional_equal(&self.partner_lineage, &other.partner_lineage)
            && optional_equal(&self.layout, &other.layout)
            && self.pane_lineages.len() == other.pane_lineages.len()
            && self
                .pane_lineages
                .iter()
                .zip(&other.pane_lineages)
                .all(|(a, b)| text::content_equal(a, b))
            && self.wire_class == other.wire_class
            && match (&self.partner_content, &other.partner_content) {
                (Some(a), Some(b)) => a.equivalent(b),
                (None, None) => true,
                _ => false,
            }
    }
    /// One encoding per equivalence class of [`Self::equivalent`]: every text
    /// that it compares by `content_equal` in its canonical decomposition, the
    /// URL and the wire class as their exact bytes, each field framed by a
    /// presence tag or its length. Two signatures are equivalent exactly when
    /// these bytes are equal. It derives the identity of a Pin copy that a
    /// settlement keeps apart (M5, after the owner's decisions of 2026-11-25;
    /// the design is the implementer's).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        use unicode_normalization::UnicodeNormalization;
        fn text(out: &mut Vec<u8>, value: &str) {
            let value: String = value.nfd().collect();
            out.extend_from_slice(&(value.len() as u64).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        fn exact(out: &mut Vec<u8>, value: &[u8]) {
            out.extend_from_slice(&(value.len() as u64).to_be_bytes());
            out.extend_from_slice(value);
        }
        fn optional(out: &mut Vec<u8>, value: Option<&str>) {
            match value {
                None => out.push(0),
                Some(value) => {
                    out.push(1);
                    text(out, value);
                }
            }
        }
        let mut out = b"phi-pin-variant-signature-v1\0".to_vec();
        text(&mut out, &self.content.title);
        exact(&mut out, self.content.url.as_bytes());
        optional(&mut out, self.partner_lineage.as_deref());
        match &self.partner_content {
            None => out.push(0),
            Some(partner) => {
                out.push(1);
                text(&mut out, &partner.title);
                exact(&mut out, partner.url.as_bytes());
            }
        }
        optional(&mut out, self.layout.as_deref());
        out.extend_from_slice(&(self.pane_lineages.len() as u64).to_be_bytes());
        for lineage in &self.pane_lineages {
            text(&mut out, lineage);
        }
        exact(&mut out, &self.wire_class);
        out
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeRow {
    pub row: Row,
    pub content: ContentSignature,
    pub layout: Option<String>,
    /// An opaque class of the row's synced payload beyond the merge key
    /// (kind-31 v23); the Store derives it, staging only compares it. Empty
    /// for every earlier rule.
    pub wire_class: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inventory {
    pub profiles: Vec<LocalProfileId>,
    pub spaces: Vec<(LocalSpaceId, LocalProfileId)>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeScope {
    pub source: Scope,
    pub target: Scope,
    pub generation: Generation,
    pub preferred_profile: Option<LocalProfileId>,
    pub preferred_space: Option<LocalSpaceId>,
}
/// Cancel only the still-current desired choice, never a newer choice or an
/// already applied conversion. The cancel is itself a new local account edit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancelScope {
    pub transition: crate::ids::OperationId,
    pub desired_revision: crate::ids::StoreRevision,
}

/// Apply only the current persisted desired choice. Core plans all physical writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyScope {
    pub transition: crate::ids::OperationId,
    pub desired_revision: crate::ids::StoreRevision,
}

pub fn scope_number(scope: Scope) -> u8 {
    match scope {
        Scope::App => 0,
        Scope::Profile => 1,
        Scope::Space => 2,
    }
}
pub fn scope_from_number(number: u8) -> Option<Scope> {
    match number {
        0 => Some(Scope::App),
        1 => Some(Scope::Profile),
        2 => Some(Scope::Space),
        _ => None,
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PartnerTarget {
    Candidate(usize),
    Unresolved(LocalTabId),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartnerEvidence {
    pub source: LocalTabId,
    pub target: Option<PartnerTarget>,
}
/// One source row's membership in a split of three or four panes, each member
/// (slot order) mapped to the candidate of this target owner that holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitEvidence {
    pub source: LocalTabId,
    /// `None` for a solo or a pair.
    pub panes: Option<Vec<PartnerTarget>>,
}
/// Where a converted candidate sits in its target unit: the candidate that
/// becomes the anchor (pane 0) and this candidate's slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnitTarget {
    pub anchor: usize,
    pub slot: u8,
}
/// Why a conversion cannot place a unit whole. Every one blocks the
/// conversion; a conversion never dissolves or shrinks a unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitError {
    /// Sources merged into one candidate name different target members, or a
    /// member's own target unit differs (members merged into different
    /// candidates).
    Disagreeing,
    /// A member has no candidate in this target owner.
    Unplaced,
    /// The members collapse into fewer than three distinct candidates.
    Collapsed,
    /// Members would land in different target owners.
    CrossOwner,
}
/// The old → new Pin IDs of one target owner after a scope conversion: a
/// narrowing maps one old ID to one new ID in each owner, a widening maps
/// several old IDs to one new ID. Ordered by old ID, then new ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdChanges {
    pub owner: Owner,
    pub changes: Vec<(LocalTabId, LocalTabId)>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeCandidate {
    pub owner: Owner,
    pub index: i64,
    pub lineage: PinLineage,
    pub signature: VariantSignature,
    /// First source is the native representative. All others remain evidence;
    /// local fields, assets, stamps and claims must not be dropped on equality.
    pub sources: Vec<LocalTabId>,
    pub partners: Vec<PartnerEvidence>,
    /// Parallel to `sources`: each source's unit membership. Membership edges
    /// join components exactly as partner edges do.
    pub units: Vec<UnitEvidence>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeStaging {
    pub generation: Generation,
    pub source: Scope,
    pub target: Scope,
    pub candidates: Vec<ScopeCandidate>,
    /// Old target-shaped backups must not become new conversion input. Their
    /// removal/claim/history disposition still needs the validated transaction.
    pub retired_backups: Vec<LocalTabId>,
    pub dormant: Vec<(LocalTabId, bool)>,
    /// Source rows without a target or dormant representation block conversion
    /// until a durable lossless disposition exists; never treat these as empty.
    pub unrepresented: Vec<LocalTabId>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeError {
    DuplicateIdentity,
    InvalidInventory,
    InvalidUrl,
    DefaultRoleRequired,
    Exhausted,
}

fn profile(owner: &Owner) -> Option<&LocalProfileId> {
    match owner {
        Owner::App => None,
        Owner::Profile(p) | Owner::Space { profile: p, .. } => Some(p),
    }
}
fn space(owner: &Owner) -> Option<&str> {
    match owner {
        Owner::Space {
            space: SpaceRef::Space(s),
            ..
        } => Some(s.as_str()),
        Owner::Space {
            space: SpaceRef::Default,
            ..
        } => Some("default-space"),
        _ => None,
    }
}
fn owner_order(a: &Owner, b: &Owner) -> std::cmp::Ordering {
    // Compare the native profile + NUL + space sort string, but retain an
    // exact structured owner as the final tie-break for delimiter aliases.
    let key = |o: &Owner| {
        format!(
            "{}\0{}",
            profile(o).map_or("", LocalProfileId::as_str),
            space(o).unwrap_or("")
        )
    };
    source_order(&key(a), &key(b)).then_with(|| a.cmp(b))
}

pub fn stage_scope(
    rows: &[ScopeRow],
    inventory: &Inventory,
    command: &ChangeScope,
) -> Result<Option<ScopeStaging>, ScopeError> {
    stage_scope_bounded(rows, inventory, command, usize::MAX)
}

/// A whole conversion either fits its retained staging budget or returns no
/// plan. The account owner separately bounds original/output images and assets.
pub fn stage_scope_bounded(
    rows: &[ScopeRow],
    inventory: &Inventory,
    command: &ChangeScope,
    working_bytes: usize,
) -> Result<Option<ScopeStaging>, ScopeError> {
    stage_scope_inner(rows, inventory, command, working_bytes, false)
}

/// Admit the reserved local Space only when the complete inventory contains its
/// concrete row and every default-reference Pin names that same containing
/// Profile. This grants no wire mapping or cross-Profile alias repair authority.
/// Older conversion formats continue through `stage_scope_bounded` unchanged.
pub fn stage_scope_with_reserved_space(
    rows: &[ScopeRow],
    inventory: &Inventory,
    command: &ChangeScope,
    working_bytes: usize,
) -> Result<Option<ScopeStaging>, ScopeError> {
    stage_scope_inner(rows, inventory, command, working_bytes, true)
}

fn stage_scope_inner(
    rows: &[ScopeRow],
    inventory: &Inventory,
    command: &ChangeScope,
    mut working_bytes: usize,
    reserved_space: bool,
) -> Result<Option<ScopeStaging>, ScopeError> {
    // Fixed accounting units are independent of target pointer width. They
    // bound retained indexes, signatures and membership copies, not RSS.
    for r in rows {
        index::spend(
            &mut working_bytes,
            index::total([
                128,
                r.row.id.as_str().len(),
                r.row.id.as_str().len(),
                profile(&r.row.owner).map_or(0, |p| p.as_str().len()),
                space(&r.row.owner).map_or(0, str::len),
            ])?,
        )?;
    }
    for p in &inventory.profiles {
        index::spend(
            &mut working_bytes,
            index::total([64, p.as_str().len(), p.as_str().len()])?,
        )?;
    }
    for (s, p) in &inventory.spaces {
        index::spend(
            &mut working_bytes,
            index::total([64, s.as_str().len(), p.as_str().len()])?,
        )?;
    }
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.row.id, r)).collect();
    if by_id.len() != rows.len() {
        return Err(ScopeError::DuplicateIdentity);
    }
    // Members of each split of three or four panes in slot order, keyed by
    // anchor. Admission guarantees whole units; staging only reads them.
    let mut units: BTreeMap<&LocalTabId, Vec<(u8, &LocalTabId)>> = BTreeMap::new();
    for r in rows {
        if let Some((anchor, slot)) = &r.row.split_unit {
            units.entry(anchor).or_default().push((*slot, &r.row.id));
        }
    }
    for members in units.values_mut() {
        members.sort();
    }
    let unit_of = |r: &ScopeRow| -> Vec<&LocalTabId> {
        r.row
            .split_unit
            .as_ref()
            .and_then(|(anchor, _)| units.get(anchor))
            .map(|m| m.iter().map(|(_, id)| *id).collect())
            .unwrap_or_default()
    };
    let profiles: BTreeSet<_> = inventory.profiles.iter().cloned().collect();
    let spaces: BTreeSet<_> = inventory.spaces.iter().map(|(s, _)| s).collect();
    if profiles.len() != inventory.profiles.len()
        || spaces.len() != inventory.spaces.len()
        || inventory.spaces.iter().any(|(_, p)| !profiles.contains(p))
    {
        return Err(ScopeError::InvalidInventory);
    }
    if command.source == command.target {
        return Ok(None);
    }
    if !reserved_space
        && ((command.target == Scope::Space
            && inventory
                .spaces
                .iter()
                .any(|(id, _)| id.as_str() == "default-space"))
            || rows.iter().any(|r| {
                matches!(
                    r.row.owner,
                    Owner::Space {
                        space: SpaceRef::Default,
                        ..
                    }
                )
            }))
    {
        return Err(ScopeError::DefaultRoleRequired);
    }
    if reserved_space {
        let holder = inventory
            .spaces
            .iter()
            .find(|(id, _)| id.as_str() == "default-space")
            .map(|(_, p)| p);
        if rows.iter().any(|r| match &r.row.owner {
            Owner::Space {
                profile,
                space: SpaceRef::Default,
            } => holder != Some(profile),
            Owner::Space {
                space: SpaceRef::Space(id),
                ..
            } => id.as_str() == "default-space",
            _ => false,
        }) {
            return Err(ScopeError::DefaultRoleRequired);
        }
    }
    if rows
        .iter()
        .any(|r| !crate::url_input::is_serialized(&r.content.url))
    {
        return Err(ScopeError::InvalidUrl);
    }
    let mut source: Vec<_> = rows
        .iter()
        .filter(|r| {
            r.row.owner.scope() == command.source
                || (command.source == Scope::Space
                    && r.row.dormant
                    && matches!(r.row.owner, Owner::Profile(_)))
        })
        .collect();
    source.sort_by(|a, b| {
        a.row
            .index
            .cmp(&b.row.index)
            .then_with(|| source_order(a.row.id.as_str(), b.row.id.as_str()))
    });
    let source_ids: BTreeSet<_> = source.iter().map(|r| &r.row.id).collect();
    let mut by_profile: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for r in &source {
        if let Some(p) = profile(&r.row.owner) {
            by_profile.entry(p).or_default().push(*r);
        }
    }
    let mut owners: Vec<Owner> = match command.target {
        Scope::App => vec![Owner::App],
        Scope::Profile => profiles
            .iter()
            .cloned()
            .chain(source.iter().filter_map(|r| profile(&r.row.owner).cloned()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(Owner::Profile)
            .collect(),
        Scope::Space => inventory
            .spaces
            .iter()
            .map(|(s, p)| Owner::Space {
                profile: p.clone(),
                space: if reserved_space && s.as_str() == "default-space" {
                    SpaceRef::Default
                } else {
                    SpaceRef::Space(s.clone())
                },
            })
            .collect(),
    };
    owners.sort_by(owner_order);
    let mut candidates: Vec<ScopeCandidate> = Vec::new();
    for owner in owners {
        let relevant = if command.source == Scope::App || command.target == Scope::App {
            source.clone()
        } else {
            profile(&owner)
                .and_then(|p| by_profile.get(p))
                .cloned()
                .unwrap_or_default()
        };
        let relevant_ids: BTreeSet<_> = relevant.iter().map(|r| &r.row.id).collect();
        let mut collections: BTreeMap<Owner, Vec<&ScopeRow>> = BTreeMap::new();
        for r in &relevant {
            collections.entry(r.row.owner.clone()).or_default().push(r)
        }
        let preferred = |o: &Owner| match command.source {
            Scope::App => true,
            Scope::Profile => profile(o) == command.preferred_profile.as_ref(),
            Scope::Space => space(o) == command.preferred_space.as_ref().map(LocalSpaceId::as_str),
        };
        let mut collections: Vec<_> = collections.into_iter().collect();
        collections.sort_by(|(a, _), (b, _)| {
            preferred(b)
                .cmp(&preferred(a))
                .then_with(|| owner_order(a, b))
        });
        let start = candidates.len();
        let mut candidate_keys: BTreeMap<index::Key, usize> = BTreeMap::new();
        for (_, collection) in collections {
            for r in collection {
                let partner = r
                    .row
                    .split_partner
                    .as_ref()
                    .and_then(|id| by_id.get(id).copied());
                index::spend(
                    &mut working_bytes,
                    index::total([
                        128,
                        r.row.id.as_str().len(),
                        r.row.id.as_str().len(),
                        r.row.id.as_str().len(),
                        r.row.split_partner.as_ref().map_or(0, |p| p.as_str().len()),
                    ])?,
                )?;
                let pane_lineages: Vec<String> = unit_of(r)
                    .into_iter()
                    .filter_map(|id| by_id.get(id))
                    .map(|m| m.row.lineage.as_str().to_owned())
                    .collect();
                let text_bytes = index::total(
                    [
                        r.content.title.len(),
                        r.content.url.len(),
                        r.layout.as_ref().map_or(0, String::len),
                        partner.map_or(0, |p| p.row.lineage.as_str().len()),
                        partner.map_or(0, |p| p.content.title.len()),
                        partner.map_or(0, |p| p.content.url.len()),
                    ]
                    .into_iter()
                    .chain(pane_lineages.iter().map(String::len)),
                )?;
                if text_bytes > working_bytes {
                    return Err(ScopeError::Exhausted);
                }
                // Length-framed own class, then the partner's (empty classes
                // keep every earlier rule's signature unchanged).
                let wire_class =
                    if r.wire_class.is_empty() && partner.is_none_or(|p| p.wire_class.is_empty()) {
                        Vec::new()
                    } else {
                        let mut class = (r.wire_class.len() as u64).to_be_bytes().to_vec();
                        class.extend(&r.wire_class);
                        if let Some(p) = partner {
                            class.extend(&p.wire_class);
                        }
                        class
                    };
                index::spend(&mut working_bytes, wire_class.len())?;
                let signature = VariantSignature {
                    content: r.content.clone(),
                    layout: r.layout.clone(),
                    partner_lineage: partner
                        .filter(|p| source_ids.contains(&p.row.id))
                        .map(|p| p.row.lineage.as_str().into()),
                    partner_content: partner
                        .filter(|p| relevant_ids.contains(&p.row.id))
                        .map(|p| p.content.clone()),
                    pane_lineages,
                    wire_class,
                };
                let key = index::Key::new(r.row.lineage.as_str(), &signature);
                if let Some(&i) = candidate_keys.get(&key) {
                    candidates[i].sources.push(r.row.id.clone());
                } else {
                    index::spend(
                        &mut working_bytes,
                        index::total([
                            256,
                            text_bytes,
                            key.bytes()?,
                            r.row.lineage.as_str().len(),
                            profile(&owner).map_or(0, |p| p.as_str().len()),
                            space(&owner).map_or(0, str::len),
                        ])?,
                    )?;
                    candidate_keys.insert(key, candidates.len());
                    candidates.push(ScopeCandidate {
                        owner: owner.clone(),
                        index: i64::try_from(candidates.len() - start)
                            .map_err(|_| ScopeError::Exhausted)?,
                        lineage: r.row.lineage.clone(),
                        signature,
                        sources: vec![r.row.id.clone()],
                        partners: vec![],
                        units: vec![],
                    });
                }
            }
        }
        let mapping: BTreeMap<_, _> = candidates[start..]
            .iter()
            .enumerate()
            .flat_map(|(i, c)| c.sources.iter().map(move |id| (id.clone(), start + i)))
            .collect();
        for candidate in &mut candidates[start..] {
            candidate.partners = candidate
                .sources
                .iter()
                .map(|id| PartnerEvidence {
                    source: id.clone(),
                    target: by_id[id].row.split_partner.as_ref().map(|id| {
                        mapping.get(id).map_or_else(
                            || PartnerTarget::Unresolved(id.clone()),
                            |i| PartnerTarget::Candidate(*i),
                        )
                    }),
                })
                .collect();
            candidate.units = candidate
                .sources
                .iter()
                .map(|id| {
                    let members = unit_of(by_id[id]);
                    UnitEvidence {
                        source: id.clone(),
                        panes: (!members.is_empty()).then(|| {
                            members
                                .into_iter()
                                .map(|m| {
                                    mapping.get(m).map_or_else(
                                        || PartnerTarget::Unresolved(m.clone()),
                                        |i| PartnerTarget::Candidate(*i),
                                    )
                                })
                                .collect()
                        }),
                    }
                })
                .collect();
        }
    }
    let mut retired_backups: Vec<_> = rows
        .iter()
        .filter(|r| r.row.owner.scope() == command.target)
        .map(|r| r.row.id.clone())
        .collect();
    retired_backups.sort();
    let retired_ids: BTreeSet<_> = retired_backups.iter().collect();
    let profiles_with_space: BTreeSet<_> = inventory.spaces.iter().map(|(_, p)| p).collect();
    let mut dormant = Vec::new();
    for r in &source {
        if command.source == Scope::Profile && command.target == Scope::Space {
            let has_space = profile(&r.row.owner).is_some_and(|p| profiles_with_space.contains(p));
            dormant.push((r.row.id.clone(), !has_space));
        } else if command.source == Scope::Space
            && matches!(r.row.owner, Owner::Profile(_))
            && r.row.dormant
            && !retired_ids.contains(&r.row.id)
        {
            dormant.push((r.row.id.clone(), false));
        }
    }
    let represented: BTreeSet<_> = candidates
        .iter()
        .flat_map(|c| c.sources.iter())
        .chain(dormant.iter().filter(|(_, v)| *v).map(|(id, _)| id))
        .collect();
    let unrepresented = source
        .iter()
        .filter(|r| !represented.contains(&r.row.id))
        .map(|r| r.row.id.clone())
        .collect();
    Ok(Some(ScopeStaging {
        generation: command.generation,
        source: command.source,
        target: command.target,
        candidates,
        retired_backups,
        dormant,
        unrepresented,
    }))
}

/// The target unit of every staged candidate (wider splits, slice 4). A
/// converted unit keeps every member: each candidate's sources must agree on
/// one list of three or four distinct candidates of the candidate's own owner
/// that contains it once, and every listed member must name the same list.
/// Narrowing copies a unit into each owner (members remapped per owner, slots
/// kept); widening collapses equal copies into one unit. Anything else is a
/// [`UnitError`], which blocks the conversion: it never dissolves a unit.
pub fn unit_targets(staged: &ScopeStaging) -> Result<Vec<Option<UnitTarget>>, UnitError> {
    unit_targets_each(staged).into_iter().collect()
}
/// The target unit of every staged candidate under the legacy client's rule
/// (slice 4b, kind-31 v23; owner decisions of 2026-11-19). Nothing is refused:
/// each candidate proposes the unit of its representative (first) source,
/// mapped to the candidates of its owner, and a unit is placed when it has
/// three or four distinct members of the candidate's own owner and every
/// member proposes the same list. Every other candidate is a solo. Where the
/// copies of a unit's members merged into different candidates (a member's
/// copy differs in content), the legacy client writes two member lists that
/// share members; this places the list that its members agree on and leaves
/// the differing copy alone, the consistent state closest to it.
pub fn unit_targets_resolved(staged: &ScopeStaging) -> Vec<Option<UnitTarget>> {
    let n = staged.candidates.len();
    let lists: Vec<Option<Vec<usize>>> = staged
        .candidates
        .iter()
        .map(|c| {
            c.units.first().and_then(|evidence| {
                evidence.panes.as_ref().and_then(|panes| {
                    panes
                        .iter()
                        .map(|t| match t {
                            PartnerTarget::Candidate(j) if *j < n => Some(*j),
                            _ => None,
                        })
                        .collect::<Option<Vec<_>>>()
                })
            })
        })
        .collect();
    (0..n)
        .map(|i| {
            let list = lists[i].as_ref()?;
            let distinct: BTreeSet<_> = list.iter().collect();
            let slot = list.iter().position(|j| *j == i)?;
            let placed = distinct.len() == list.len()
                && (3..=4).contains(&list.len())
                && list.iter().all(|j| {
                    staged.candidates[*j].owner == staged.candidates[i].owner
                        && lists[*j].as_ref() == Some(list)
                });
            placed.then(|| UnitTarget {
                anchor: list[0],
                slot: u8::try_from(slot).unwrap_or(u8::MAX),
            })
        })
        .collect()
}
/// Whether each candidate's representative source belonged to a split of
/// three or four panes that [`unit_targets_resolved`] did not place: the
/// candidate becomes a solo, and its split slot and layout are cleared.
pub fn dissolved_units(staged: &ScopeStaging, targets: &[Option<UnitTarget>]) -> Vec<bool> {
    staged
        .candidates
        .iter()
        .zip(targets)
        .map(|(c, t)| {
            t.is_none()
                && c.units
                    .first()
                    .is_some_and(|evidence| evidence.panes.is_some())
        })
        .collect()
}
/// [`unit_targets`] per candidate, for a plan that converts only part of the
/// candidates (a scope repair archives its chosen component).
pub fn unit_targets_each(staged: &ScopeStaging) -> Vec<Result<Option<UnitTarget>, UnitError>> {
    let n = staged.candidates.len();
    let lists: Vec<Result<Option<Vec<usize>>, UnitError>> = staged
        .candidates
        .iter()
        .map(|c| {
            let mut list: Option<Option<Vec<usize>>> = None;
            for evidence in &c.units {
                let current = match &evidence.panes {
                    None => None,
                    Some(panes) => Some(
                        panes
                            .iter()
                            .map(|t| match t {
                                PartnerTarget::Candidate(j) if *j < n => Ok(*j),
                                _ => Err(UnitError::Unplaced),
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                    ),
                };
                if list.as_ref().is_some_and(|l| *l != current) {
                    return Err(UnitError::Disagreeing);
                }
                list = Some(current);
            }
            Ok(list.flatten())
        })
        .collect();
    lists
        .iter()
        .enumerate()
        .map(|(i, list)| {
            let Some(list) = list.clone()? else {
                return Ok(None);
            };
            let distinct: BTreeSet<_> = list.iter().collect();
            if distinct.len() != list.len() || !(3..=4).contains(&list.len()) {
                return Err(UnitError::Collapsed);
            }
            let slot = list
                .iter()
                .position(|j| *j == i)
                .ok_or(UnitError::Disagreeing)?;
            if list
                .iter()
                .any(|j| staged.candidates[*j].owner != staged.candidates[i].owner)
            {
                return Err(UnitError::CrossOwner);
            }
            if list
                .iter()
                .any(|j| lists[*j].as_ref().ok().and_then(Option::as_ref) != Some(&list))
            {
                return Err(UnitError::Disagreeing);
            }
            Ok(Some(UnitTarget {
                anchor: list[0],
                slot: u8::try_from(slot).map_err(|_| UnitError::Collapsed)?,
            }))
        })
        .collect()
}
