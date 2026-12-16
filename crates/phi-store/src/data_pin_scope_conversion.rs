//! Whole scope conversion. Closed wire claims remain on exact source backups;
//! ambiguous or unfinished runtime dispositions still require the coupled owner.
use super::*;
use crate::pin_evidence::{self, DecodedImage};
use phi_core::{
    ids::{LocalTabId, PinLineage, generate_local_tab_id},
    pins::{
        Owner,
        scope::{self, Inventory, PartnerTarget, ScopeRow},
    },
};
use rusqlite::types::{Value, ValueRef};
use std::collections::{BTreeMap, BTreeSet};
#[path = "data_pin_scope_budget.rs"]
pub(in crate::data) mod budget;
#[path = "data_pin_scope_coupled.rs"]
mod coupled;
#[path = "data_pin_scope_existing.rs"]
mod existing;
#[path = "data_pin_scope_conversion_history.rs"]
mod history;
#[path = "data_pin_scope_input_versions.rs"]
mod input_versions;
#[path = "data_pin_scope_matching.rs"]
mod matching;
#[path = "data_pin_scope_merge.rs"]
pub(super) mod merge;
#[path = "data_pin_scope_occupancy.rs"]
mod occupancy;
#[path = "data_pin_scope_repair.rs"]
pub(in crate::data) mod repair;
#[path = "data_pin_scope_repair_history.rs"]
mod repair_history;
#[path = "data_pin_scope_runtime.rs"]
mod runtime;
#[path = "data_pin_scope_source_input.rs"]
mod source_input;
pub(super) use history::{
    field_floor, links, origins, runtime_catalog, runtime_reservations, source_identities,
    validate, verify_operation,
};

/// A completed Apply cannot become a fresh command when its receipt is missing,
/// including a retry with stale preconditions or another payload under that ID.
pub(super) fn require_unused_operation(
    db: &Connection,
    operation: OperationId,
) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=31 AND target_identity=?)",
        [operation.as_bytes().as_slice()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Plan {
    version: u8,
    sealed: bool,
    stamp: Option<i64>,
    wall: i64,
    repair: Option<Box<repair::Completion>>,
    request: Request,
    view: StoreRevision,
    sequence: i64,
    pending: pin_scope::Pending,
    remote_decision: Option<[u8; 32]>,
    inventory: Inventory,
    before: Vec<Vec<u8>>,
    after: Vec<Vec<u8>>,
    allocations: Vec<scope::allocation::Allocation>,
    /// Ordinal order (A27). Never a separate field: `OwnerIdentity` is the
    /// kind-31 v22 body wrapper (bodies v4-v11, v16, v17) or, inside a kind-35
    /// case, the source-v6/v7 magic. Every older record recomputes `Legacy`.
    order: scope::allocation::OrdinalOrder,
    /// Named automatic P4 matches of a sealed v9 plan: ordinal zero (owner
    /// policy 2026-10-30) and positive ordinal (G1-F3), recomputed from the
    /// whole plan. Positive names are empty for every other plan version.
    named: Vec<matching::NamedMatch>,
    runtime: runtime::Snapshot,
    inputs: pin_scope::input::Snapshot,
    completed_repairs: repair_history::Snapshot,
    /// Transient: this is the derived view after held input of exact source
    /// claims merged into `before`/cursors. Never encoded or written.
    source_merged: bool,
    /// Transient planner refusal reason (see `budget::SizeProbe`).
    size: budget::SizeProbe,
    merged_rows: BTreeSet<LocalTabId>,
}
struct Materialization {
    images: Vec<Vec<u8>>,
    allocations: Vec<scope::allocation::Allocation>,
    link_edits: bool,
    matches: Vec<matching::Claim>,
    /// Transient provenance, never encoded: each converted target row and the
    /// source rows it was produced from. Recomputed from the recorded plan.
    links: Vec<(LocalTabId, Vec<LocalTabId>)>,
}
impl Materialization {
    /// A v9 plan names every automatic P4 match (kind-31 v20/v21). A coupled
    /// v16/v17 plan names them only for a kind-35 v5 case; a v4 case keeps
    /// its bare bytes, as written before v5.
    fn named(&self, plan: &Plan) -> Vec<matching::NamedMatch> {
        let version = plan.version;
        let coupled_v5 =
            matches!(version, 16 | 17) && plan.repair.as_ref().is_some_and(|r| r.automatic_zero());
        if matches!(version, 16 | 17) && !coupled_v5 {
            return vec![];
        }
        let mut named: Vec<_> = self
            .matches
            .iter()
            .filter_map(|m| m.named.clone())
            .filter(|m| version == 9 || merge::is_merge(version) || coupled_v5 || !m.positive())
            .collect();
        named.sort_by_key(|m| m.candidate);
        matching::NamedMatch::canonical(&mut named);
        named
    }
}
fn invalid(_: impl std::fmt::Debug) -> Error {
    Error::InvalidData
}
fn cell<'a>(image: &DecodedImage<'a>, id: u32) -> Result<ValueRef<'a>, Error> {
    image
        .pin()
        .iter()
        .find(|c| c.id() == id)
        .map(|c| c.value())
        .ok_or(Error::InvalidData)
}
fn text_cell<'a>(image: &DecodedImage<'a>, id: u32) -> Result<Option<&'a str>, Error> {
    match cell(image, id)? {
        ValueRef::Null => Ok(None),
        ValueRef::Text(v) => Ok(Some(std::str::from_utf8(v).map_err(invalid)?)),
        _ => Err(Error::InvalidData),
    }
}
fn integer(image: &DecodedImage<'_>, id: u32) -> Result<i64, Error> {
    match cell(image, id)? {
        ValueRef::Integer(v) => Ok(v),
        _ => Err(Error::InvalidData),
    }
}
/// A row's staging input from its original image. The Pin page owner reads a
/// kept row through it for the content rule of a merge after a cleanup.
pub(super) fn scope_row(raw: &[u8], version: u8) -> Result<ScopeRow, Error> {
    let image = pin_evidence::decode_original(raw).map_err(invalid)?;
    let profile = || {
        LocalProfileId::new(text_cell(&image, 15)?.ok_or(Error::InvalidData)?.into())
            .map_err(invalid)
    };
    let owner = match integer(&image, 32)? {
        0 => Owner::App,
        1 => Owner::Profile(profile()?),
        2 => Owner::Space {
            profile: profile()?,
            space: match cell(&image, 16)? {
                ValueRef::Integer(0) => SpaceRef::Default,
                ValueRef::Integer(1) => SpaceRef::Space(
                    LocalSpaceId::new(text_cell(&image, 17)?.ok_or(Error::InvalidData)?.into())
                        .map_err(invalid)?,
                ),
                _ => return Err(Error::InvalidData),
            },
        },
        _ => return Err(Error::InvalidData),
    };
    if text_cell(&image, 33)? != Some(owner.canonical_key().1)
        || cell(&image, 25)? != ValueRef::Null
        || cell(&image, 30)? != ValueRef::Null
        || version < 4 && cell(&image, 36)? != ValueRef::Null
        || matches!(&owner, Owner::App)
            && (cell(&image, 15)? != ValueRef::Null || cell(&image, 16)? != ValueRef::Null)
        || matches!(&owner, Owner::Profile(_)) && cell(&image, 16)? != ValueRef::Null
    {
        return Err(Error::InvalidData);
    }
    for id in [8, 9, 22, 26, 27] {
        if let ValueRef::Blob(bytes) = cell(&image, id)? {
            LocalTimestamp::decode(bytes).map_err(invalid)?;
        }
    }
    for id in [28, 29] {
        if matches!(cell(&image, id)?, ValueRef::Integer(stamp) if stamp < 0) {
            return Err(Error::InvalidData);
        }
    }
    let lineage = match cell(&image, 23)? {
        ValueRef::Blob(v) => PinLineage::from_utf8(v).map_err(invalid)?,
        _ => return Err(Error::InvalidData),
    };
    Ok(ScopeRow {
        row: phi_core::pins::Row {
            id: LocalTabId::new(image.row().into()).map_err(invalid)?,
            lineage,
            owner,
            index: integer(&image, 7)?,
            dormant: integer(&image, 24)? == 1,
            split_partner: text_cell(&image, 21)?
                .map(|v| LocalTabId::new(v.into()).map_err(invalid))
                .transpose()?,
            split_unit: match (text_cell(&image, 38)?, cell(&image, 39)?) {
                (None, ValueRef::Null) => None,
                (Some(anchor), ValueRef::Integer(slot @ 0..=3)) => {
                    Some((LocalTabId::new(anchor.into()).map_err(invalid)?, slot as u8))
                }
                _ => return Err(Error::InvalidData),
            },
            rank: match cell(&image, 31)? {
                ValueRef::Null => None,
                ValueRef::Blob(v) => Some(phi_core::rank::StoredRank::decode(v).map_err(invalid)?),
                _ => return Err(Error::InvalidData),
            },
        },
        content: scope::ContentSignature {
            title: text_cell(&image, 4)?.ok_or(Error::InvalidData)?.into(),
            url: text_cell(&image, 5)?.ok_or(Error::InvalidData)?.into(),
        },
        layout: text_cell(&image, 20)?.map(str::to_owned),
        wire_class: Vec::new(),
    })
}
fn capture(db: &Connection, store: StoreId, view: StoreRevision) -> Result<Vec<Vec<u8>>, Error> {
    budget::capture(db)?;
    let mut q = db.prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 ORDER BY local_id")?;
    let ids = q
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| LocalTabId::new(r?).map_err(invalid))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(pin_evidence::capture_in_view(db, store, view, &ids)
        .map_err(invalid)?
        .into_iter()
        .map(|i| i.original)
        .collect())
}
/// The Profiles and Spaces that a conversion converts into and out of. A
/// device-only Profile (`scope=1`) and its Spaces are left out: their Pins
/// stay as they are, are never folded into the account's App Pins, and get no
/// copies (`docs/sync-design.md`, "Device-only Profiles"). A hidden Space is
/// left out as well (2026-12-13): it is deleted and waits for its purge, so
/// it gets no copies, and the gate admits a conversion only when it holds no
/// Pin row to convert. A conversion recorded before never listed one, because
/// the gate then refused while any Space was hidden.
fn inventory(db: &Connection) -> Result<Inventory, Error> {
    budget::inventory(db)?;
    let mut q = db.prepare("SELECT local_id FROM profiles WHERE scope=0 ORDER BY local_id")?;
    let profiles = q
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| LocalProfileId::new(r?).map_err(invalid))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut q = db.prepare("SELECT local_id,profile_id FROM spaces WHERE visibility=0 AND profile_id IN (SELECT local_id FROM profiles WHERE scope=0) ORDER BY local_id")?;
    let spaces = q
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .map(|r| {
            let (s, p) = r?;
            Ok((
                LocalSpaceId::new(s).map_err(invalid)?,
                LocalProfileId::new(p).map_err(invalid)?,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Inventory { profiles, spaces })
}
// Provisional runtime admission. A populated plan must additionally retain every
// known pending input and prove the whole output/reference set noncolliding.
// A Profile under a deletion (`availability=1`) holds the conversion. An absent
// Profile (`availability=2`, M5 slice K3, 2026-11-19) does not: its row,
// mapping, Spaces and Pins stay, so the conversion converts its Pins like
// those of any other Profile, and nothing of it is published until it returns
// (`owner_available` of the Pin publication).
// A hidden Space holds the conversion only while it still holds a Pin row
// (`pin_scope::HIDDEN_SPACE_WITH_PINS`, 2026-12-13). Before, every hidden
// Space held it until its purge, also the empty shell that a local deletion
// leaves for the retention period.
fn runtime_clear(db: &Connection, allow_known_pending: bool) -> Result<bool, Error> {
    match pins::retired_history::preflight(db) {
        Err(Error::UnsupportedState) => return Ok(false),
        result => result?,
    }
    // Completed live arrivals remain owned by their original ledger and claim.
    // This conversion neither reinterprets nor removes their retained evidence.
    sync::arrivals::validate(db)?;
    if sync::arrivals::held_for_key(
        db,
        &phi_core::sync::prepared::EntityKey {
            kind: phi_core::projection::Kind::Settings,
            identity: b"phi-settings".to_vec(),
        },
    )? {
        return Ok(false);
    }
    // A fully empty projection has no proposed identity or reference that can
    // collide with known parked input. Preserve that ledger verbatim; the later
    // normal page owner still has to validate and land every arrival. Initial or
    // retiring cursors are not empty merely because their physical row is gone.
    let empty: bool = db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3) AND NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
        [], |r| r.get(0),
    )?;
    // Review R-g2-4: unknown-kind input gates Apply only when it was first
    // recorded during the pending choice; earlier input stays raw for ordinary
    // landing after Apply.
    if pin_scope::unknown_kind::held_during_choice(db)? {
        return Ok(false);
    }
    Ok(!db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND b.status IN(0,1,3)) OR EXISTS(SELECT 1 FROM prepared_dependencies d JOIN prepared_batches b ON b.batch_uuid=d.batch_uuid WHERE d.dependency_kind=4 AND b.status IN(0,1,3)) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE (inferred_kind=4 AND disposition NOT IN(4,10) AND NOT (reason=3 AND disposition=2) AND NOT (?1 AND reason=3 AND disposition=0) AND NOT (reason=6 AND disposition=0)) OR (inferred_kind IS NULL AND disposition=0 AND reason<>2)) OR EXISTS(SELECT 1 FROM pin_identity_repairs WHERE status IN(0,1)) OR EXISTS(SELECT 1 FROM profiles WHERE availability=1) OR {}",pin_scope::HIDDEN_SPACE_WITH_PINS),[empty || allow_known_pending],|r|r.get::<_,bool>(0))?)
}
fn blocked() -> Error {
    Error::UnsupportedState
}
fn link_floor(plan: &Plan) -> Result<i64, Error> {
    let mut high = crate::pin_repairs::evidence_high_water(std::iter::empty(), plan.before.iter())
        .map_err(invalid)?
        .max(plan.runtime.high()?);
    if plan.version >= 9 {
        for (_, raw) in plan
            .inputs
            .sources(plan.request.store, plan.view, plan.sequence)?
        {
            let entity = wire::PhiEntity::decode(&raw).map_err(invalid)?;
            high = high.max(phi_core::projection::logical_max(&entity).unwrap_or(0));
        }
    }
    Ok(high)
}
/// Recompute the entire physical result from retained source evidence. No wire
/// owner is synthesized for unmapped local Profiles or Spaces.
fn materialize(plan: &Plan, stamp: Option<i64>) -> Result<Materialization, Error> {
    let output = materialize_inner(plan, stamp)?;
    plan.completed_repairs.check(plan, &output.images)?;
    Ok(output)
}
fn materialize_inner(plan: &Plan, stamp: Option<i64>) -> Result<Materialization, Error> {
    // Held input of exact source claims lands first in the actual scope, inside
    // this same conversion; the merged sources then convert as usual. A
    // repair-carrying plan merges only sources outside its repair component.
    if let Some(merged) = source_input::merge(plan)? {
        let mut output = if matches!(plan.version, 10 | 11 | 16 | 17) {
            repair::materialize_merged(plan, &merged.plan, stamp)?
        } else {
            materialize_inner(&merged.plan, stamp)?
        };
        let mut claims = merged.claims;
        claims.append(&mut output.matches);
        output.matches = claims;
        return Ok(output);
    }
    if matches!(plan.version, 10 | 11 | 16 | 17) {
        return repair::materialize(plan, stamp);
    }
    if plan.repair.is_some() {
        return Err(Error::InvalidData);
    }
    let Plan {
        version,
        request,
        pending,
        view,
        inventory,
        before,
        ..
    } = plan;
    let version = *version;
    let store = request.store;
    let mut output_budget = budget::source_for(&plan.size, inventory, before)?;
    budget::spend_for(&plan.size, &mut output_budget, plan.runtime.bytes()?)?;
    if !plan.completed_repairs.is_empty() {
        budget::spend_for(
            &plan.size,
            &mut output_budget,
            64 + plan.completed_repairs.bytes()?,
        )?;
    }
    if version >= 8 {
        budget::spend_for(&plan.size, &mut output_budget, plan.inputs.bytes()?)?;
    }
    let seeds = plan.runtime.seeds(plan)?;
    // Kind-31 v23 (slice 4b): the merge rule.
    let merge_rule = merge::is_merge(version);
    let mut rows = before
        .iter()
        .map(|r| scope_row(r, version))
        .collect::<Result<Vec<_>, _>>()?;
    if merge_rule {
        for row in &mut rows {
            row.wire_class = merge::row_class(
                seeds.get(&row.row.id).and_then(Option::as_ref),
                row.layout.as_deref(),
            )?;
        }
    }
    let mut originals = BTreeMap::new();
    let mut comparable_sizes = BTreeMap::new();
    for (raw, row) in before.iter().zip(&rows) {
        let decoded = pin_evidence::decode_original(raw).map_err(invalid)?;
        let merged = plan.merged_rows.contains(&row.row.id)
            && view.next().is_ok_and(|next| decoded.revision() == next);
        if (decoded.revision() > *view && !merged)
            || originals.insert(row.row.id.clone(), raw).is_some()
        {
            return Err(Error::InvalidData);
        }
        comparable_sizes.insert(row.row.id.clone(), decoded.comparable().len());
    }
    if originals.keys().ne(rows.iter().map(|r| &r.row.id)) {
        return Err(Error::InvalidData);
    }
    // A Pin of a Profile that the conversion's recorded inventory does not
    // list takes no part: it is not staged, so it is neither converted nor
    // retired, its owner gets no copies, and it is kept below as it is. The
    // Store's inventory leaves out device-only Profiles and their Spaces
    // (`docs/sync-design.md`, "Device-only Profiles"); every conversion
    // recorded before lists every Profile and so stages every Pin, as before.
    let listed: BTreeSet<&LocalProfileId> = inventory.profiles.iter().collect();
    let staged_rows: Vec<_> = rows
        .iter()
        .filter(|r| match &r.row.owner {
            Owner::App => true,
            Owner::Profile(p) | Owner::Space { profile: p, .. } => listed.contains(p),
        })
        .cloned()
        .collect();
    let stage = if version >= 7 {
        scope::stage_scope_with_reserved_space
    } else {
        scope::stage_scope_bounded
    };
    let staged = stage(
        &staged_rows,
        inventory,
        &pending.intent,
        2 * wire::MAX_MESSAGE_BYTES,
    )
    .map_err(|_| blocked())?
    .ok_or(Error::InvalidData)?;
    if !staged.unrepresented.is_empty() {
        return Err(blocked());
    }
    // Source assets are not copied into target images until their complete
    // nonmechanical byte cost fits. Retired backups still count in the before
    // evidence and cannot silently disappear to satisfy the limit.
    let removed: BTreeSet<_> = staged.retired_backups.iter().collect();
    let mut lower = output_budget;
    for row in &rows {
        if !removed.contains(&row.row.id) {
            budget::spend_for(&plan.size, &mut lower, 8 + originals[&row.row.id].len())?;
        }
    }
    for candidate in &staged.candidates {
        budget::spend_for(
            &plan.size,
            &mut lower,
            8 + comparable_sizes[candidate.sources.first().ok_or(Error::InvalidData)?],
        )?;
    }
    let allocations = match version {
        1 => vec![],
        2..=9 => {
            scope::allocation::plan_ordered(&staged_rows, &staged, plan.order, &bound_owners(plan))
                .map_err(|_| blocked())?
        }
        merge::VERSION | merge::KEPT_VERSION => scope::allocation::plan_ordered_by(
            &staged_rows,
            &staged,
            plan.order,
            &bound_owners(plan),
            scope::allocation::VariantRule::Merge,
        )
        .map_err(|_| blocked())?,
        _ => return Err(Error::InvalidData),
    };
    let lineages: Vec<_> = if version == 1 {
        staged.candidates.iter().map(|c| &c.lineage).collect()
    } else {
        allocations.iter().map(|a| &a.target).collect()
    };
    let next = view.next().map_err(|_| Error::Exhausted)?;
    // A v23 candidate that takes over a retired backup's live claim keeps that
    // backup's row ID; every other candidate gets its generated ID.
    let taken = if merge_rule {
        merge::takeovers(plan, &staged, &allocations)?
    } else {
        BTreeMap::new()
    };
    // Slice 4c: a claimed backup that no candidate names, whose lineage lives
    // in an owner this device does not have, returns unchanged.
    let kept = if merge_rule {
        merge::kept(plan, &staged_rows, &staged, &taken)?
    } else {
        BTreeSet::new()
    };
    let mut ids: Vec<_> = staged
        .candidates
        .iter()
        .enumerate()
        .map(|(i, _)| generate_local_tab_id(store, pending.operation, i as u64))
        .collect();
    for (i, row) in &taken {
        *ids.get_mut(*i).ok_or(Error::InvalidData)? = row.clone();
    }
    if ids
        .iter()
        .enumerate()
        .any(|(i, id)| originals.contains_key(id) && !taken.contains_key(&i))
    {
        return Err(blocked());
    }
    let mut partners = Vec::new();
    let mut changed_links = BTreeSet::new();
    for (i, c) in staged.candidates.iter().enumerate() {
        let first = c.sources.first().ok_or(Error::InvalidData)?;
        let image = pin_evidence::decode_original(originals.get(first).ok_or(Error::InvalidData)?)
            .map_err(invalid)?;
        for source in &c.sources {
            let other =
                pin_evidence::decode_original(originals.get(source).ok_or(Error::InvalidData)?)
                    .map_err(invalid)?;
            if merge_rule {
                // Device data, stamps and place are merged below; the seeds
                // already agree on their wire class (staging key).
                if merge::projection(&other)? != merge::projection(&image)? {
                    return Err(blocked());
                }
            } else if other.comparable() != image.comparable()
                || seeds.get(source) != seeds.get(first)
            {
                return Err(blocked());
            }
        }
        if version == 1
            && staged.candidates[..i].iter().any(|old| {
                old.owner == c.owner
                    && phi_core::pin_identity::local_lineages_equal(
                        old.lineage.as_str(),
                        c.lineage.as_str(),
                    )
            })
        {
            return Err(blocked());
        }
        if version < 5
            && seeds.get(first).and_then(Option::as_ref).is_some_and(|s| {
                !phi_core::pin_identity::local_lineages_equal(
                    s.key().lineage(),
                    lineages[i].as_str(),
                )
            })
        {
            return Err(blocked());
        }
        let mut partner = None;
        // Under the merge rule the representative's edge decides; the merge
        // key already made every merged copy's partner equal in content.
        let edges = if merge_rule {
            &c.partners[..c.partners.len().min(1)]
        } else {
            &c.partners[..]
        };
        for (n, edge) in edges.iter().enumerate() {
            let current = match &edge.target {
                None => None,
                Some(PartnerTarget::Candidate(p))
                    if *p < ids.len() && *p != i && staged.candidates[*p].owner == c.owner =>
                {
                    Some(*p)
                }
                _ => return Err(blocked()),
            };
            if n > 0 && current != partner {
                return Err(blocked());
            }
            partner = current;
        }
        if let Some(p) = partner {
            // Historical v1/v2 evidence cannot rewrite logical intent. V3
            // records this changed reference and seals it with the reserved
            // stamp before the complete conversion reaches the data writer.
            if !phi_core::pin_identity::local_lineages_equal(
                staged.candidates[p].lineage.as_str(),
                lineages[p].as_str(),
            ) {
                changed_links.insert(i);
                let intent = match cell(&image, 35)? {
                    ValueRef::Null => phi_core::local_intent::Intents::default(),
                    ValueRef::Blob(raw) => {
                        phi_core::local_intent::Intents::decode(raw).map_err(invalid)?
                    }
                    _ => return Err(Error::InvalidData),
                };
                if version < 3
                    && intent
                        .get(phi_core::local_intent::Field::SplitPartner)
                        .is_some()
                {
                    return Err(blocked());
                }
            }
        }
        partners.push(partner);
    }
    if partners
        .iter()
        .enumerate()
        .any(|(i, p)| p.is_some_and(|p| partners[p] != Some(i)))
    {
        return Err(blocked());
    }
    // Wider splits (slice 4): every unit is placed whole in its target owner
    // or the conversion is blocked; a conversion never dissolves a unit. Under
    // the merge rule (v23) a unit is the representative's list that all its
    // members agree on, and a copy whose unit is not placed is left alone.
    let (units, dissolved) = if merge_rule {
        unit_cells_resolved(&staged, &ids)?
    } else {
        (
            unit_cells(&staged, &ids)?,
            vec![false; staged.candidates.len()],
        )
    };
    // Wider splits slice 6 part 2 (Mac 461fd42d): a placed unit whose members'
    // lineages changed (a widening that keeps copies apart derives one copy's
    // lineages) states its new member list as a `SplitPanes` intent sealed
    // with the conversion's reserved stamp, as v3 does for a changed partner
    // reference: the seeds still name the source lineages, and a list that
    // does not name the Pin leaves it unsplit on every peer.
    let mut changed_units: BTreeMap<usize, String> = BTreeMap::new();
    if merge_rule {
        let targets = scope::unit_targets_resolved(&staged);
        for (i, target) in targets.iter().enumerate() {
            let Some(target) = target else { continue };
            let mut members: Vec<(u8, usize)> = targets
                .iter()
                .enumerate()
                .filter_map(|(j, t)| {
                    t.as_ref()
                        .filter(|t| t.anchor == target.anchor)
                        .map(|t| (t.slot, j))
                })
                .collect();
            members.sort();
            if members.iter().any(|(_, j)| {
                !phi_core::pin_identity::local_lineages_equal(
                    staged.candidates[*j].lineage.as_str(),
                    lineages[*j].as_str(),
                )
            }) {
                let list: Vec<String> = members
                    .iter()
                    .map(|(_, j)| phi_core::pin_identity::local_lineage_key(lineages[*j].as_str()))
                    .collect();
                changed_units.insert(i, phi_core::split_wire::encode_pane_lineages(&list));
            }
        }
    }
    let reference_edits = !changed_links.is_empty() || !changed_units.is_empty();
    if let Some(stamp) = stamp {
        let floor = link_floor(plan)?;
        if version < 3 || !reference_edits || stamp < floor || (stamp == floor && stamp != i64::MAX)
        {
            return Err(Error::InvalidData);
        }
    }
    // Unsealed v9 drafts need a pure preview of remapped split intent to check
    // ordinary projection. This value is never written: seal recomputes every
    // output using the control store's durably reserved stamp.
    let projection_stamp = if version >= 9 && !plan.sealed && stamp.is_none() && reference_edits {
        Some(link_floor(plan)?.saturating_add(1))
    } else {
        stamp
    };
    let dormant: BTreeMap<_, _> = staged.dormant.iter().cloned().collect();
    let mut after = BTreeMap::new();
    let mut remaining = output_budget;
    for row in &rows {
        if removed.contains(&row.row.id) && !kept.contains(&row.row.id) {
            continue;
        }
        let mut raw = originals[&row.row.id].clone();
        if let Some(flag) = dormant.get(&row.row.id)
            && *flag != row.row.dormant
        {
            raw = pin_evidence::rewrite_mechanical(
                &raw,
                &BTreeMap::from([
                    (24, Value::Integer(i64::from(*flag))),
                    (34, Value::Integer(next.get())),
                ]),
            )
            .map_err(invalid)?;
        }
        budget::spend_for(&plan.size, &mut remaining, 8 + raw.len())?;
        after.insert(row.row.id.clone(), raw);
    }
    for (i, c) in staged.candidates.iter().enumerate() {
        let (kind, owner) = c.owner.canonical_key();
        let (profile, space_kind, space) = match &c.owner {
            Owner::App => (Value::Null, Value::Null, Value::Null),
            Owner::Profile(p) => (Value::Text(p.as_str().into()), Value::Null, Value::Null),
            Owner::Space {
                profile,
                space: SpaceRef::Space(s),
            } => (
                Value::Text(profile.as_str().into()),
                Value::Integer(1),
                Value::Text(s.as_str().into()),
            ),
            Owner::Space {
                profile,
                space: SpaceRef::Default,
            } if version >= 7 => (
                Value::Text(profile.as_str().into()),
                Value::Integer(0),
                Value::Null,
            ),
            Owner::Space { .. } => return Err(blocked()),
        };
        let changes = BTreeMap::from([
            (1, Value::Text(ids[i].as_str().into())),
            (7, Value::Integer(c.index)),
            (15, profile),
            (16, space_kind),
            (17, space),
            (
                21,
                partners[i].map_or(Value::Null, |p| Value::Text(ids[p].as_str().into())),
            ),
            (23, Value::Blob(lineages[i].as_str().as_bytes().to_vec())),
            (24, Value::Integer(0)),
            (32, Value::Integer(i64::from(kind))),
            (33, Value::Text(owner.into())),
            (34, Value::Integer(next.get())),
            (38, units[i].clone()),
        ]);
        // A copy left alone (v23) clears its anchor together with its slot
        // and layout below, so that no image names one without the other.
        let mut changes = changes;
        if dissolved[i] {
            changes.remove(&38);
        }
        let mut raw = pin_evidence::rewrite_mechanical(originals[&c.sources[0]], &changes)
            .map_err(invalid)?;
        if merge_rule {
            let copies = c
                .sources
                .iter()
                .map(|s| {
                    Ok(merge::Copy {
                        image: pin_evidence::decode_original(
                            originals.get(s).ok_or(Error::InvalidData)?,
                        )
                        .map_err(invalid)?,
                        seed: seeds.get(s).and_then(Option::as_ref),
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            let taken_row = taken.get(&i);
            let taken_image = taken_row
                .map(|r| {
                    pin_evidence::decode_original(originals.get(r).ok_or(Error::InvalidData)?)
                        .map_err(invalid)
                })
                .transpose()?;
            let baseline = seeds
                .get(taken_row.unwrap_or(&c.sources[0]))
                .and_then(Option::as_ref);
            // The partner the merged row names before any changed-link restamp.
            let partner = partners[i]
                .map(|p| {
                    phi_core::pin_identity::local_lineage_key(staged.candidates[p].lineage.as_str())
                })
                .unwrap_or_default();
            let mut cells = merge::cells(
                &copies,
                baseline,
                taken_image.as_ref(),
                taken_row.map(|_| partner.as_str()),
            )?;
            if dissolved[i] {
                cells.insert(20, Value::Null);
                cells.insert(38, Value::Null);
                cells.insert(39, Value::Null);
            }
            if !cells.is_empty() {
                raw = pin_evidence::rewrite_scope_merge(&raw, &cells).map_err(invalid)?;
            }
        }
        if version >= 3
            && changed_links.contains(&i)
            && let Some(stamp) = projection_stamp
        {
            let partner = partners[i].ok_or(Error::InvalidData)?;
            raw = pin_evidence::rewrite_scope_split_reference(
                &raw,
                &phi_core::pin_identity::local_lineage_key(lineages[partner].as_str()),
                stamp,
            )
            .map_err(invalid)?;
        }
        if let Some(list) = changed_units.get(&i)
            && let Some(stamp) = projection_stamp
        {
            raw = pin_evidence::rewrite_scope_split_members(&raw, list, stamp).map_err(invalid)?;
        }
        if let Some(seed) = seeds.get(&c.sources[0]).and_then(Option::as_ref) {
            let derived;
            let seed = if version >= 5
                && !phi_core::pin_identity::local_lineages_equal(
                    seed.key().lineage(),
                    lineages[i].as_str(),
                ) {
                let allocation = &allocations[i];
                derived = seed
                    .for_derived_lineage(&allocation.base, allocation.ordinal)
                    .map_err(invalid)?;
                if derived.key().lineage() != allocation.target.as_str() {
                    return Err(Error::InvalidData);
                }
                &derived
            } else {
                seed
            };
            let keyed;
            let seed = if merge_rule {
                let owner = plan
                    .runtime
                    .bindings
                    .iter()
                    .find(|(o, _)| o.canonical_key() == c.owner.canonical_key())
                    .and_then(|(_, w)| w.as_ref());
                keyed = merge::rekeyed(seed, owner)?;
                &keyed
            } else {
                seed
            };
            raw = pin_evidence::retain_scope_projection(&raw, seed).map_err(invalid)?;
        }
        budget::spend_for(&plan.size, &mut remaining, 8 + raw.len())?;
        if after.insert(ids[i].clone(), raw).is_some() {
            return Err(Error::InvalidData);
        }
    }
    let mut images = after.into_values().collect::<Vec<_>>();
    // A v23 takeover is an existing association, not a P4 candidate.
    let fresh: Vec<_> = allocations
        .iter()
        .filter(|a| !taken.contains_key(&(a.candidate as usize)))
        .cloned()
        .collect();
    let matches = if version >= 9 && plan.source_merged {
        // Remaining held input is either matched by P4 or must stay disjoint
        // from every output, exactly as version 8 leaves it for later landing.
        if plan.inputs.records.is_empty() {
            vec![]
        } else {
            let mut trial = images.clone();
            match matching::prepare(plan, &staged, &fresh, &mut trial) {
                Ok(matches) => {
                    images = trial;
                    matches
                }
                Err(Error::UnsupportedState) => {
                    occupancy::check(plan, &images)?;
                    vec![]
                }
                Err(e) => return Err(e),
            }
        }
    } else if merge_rule && plan.inputs.records.is_empty() {
        vec![]
    } else if merge_rule {
        // Slice 4c: held input that P4 does not match must stay disjoint from
        // every output and lands after Apply, as version 8 leaves it.
        let mut trial = images.clone();
        match matching::prepare(plan, &staged, &fresh, &mut trial) {
            Ok(matches) => {
                images = trial;
                matches
            }
            Err(Error::UnsupportedState) => {
                occupancy::check(plan, &images)?;
                vec![]
            }
            Err(e) => return Err(e),
        }
    } else if version >= 9 {
        matching::prepare(plan, &staged, &allocations, &mut images)?
    } else {
        occupancy::check(plan, &images)?;
        vec![]
    };
    let taken_rows = taken.values().cloned().collect();
    plan.runtime
        .preserve_claims_taking(before, &images, &matches, &taken_rows)?;
    let links = staged
        .candidates
        .iter()
        .zip(&ids)
        .map(|(c, id)| (id.clone(), c.sources.clone()))
        .collect();
    Ok(Materialization {
        images,
        allocations,
        matches,
        link_edits: version >= 3 && reference_edits,
        links,
    })
}
/// Capture a bounded coherent source view. This unsealed draft grants no
/// conversion or repair authority; each owner must recompute its complete plan.
pub(super) fn source_plan(
    db: &Connection,
    request: &Request,
) -> Result<Result<Plan, Rejection>, Error> {
    let Command::ApplyPinScope(c) = &request.command else {
        return Err(Error::InvalidData);
    };
    let Some(state) = pin_scope::state(db)? else {
        return Ok(Err(Rejection::StaleScope));
    };
    let Some(pending) = state.pending else {
        return Ok(Err(Rejection::StaleScope));
    };
    if pending.operation != c.transition || pending.revision != c.desired_revision {
        return Ok(Err(Rejection::StaleScope));
    }
    if pending.intent.generation.get() == i64::MAX {
        return Err(Error::Exhausted);
    }
    if !runtime_clear(db, true)? {
        return Ok(Err(Rejection::ScopeApplicationBlocked));
    }
    let completed_repairs = match repair_history::capture_base(db, None) {
        Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
        result => result?,
    };
    let (view, sequence) = header(db)?;
    let view = StoreRevision::new(view).map_err(invalid)?;
    settings::validate(db, view.get())?;
    pins::validate(db, view.get())?;
    let (inventory, before) =
        match inventory(db).and_then(|i| capture(db, request.store, view).map(|b| (i, b))) {
            Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
            result => result?,
        };
    let mut reserved_space = inventory
        .spaces
        .iter()
        .any(|(s, _)| s.as_str() == "default-space");
    for raw in &before {
        reserved_space |= matches!(
            scope_row(raw, 7)?.row.owner,
            Owner::Space {
                space: SpaceRef::Default,
                ..
            }
        );
    }
    let runtime = match runtime::capture(db, &inventory, reserved_space) {
        Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
        result => result?,
    };
    let decision =
        pin_scope::remote::decision(db, pending.operation, pin_scope::View::committed(db)?)?;
    let inputs = if before.is_empty() && runtime.retained.is_empty() {
        pin_scope::input::Snapshot::default()
    } else {
        match pin_scope::input::complete(db) {
            Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
            result => result?,
        }
    };
    let version = if !inputs.records.is_empty() {
        8
    } else if reserved_space || !completed_repairs.is_empty() || !runtime.retained.is_empty() {
        7
    } else if decision.digest.is_some() {
        6
    } else if !runtime.cursors.is_empty() || runtime::has_seeds(&before)? {
        5
    } else {
        3
    };
    let mut plan = Plan {
        version,
        order: scope::allocation::OrdinalOrder::Legacy,
        sealed: false,
        stamp: None,
        wall: 0,
        repair: None,
        request: request.clone(),
        view,
        sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
        pending,
        remote_decision: decision.digest,
        inputs,
        completed_repairs,
        inventory,
        before,
        after: vec![],
        allocations: vec![],
        named: vec![],
        runtime,
        source_merged: false,
        size: budget::SizeProbe::default(),
        merged_rows: BTreeSet::new(),
    };
    plan.completed_repairs.choices = match repair::choice_history::for_source(db, &plan) {
        Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
        result => result?,
    };
    match plan.completed_repairs.bytes() {
        Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
        result => result?,
    };
    if !plan.completed_repairs.is_empty() {
        plan.version = plan.version.max(7);
    }
    if !plan.runtime.retained.is_empty() {
        plan.version = plan.version.max(7);
    }
    if plan.version < 4 {
        plan.runtime = runtime::Snapshot::default();
    } else {
        // Bodies v4 and later record their runtime bindings, so new
        // conversions order ordinals by owner identity (kind-31 v22).
        plan.order = writer_order();
    }
    Ok(Ok(plan))
}
pub(super) fn plan(
    db: &Connection,
    request: &Request,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    plan_reporting(db, request, &mut false)
}
/// Whether the final planning stage of an `ApplyPinScope` request refused for
/// size. Read-only; for the follower's wait classification only.
pub(in crate::data) fn refused_for_size(db: &Connection, request: &Request) -> Result<bool, Error> {
    let mut size = false;
    let _outcome = plan_reporting(db, request, &mut size)?;
    Ok(size)
}
fn plan_reporting(
    db: &Connection,
    request: &Request,
    size: &mut bool,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    *size = false;
    let mut plan = match source_plan(db, request)? {
        Ok(plan) => plan,
        Err(reason) => {
            // A source over the budget is refused for size before any stage
            // runs; that refusal is classified first, like a staged one.
            *size = reason == Rejection::ScopeApplicationBlocked && budget::source_over(db)?;
            return Ok(Err(reason));
        }
    };
    // Owner decision 2026-10-31: a recorded decision on the current scope case
    // is honored; automatic conversion never bypasses it. An undecided or stale
    // case is closed by an automatic conversion (deciding it afterwards is stale).
    let decided = repair::decided_current(db, request.store)?;
    // Each stage resets the size probe, so only the final stage's reason stays.
    let stage = |plan: &Plan| budget::staged(&plan.size, || materialize(plan, None));
    let initial = if decided {
        Err(Error::UnsupportedState)
    } else {
        stage(&plan)
    };
    let mut initial = match initial {
        Err(Error::UnsupportedState) if plan.version == 8 => {
            plan.version = 9;
            if decided {
                Err(Error::UnsupportedState)
            } else {
                stage(&plan)
            }
        }
        other => other,
    };
    // Slice 4b (owner decisions of 2026-11-19): what the M4 rule blocks is
    // planned again under the merge rule (v23), which carries every v9 field.
    // Wherever the M4 rule succeeds, v23 would write the same result, so every
    // such conversion keeps its earlier version and record bytes. A v23 plan
    // that is blocked too leaves the plan unchanged for the explicit case.
    // Slice S6b (the coordinator's ruling I4 on the implementer's design): what
    // v23 blocks is planned once more under v24, which also keeps a claimed
    // backup whose fate the store cannot prove (`merge::kept`). Every
    // conversion that v23 or an earlier version applies keeps its version and
    // bytes.
    for version in [merge::VERSION, merge::KEPT_VERSION] {
        #[cfg(test)]
        if version == merge::KEPT_VERSION
            && crate::data::tests::KEEP_SCOPE_CASES.with(std::cell::Cell::get)
        {
            continue;
        }
        initial = match initial {
            Err(Error::UnsupportedState) if !decided => {
                let mut merged = plan.clone();
                merged.version = version;
                merged.order = writer_order();
                match runtime::capture(db, &merged.inventory, true) {
                    Err(Error::UnsupportedState) => Err(Error::UnsupportedState),
                    Err(error) => return Err(error),
                    Ok(runtime) => {
                        merged.runtime = runtime;
                        match stage(&merged) {
                            Ok(output) => {
                                plan = merged;
                                Ok(output)
                            }
                            Err(Error::UnsupportedState) => Err(Error::UnsupportedState),
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
            other => other,
        };
    }
    let initial = match initial {
        Err(Error::UnsupportedState) if repair::attach(db, &mut plan)? => stage(&plan),
        other => other,
    };
    *size = plan.size.refused();
    let output = match initial {
        Err(Error::UnsupportedState) => return Ok(Err(Rejection::ScopeApplicationBlocked)),
        result => result?,
    };
    let before = &plan.before;
    let overwritten = output.link_edits.then(|| link_floor(&plan)).transpose()?;
    let after = output.images;
    let old: BTreeSet<_> = before
        .iter()
        .map(|raw| scope_row(raw, plan.version).map(|r| r.row.id))
        .collect::<Result<_, _>>()?;
    for raw in &after {
        let row = scope_row(raw, plan.version)?.row.id;
        if !old.contains(&row)
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [row.as_str()],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(Err(Rejection::ScopeApplicationBlocked));
        }
    }
    let mut wire_keys = Vec::new();
    for raw in &after {
        let row = scope_row(raw, plan.version)?.row;
        let lineage = runtime_lineage(raw, &row)?;
        if let Some(key) = pins::repair_key(db, &lineage, &row.owner)? {
            if wire_keys
                .iter()
                .any(|old| phi_core::pin_identity::conflicts(old, &key))
            {
                return Ok(Err(Rejection::ScopeApplicationBlocked));
            }
            wire_keys.push(key);
        }
    }
    plan.after = after;
    plan.allocations = output.allocations;
    history::reserve(db, &plan)?;
    if history::encode(&plan).len() > wire::MAX_MESSAGE_BYTES {
        return Ok(Err(Rejection::ScopeApplicationBlocked));
    }
    Ok(Ok(Some(Planned {
        mutation: Mutation::ApplyPinScope(Box::new(plan)),
        overwritten,
    })))
}
/// Control reservation is durable before this final materialization. An unsealed
/// draft can never reach the data writer or durable completion history.
pub(super) fn seal(plan: &mut Plan, stamp: Option<i64>, wall: i64) -> Result<(), Error> {
    if plan.sealed
        || !matches!(
            plan.version,
            3..=11 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
        )
    {
        return Err(Error::InvalidData);
    }
    if plan.version >= 9 {
        plan.wall = wall;
    }
    let output = materialize(plan, stamp)?;
    if output.link_edits != stamp.is_some() || output.allocations != plan.allocations {
        return Err(Error::InvalidData);
    }
    plan.named = output.named(plan);
    plan.after = output.images;
    plan.stamp = stamp;
    plan.sealed = true;
    if history::encode(plan).len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if !plan.sealed
        || pin_scope::state(db)?.and_then(|s| s.pending) != Some(plan.pending.clone())
        || !runtime_clear(db, plan.version >= 8)?
        || repair_history::capture(db, repair::selected_decision(plan), None)?
            != plan.completed_repairs
        || (plan.version >= 8 && pin_scope::input::complete(db)? != plan.inputs)
        || (plan.version >= 4
            && runtime::capture(db, &plan.inventory, plan.version >= 7)? != plan.runtime)
        || inventory(db)? != plan.inventory
        || capture(db, plan.request.store, plan.view)? != plan.before
    {
        return Err(Error::RecoveryRequired);
    }
    if matches!(plan.version, 10 | 11 | 16 | 17) {
        repair::verify_pending(db, plan)?;
    }
    // Versions 10/11 carry claims only for held updates of claimed sources.
    let matches = if matches!(
        plan.version,
        9 | 10 | 11 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
    ) {
        materialize(plan, plan.stamp)?.matches
    } else {
        vec![]
    };
    // The complete admitted Pin graph is replaced inside this one transaction;
    // stable physical IDs and every retained cell are restored verbatim.
    db.execute(
        "DELETE FROM tab_assets WHERE tab_id IN(SELECT local_id FROM tab_rows WHERE row_kind=3)",
        [],
    )?;
    after(0)?;
    db.execute("DELETE FROM tab_rows WHERE row_kind=3", [])?;
    after(1)?;
    for (i, raw) in plan.after.iter().enumerate() {
        let image = pin_evidence::decode_original(raw).map_err(invalid)?;
        let placeholders = (1..=image.pin().len())
            .map(|n| format!("?{n}"))
            .collect::<Vec<_>>()
            .join(",");
        db.execute(
            &format!("INSERT INTO tab_rows VALUES({placeholders})"),
            rusqlite::params_from_iter(
                image
                    .pin()
                    .iter()
                    .map(|c| Value::try_from(c.value()).map_err(invalid))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        )?;
        after(2 + i * 2)?;
        for row in image.assets() {
            db.execute(
                "INSERT INTO tab_assets VALUES(?1,?2,?3,?4,?5,?6)",
                rusqlite::params_from_iter(
                    row.iter()
                        .map(|c| Value::try_from(c.value()).map_err(invalid))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            )?;
        }
        after(3 + i * 2)?;
    }
    db.execute("UPDATE data_settings SET actual_pin_scope=desired_pin_scope,scope_generation=scope_generation+1,pending_scope_operation=NULL WHERE singleton=1",[])?;
    after(2 + plan.after.len() * 2)?;
    if matches!(plan.version, 9 | 16 | 17) || !matches.is_empty() {
        matching::apply(db, plan, &matches, |i| after(3 + plan.after.len() * 2 + i))?;
    }
    Ok(())
}
pub(super) fn finish(
    db: &Connection,
    plan: &Plan,
    after_completion: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let next = plan.view.next().map_err(|_| Error::Exhausted)?;
    if header(db)? != (next.get(), plan.sequence)
        || capture(db, plan.request.store, next)? != plan.after
    {
        return Err(Error::InvalidData);
    }
    let state = pin_scope::state(db)?.ok_or(Error::InvalidData)?;
    if state.actual != plan.pending.intent.target
        || state.desired != state.actual
        || state.pending.is_some()
        || state.generation.get() != plan.pending.intent.generation.get() + 1
        || state.desired_revision != plan.pending.revision
    {
        return Err(Error::InvalidData);
    }
    // A v23 plan finishes its claims (held updates of claimed sources and P4
    // matches) like a v10/v11 plan; without any, its cursors are unchanged.
    let source_claims = if matches!(plan.version, 10 | 11 | merge::VERSION | merge::KEPT_VERSION) {
        materialize(plan, plan.stamp)?.matches
    } else {
        vec![]
    };
    if matches!(plan.version, 9 | 16 | 17) {
        matching::finish(db, plan, &materialize(plan, plan.stamp)?.matches)?;
    } else if !source_claims.is_empty() {
        matching::finish(db, plan, &source_claims)?;
    } else if plan.version >= 4
        && !runtime::capture(db, &plan.inventory, plan.version >= 7)?.same_state(&plan.runtime)?
    {
        return Err(Error::InvalidData);
    }
    settings::validate(db, next.get())?;
    pins::validate(db, next.get())?;
    if matches!(plan.version, 10 | 11 | 16 | 17) {
        repair::finish(db, plan)?;
        after_completion()?;
    }
    history::write(db, plan)
}

/// New target-owned Pins wait until their desired Settings register is accepted.
/// This does not prevent exact old-request reconciliation or local editing.
pub(super) fn publication_pending(db: &Connection) -> Result<bool, Error> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=31) AND EXISTS(SELECT 1 FROM setting_values WHERE key='PhiPinnedTabScope' AND pending_intent IS NOT NULL)", [], |r|r.get(0))?)
}

/// The `split_anchor` cell of every converted candidate (wider splits, slice
/// 4): the new ID of the unit's anchor copy, or NULL for a solo or pair. The
/// slot is the source member's own slot (pane order is kept), so the copied
/// `split_slot` cell stays as it is. A unit that cannot be placed whole
/// ([`scope::UnitError`]) blocks the conversion.
fn unit_cells(staged: &scope::ScopeStaging, ids: &[LocalTabId]) -> Result<Vec<Value>, Error> {
    let targets = scope::unit_targets(staged).map_err(|_| blocked())?;
    targets
        .iter()
        .map(|t| match t {
            None => Ok(Value::Null),
            Some(t) => Ok(Value::Text(
                ids.get(t.anchor).ok_or(Error::InvalidData)?.as_str().into(),
            )),
        })
        .collect()
}

/// The `split_anchor` cells under the merge rule (kind-31 v23): the unit the
/// representative copies agree on ([`scope::unit_targets_resolved`]), and for
/// each candidate whether its representative's unit was left unplaced, so the
/// copy becomes a solo whose layout and slot are cleared.
fn unit_cells_resolved(
    staged: &scope::ScopeStaging,
    ids: &[LocalTabId],
) -> Result<(Vec<Value>, Vec<bool>), Error> {
    let targets = scope::unit_targets_resolved(staged);
    let dissolved = scope::dissolved_units(staged, &targets);
    let cells = targets
        .iter()
        .map(|t| match t {
            None => Ok(Value::Null),
            Some(t) => Ok(Value::Text(
                ids.get(t.anchor).ok_or(Error::InvalidData)?.as_str().into(),
            )),
        })
        .collect::<Result<_, Error>>()?;
    Ok((cells, dissolved))
}

/// The operation of the store's last completed scope conversion: the
/// kind-31 record of the highest view revision (each conversion commits at
/// its own revision). `None` when no conversion completed in this store
/// (M5 slice K3, ABI 1.36).
pub(in crate::data) fn last_operation(db: &Connection) -> Result<Option<OperationId>, Error> {
    let raw: Option<Vec<u8>> = db
        .query_row(
            "SELECT target_identity FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|raw| {
        <[u8; 16]>::try_from(raw.as_slice())
            .map(OperationId::from_bytes)
            .map_err(|_| Error::InvalidData)
    })
    .transpose()
}

/// Old → new Pin IDs per target owner of a completed scope conversion,
/// recomputed from its durable kind-31 record (the same record a retried
/// `ApplyPinScope` replays). `None` when no conversion has this operation ID.
pub(in crate::data) fn id_changes(
    db: &Connection,
    operation: OperationId,
) -> Result<Option<Vec<scope::IdChanges>>, Error> {
    let Some((plan, _)) = history::by_operation(db, operation)? else {
        return Ok(None);
    };
    let owners = plan
        .after
        .iter()
        .map(|raw| scope_row(raw, plan.version).map(|r| (r.row.id, r.row.owner)))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let mut changes: BTreeMap<Owner, BTreeSet<(LocalTabId, LocalTabId)>> = BTreeMap::new();
    for (target, sources) in materialize(&plan, plan.stamp)?.links {
        let owner = owners.get(&target).ok_or(Error::InvalidData)?;
        for source in sources {
            changes
                .entry(owner.clone())
                .or_default()
                .insert((source, target.clone()));
        }
    }
    Ok(Some(
        changes
            .into_iter()
            .map(|(owner, changes)| scope::IdChanges {
                owner,
                changes: changes.into_iter().collect(),
            })
            .collect(),
    ))
}

fn runtime_lineage(raw: &[u8], row: &phi_core::pins::Row) -> Result<String, Error> {
    let image = pin_evidence::decode_original(raw).map_err(invalid)?;
    Ok(match cell(&image, 36)? {
        ValueRef::Blob(raw) => phi_core::pin_identity::Seed::decode(raw)
            .map_err(invalid)?
            .key()
            .lineage()
            .to_owned(),
        ValueRef::Null => phi_core::pin_identity::local_lineage_key(row.lineage.as_str()),
        _ => return Err(Error::InvalidData),
    })
}

/// Ordinal order of a new conversion or scope repair capture with recorded
/// bindings. Tests may force the legacy order to write pre-v22 records.
pub(super) fn writer_order() -> scope::allocation::OrdinalOrder {
    #[cfg(test)]
    if crate::data::tests::LEGACY_ORDINAL_ORDER.with(std::cell::Cell::get) {
        return scope::allocation::OrdinalOrder::Legacy;
    }
    scope::allocation::OrdinalOrder::OwnerIdentity
}

/// Account identity of every bound owner in the recorded runtime bindings
/// (A27 ordinal order). A Space needs its Profile's wire UUID because the
/// reserved default Space has the same wire name in every Profile. An owner
/// without a mapping, or a Space whose Profile is unbound, stays unbound.
pub(super) fn bound_owners(plan: &Plan) -> scope::allocation::BoundOwners {
    let mut bound = scope::allocation::BoundOwners::new();
    if plan.order == scope::allocation::OrdinalOrder::Legacy {
        return bound;
    }
    let wire_of = |owner: &Owner| {
        plan.runtime
            .bindings
            .iter()
            .find(|(o, _)| o == owner)
            .and_then(|(_, w)| w.as_ref())
    };
    for (owner, wire) in &plan.runtime.bindings {
        let key = match (owner, wire) {
            (Owner::App, Some(wire::PinOwner::App)) => vec![],
            (Owner::Profile(_), Some(wire::PinOwner::Profile(uuid))) => uuid.as_bytes().to_vec(),
            (Owner::Space { profile, .. }, Some(wire::PinOwner::Space(space))) => {
                match wire_of(&Owner::Profile(profile.clone())) {
                    Some(wire::PinOwner::Profile(uuid)) => {
                        let mut key = uuid.as_bytes().to_vec();
                        key.push(0);
                        key.extend(space.as_bytes());
                        key
                    }
                    _ => continue,
                }
            }
            _ => continue,
        };
        bound.insert(owner.clone(), key);
    }
    bound
}
