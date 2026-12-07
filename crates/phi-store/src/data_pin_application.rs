//! Apply an explicit repair in a stable scope. A first association requires
//! exact retained page evidence and a fresh absence check, never a fake cursor.
use super::*;
use crate::{
    pin_evidence,
    pin_repairs::{
        self, ArrivalDisposition, ArrivalOrigin, Pending, PriorCursor, Resolved, ResolvedArrival,
    },
};
#[path = "data_pin_unclaimed_repair.rs"]
mod unclaimed;
use phi_core::{
    pin_identity::{Key, Seed, resolution},
    rank::{self, StoredRank},
};

#[derive(Clone)]
struct Target {
    id: LocalTabId,
    owner: Owner,
    key: Key,
    index: i64,
    rank: Option<StoredRank>,
    partner: Option<LocalTabId>,
    copy: Option<LocalTabId>,
    seed: Option<Seed>,
    merged: Option<Seed>,
    /// A settlement's arrival that stands sets the row's split layout to the
    /// arrival's (`Some`); the accepted application leaves it (`None`).
    layout: Option<Option<String>>,
    /// A settlement's row that only this device changed (slice S4): the
    /// fields whose local value differs from the arrival, each with the
    /// arrival's carrier, stamped anew in the application.
    restamp: Vec<(Field, String, Option<wire::SettingValue>)>,
    changed: bool,
    /// Slice S6i: the row changed only its local place (`index`), by the
    /// ordinary placing; it does not count against another case's gates.
    placed: bool,
    /// Slice S6j8: what a settlement's kept copy holds (title, URL, layout
    /// in the local form) where it is not its source row's content.
    content: Option<crate::data::pin_settlement::KeptContent>,
    /// Slice S6j3: a settlement's standing arrival names a partner that has
    /// no row here (a new Pin of the account whose copy is held): the row is
    /// left unlinked and its cursor waits for that lineage, as the ordinary
    /// landing leaves a row whose partner has not landed yet.
    wait: Option<String>,
}
pub(in crate::data) struct ApplicationPlan {
    pub pending: Pending,
    targets: Vec<Target>,
    arrivals: Vec<ResolvedArrival>,
    scope_guard: crate::data::pin_scope::physical_repair::Guard,
    physical_scope: bool,
    /// A settlement (the Store's own decision, M5 after the owner's decisions
    /// of 2026-11-25): `pending` then carries the Store's plan, and this the
    /// stored open case and the sources whose arrival stands.
    settlement: Option<Settle>,
    /// One member's share of the settlement of a split of three or four panes
    /// (slice S5), completed by `finish_unit`: the owners it touches until
    /// `place_unit` places the unit's shares together, then empty.
    unit: Option<BTreeSet<Owner>>,
}
/// What a settlement adds to an application (`data_pin_settlement`).
pub(in crate::data) struct Settle {
    /// The open case as stored (status 0, no decision).
    pub original: Pending,
    /// The preferred lineage of each kept copy (`resolution::plan_minting`).
    pub preferred: BTreeMap<resolution::Contribution, phi_core::ids::PinLineage>,
    /// The sources kept apart as new Pins and those that only the account
    /// changed: their arrival stands exactly.
    pub standing: BTreeSet<LocalTabId>,
    /// The sources that only this device changed (slice S4).
    pub restamp: BTreeSet<LocalTabId>,
    /// What each kept copy holds (slice S6j8).
    pub content: BTreeMap<resolution::Contribution, crate::data::pin_settlement::KeptContent>,
    /// One share of a group's settlement (slice S5).
    pub unit: bool,
}
impl ApplicationPlan {
    pub(in crate::data) fn creates(&self) -> bool {
        self.pending
            .decision
            .as_ref()
            .is_some_and(|d| !d.plan.created().is_empty())
    }
    /// The rows and identities that the application changes, as the repair
    /// gates of the other cases are asked about them. Since slice S6i a row
    /// whose local place alone changes (`Target::placed`) is left out: a
    /// Pin's place is data of the device, not content.
    pub(in crate::data) fn rows_and_keys(&self) -> (Vec<LocalTabId>, Vec<Key>) {
        let held = || self.targets.iter().filter(|t| !t.placed);
        (
            held().map(|t| t.id.clone()).collect(),
            held().map(|t| t.key.clone()).collect(),
        )
    }
}
pub(in crate::data) enum ApplicationStage {
    Row(usize),
    Asset(usize),
    Cursor(usize),
    Arrival(usize),
}

pub(in crate::data) fn plan_application(
    db: &Connection,
    request: &Request,
    command: &resolution::Apply,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let Some(pending) =
        pin_repairs::read(db, command.case).map_err(super::super::repairs::error)?
    else {
        return Ok(Err(Rejection::NotFound));
    };
    if let Some(link) = &pending.superseded {
        return Ok(Err(Rejection::PinIdentityRepairRequired(link.successor)));
    }
    if pending.resolved.is_some() {
        return Ok(Err(Rejection::RepairAlreadyResolved));
    }
    let Some(decision) = &pending.decision else {
        return Ok(Err(Rejection::RepairDecisionRequired));
    };
    if command.evidence_digest != pending.record.digest()
        || command.decision != decision.plan.operation()
        || command.generation != pending.record.context().generation
    {
        return Ok(Err(Rejection::StaleRepairEvidence));
    }
    match build(db, pending, None) {
        Ok(plan) => {
            let (rows, keys) = plan.rows_and_keys();
            let gates = super::super::repairs::load_except(db, header(db)?.0, Some(command.case))?;
            if let Some(case) = gates.footprint(&rows, &keys) {
                return Ok(Err(Rejection::PinIdentityRepairRequired(case)));
            }
            if request.operation == command.decision {
                return Ok(Err(Rejection::InvalidRepairDecision));
            }
            let floor = if plan
                .pending
                .decision
                .as_ref()
                .is_some_and(|d| !d.plan.created().is_empty())
            {
                Some(
                    validate(db, header(db)?.0)?
                        .max(super::super::repairs::load(db, header(db)?.0)?.high_water),
                )
            } else {
                None
            };
            Ok(Ok(Some(Planned {
                mutation: Mutation::ApplyPinRepair(Box::new(plan)),
                overwritten: floor,
            })))
        }
        Err(Error::UnsupportedState) => Ok(Err(Rejection::RepairApplicationBlocked)),
        Err(error) => Err(error),
    }
}

fn target_owner(db: &Connection, key: &Key, source: &Owner) -> Result<Owner, Error> {
    if cursors::owner(db, source)?.as_ref() == Some(key.owner()) {
        return Ok(source.clone());
    }
    match key.owner() {
        wire::PinOwner::App => Ok(Owner::App),
        wire::PinOwner::Profile(name) => {
            let id: Option<String> = db
                .query_row(
                    "SELECT local_id FROM profile_mappings WHERE global_uuid=?",
                    [name.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(Owner::Profile(
                LocalProfileId::new(id.ok_or(Error::UnsupportedState)?)
                    .map_err(|_| Error::InvalidData)?,
            ))
        }
        wire::PinOwner::Space(name) => {
            let id: Option<(i64, String)> = db
                .query_row(
                    "SELECT local_ref_kind,local_ref_id FROM space_mappings WHERE global_uuid=?",
                    [name.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((1, id)) = id else {
                return Err(Error::UnsupportedState);
            };
            let profile: String = db.query_row(
                "SELECT profile_id FROM spaces WHERE local_id=?",
                [&id],
                |r| r.get(0),
            )?;
            Ok(Owner::Space {
                profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
                space: SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?),
            })
        }
    }
}

/// The rows and identities that a new Pin of `pending`'s plan may not take:
/// every row, every reserved identity, local choices and the footprints and
/// planned copies of every other open case.
pub(in crate::data) fn occupancy(
    db: &Connection,
    pending: &Pending,
) -> Result<(Vec<LocalTabId>, Vec<Key>), Error> {
    let mut occupied_rows = db
        .prepare("SELECT local_id FROM tab_rows")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|r| LocalTabId::new(r).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    let mut occupied_keys = repair_reserved_keys(db)?;
    occupied_rows.extend(choice_reservations::capture(db)?.rows().cloned());
    for other in pin_repairs::pending_in_view(db).map_err(super::super::repairs::error)? {
        if other.record.case() == pending.record.case() || !other.is_pending() {
            continue;
        }
        for pin in &other.record.component().pins {
            occupied_keys.push(pin.allocation.target.clone());
            occupied_rows.push(pin.allocation.row.clone());
        }
        if let Some(d) = other.decision {
            for pin in d.plan.created() {
                occupied_keys.push(pin.identity.clone());
                occupied_rows.push(pin.row.clone());
            }
        }
    }
    Ok((occupied_rows, occupied_keys))
}

/// Slice S6g: the Pin of `owner` at `lineage` (native lookup form) that
/// landed here as an ordinary Pin of the account, as the context that a
/// group of unit members' cases needs (`pin_settlement`): its live cursor's
/// exact evidence and its row's original image as a source that no binding
/// names. `None` when no cursor of that lineage claims a live row in no
/// split, or when the cursor is busy (a request in flight). Whether the row
/// still equals the account's version is decided on the record
/// (`pin_settlement::landed_context`), so a mount decides it alike.
pub(in crate::data) fn landed_source(
    db: &Connection,
    store: phi_core::ids::StoreId,
    view: phi_core::ids::StoreRevision,
    lineage: &str,
    owner: &wire::PinOwner,
) -> Result<
    Option<(
        phi_core::pin_identity::components::RowEvidence,
        pin_repairs::Evidence,
    )>,
    Error,
> {
    let cursors = cursors::read(db)?;
    let Some((key, claim)) = cursors.iter().find_map(|c| {
        (c.key.owner() == owner
            && phi_core::pin_identity::local_lineage_key(c.key.lineage()) == lineage)
            .then_some((&c.key, c.claim.as_ref()?))
    }) else {
        return Ok(None);
    };
    let rows = read(db)?;
    let Some(row) = rows.iter().find(|r| &r.id == claim) else {
        return Ok(None);
    };
    if row.dormant || row.partner.is_some() || row.unit.is_some() {
        return Ok(None);
    }
    let Some(evidence) =
        pin_repairs::cursor::capture(db, key).map_err(super::super::repairs::error)?
    else {
        return Ok(None);
    };
    let images = pin_evidence::capture_in_view(db, store, view, std::slice::from_ref(&row.id))
        .map_err(|_| Error::InvalidData)?;
    let [image] = images.as_slice() else {
        return Err(Error::InvalidData);
    };
    Ok(Some((
        phi_core::pin_identity::components::RowEvidence {
            row: row.id.clone(),
            revision: image.revision,
            identity: key.clone(),
            signature: phi_core::pin_identity::allocation::Signature::new(
                row.content.title.clone(),
                row.content.url.clone(),
                None,
            ),
            partner: None,
            original: image.original.clone(),
            comparable: image.comparable.clone(),
        },
        evidence,
    )))
}

/// Whether a settlement's kept copies are partly here already as another
/// device's copies of the same kept pair, the rest still on its way (M5 slice
/// S6j10; the coordinator's ruling on the implementer's design): the row at
/// one copy's preferred identity has no split partner (since slice S6j13 its
/// content is not compared: the identity proves that it began as this copy's
/// content, see `kept_copies_present`), and its cursor waits for the partner whose lineage
/// is another copy's preferred identity, at which no row stands yet. Every
/// device that keeps the same pair apart derives the same identities
/// (`pin_settlement::copy_signature`), so such a row is that device's copy of
/// this half, landed before its partner's copy. The settlement then waits:
/// minting the half at the store-specific lineage (`plan_minting`'s fallback)
/// would leave a pair that straddles two lineages and meets the partner's
/// copy as a case that cannot settle. The wait ends by the rules that end the
/// row's own partner wait: the partner's copy lands and links to it (then
/// `kept_copies_present` holds), its death arrives, or the row changes.
pub(in crate::data) fn kept_partner_pending(
    db: &Connection,
    kept: &BTreeMap<resolution::Contribution, (Key, Vec<u8>)>,
) -> Result<bool, Error> {
    let rows = read(db)?;
    let keys = repair_identities(db)?;
    let row_at = |key: &Key| {
        keys.iter()
            .find(|(_, k)| phi_core::pin_identity::conflicts(k, key))
            .and_then(|(id, _)| rows.iter().find(|r| &r.id == id && !r.dormant))
    };
    for (contribution, (key, _)) in kept {
        let Some(row) = row_at(key) else {
            continue;
        };
        if row.partner.is_some() {
            continue;
        }
        let wait: Option<Vec<u8>> = db
            .query_row(
                "SELECT pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim=?",
                params![key.encode(), row.id.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(wait) = wait.and_then(|w| String::from_utf8(w).ok()) else {
            continue;
        };
        if kept.iter().any(|(other, (partner, _))| {
            other != contribution
                && phi_core::pin_identity::local_lineages_equal(partner.lineage(), &wait)
                && row_at(partner).is_none()
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The group analogue of `kept_partner_pending` (M5 slice S6j12; the
/// coordinator's ruling on the implementer's design): whether a kept unit's
/// member copies are partly here already as another device's copies of the
/// same kept unit, the rest still on their way. Such a copy waits for its unit
/// without a stored wait: it lands as a solo, and its stated entity (the
/// cursor's reconciled payload) lists the unit's members; the core forms the
/// unit when every listed member is there and states the same list
/// (`pin_materialization::listed_units`). So the row at one kept member's
/// preferred identity must be in no split, state exactly the kept unit's
/// preferred lineages as its member list, and at least one other kept
/// member's identity must have no row yet. Slice S6j12 also required the row
/// to hold the member's title and URL (its source row's); slice S6j13 dropped
/// that, as for a pair (`kept_copies_present`). The wait ends with the core's
/// own: the last member lands and the unit forms (then `kept_copies_present`
/// holds), or a landed copy changes its list; a missing member's death alone
/// does not end it.
pub(in crate::data) fn kept_members_pending(
    db: &Connection,
    kept: &BTreeMap<resolution::Contribution, (Key, Vec<u8>)>,
) -> Result<bool, Error> {
    let rows = read(db)?;
    let keys = repair_identities(db)?;
    let row_at = |key: &Key| {
        keys.iter()
            .find(|(_, k)| phi_core::pin_identity::conflicts(k, key))
            .and_then(|(id, _)| rows.iter().find(|r| &r.id == id && !r.dormant))
    };
    let mut listed_kept: Vec<String> = kept
        .values()
        .map(|(k, _)| phi_core::pin_identity::local_lineage_key(k.lineage()))
        .collect();
    listed_kept.sort();
    for (contribution, (key, _)) in kept {
        let Some(row) = row_at(key) else {
            continue;
        };
        if row.partner.is_some() || row.unit.is_some() {
            continue;
        }
        let stated: Option<Vec<u8>> = db
            .query_row(
                "SELECT reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim=?",
                params![key.encode(), row.id.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(stated) = stated.and_then(|raw| wire::PhiEntity::decode(&raw).ok()) else {
            continue;
        };
        let Some(wire::EntityKind::PinTab(pin)) = &stated.kind else {
            continue;
        };
        let mut listed: Vec<String> = phi_core::split_wire::pane_lineages(&pin.split_pane_uuids)
            .iter()
            .map(|l| phi_core::pin_identity::local_lineage_key(l))
            .collect();
        listed.sort();
        if listed == listed_kept
            && kept
                .iter()
                .any(|(other, (member, _))| other != contribution && row_at(member).is_none())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether every kept copy of a settlement is already a live Pin of this
/// device (M5 slice S6j13, the coordinator's ruling on the implementer's
/// reading; before it, slice S2's comparison of content signatures): a live
/// row stands at each copy's preferred identity and is linked as the copy is,
/// a half of a pair to a partner (any partner), a member of a split of three or
/// four panes in a unit (any unit), a solo whatever it is linked to. Its
/// content is not compared. A kept copy's identity is derived from the content
/// that the copy was created with (`copy_signature`, `unit_copy_signature`,
/// `kept_copy_lineage`), so a row at that identity began as exactly this
/// device's kept content, made by another device that kept the same Pins apart
/// first; what differs now is a later change of that same Pin on the account,
/// and the owner's decision of 2026-11-25 on a Pin that only one side changed
/// ("合成一个") gives the changed side's version. This device's copy would be a
/// duplicate of it. A half whose row has no partner (unpinned on the account)
/// or a copy whose identity has no live row (dead, or not landed yet) is not
/// present: then the case waits (`kept_partner_pending`,
/// `kept_members_pending`) or mints as before.
pub(in crate::data) fn kept_copies_present(
    db: &Connection,
    kept: &BTreeMap<resolution::Contribution, (Key, Vec<u8>)>,
) -> Result<bool, Error> {
    if kept.is_empty() {
        return Ok(false);
    }
    let rows = read(db)?;
    let keys = repair_identities(db)?;
    for (contribution, (key, _)) in kept {
        let Some((id, _)) = keys
            .iter()
            .find(|(_, k)| phi_core::pin_identity::conflicts(k, key))
        else {
            return Ok(false);
        };
        let Some(row) = rows.iter().find(|r| &r.id == id && !r.dormant) else {
            return Ok(false);
        };
        let Some(source) = rows.iter().find(|r| r.id == contribution.source) else {
            return Ok(false);
        };
        let linked = if source.unit.is_some() {
            row.unit.is_some()
        } else if source.partner.is_some() {
            row.partner.is_some()
        } else {
            true
        };
        if !linked {
            return Ok(false);
        }
    }
    Ok(true)
}

fn build(
    db: &Connection,
    pending: Pending,
    settlement: Option<Settle>,
) -> Result<ApplicationPlan, Error> {
    let revision = header(db)?.0;
    let physical_scope = super::page::page_scope(db, revision)?.is_none();
    let scope_guard = crate::data::pin_scope::physical_repair::capture(db, &pending.record)?;
    let (scope, generation) = (scope_guard.scope.actual, scope_guard.scope.generation);
    let decision = pending.decision.as_ref().ok_or(Error::UnsupportedState)?;
    if generation != pending.record.context().generation {
        return Err(Error::UnsupportedState);
    }
    // A retained cursor peer may have received new held input since staging.
    // It must participate in a fresh complete case; a contradictory server ID,
    // same-version payload or death cannot be ignored by applying an old choice.
    for evidence in pending
        .record
        .evidence()
        .iter()
        .filter(|e| e.kind == pin_repairs::EvidenceKind::Cursor)
    {
        let image = pin_repairs::cursor::decode_bound(&pending.record, evidence)
            .map_err(|_| Error::InvalidData)?;
        let tag = phi_core::merge::client_tag_hash(&image.key.client_tag());
        if db.query_row("SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=?)", [&tag], |r| r.get::<_, bool>(0))? {
            return Err(Error::UnsupportedState);
        }
        let held: Option<(String, i64, Vec<u8>)> = db.query_row("SELECT server_id,server_version,envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND disposition=0 ORDER BY server_version DESC LIMIT 1", [&tag], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        if let Some((server, version, raw)) = held {
            let entries = crate::data::sync::arrivals::decode(&raw)?;
            let retained = pending
                .record
                .component()
                .pins
                .iter()
                .flat_map(|p| &p.arrivals)
                .find(|a| {
                    a.key == image.key
                        && a.server_id.as_str() == server
                        && a.version.get() == version
                });
            let envelope = retained.and_then(|a| {
                pending.record.evidence().iter().find(|e| {
                    e.kind == pin_repairs::EvidenceKind::IncomingEnvelope
                        && e.key == pin_repairs::arrival_key(a)
                })
            });
            if entries.len() != 1 || envelope.is_none_or(|e| e.bytes != entries[0].raw) {
                return Err(Error::UnsupportedState);
            }
        }
    }
    let current = read(db)?;
    for pin in &pending.record.component().pins {
        let target_scope = match pin.allocation.target.owner() {
            wire::PinOwner::App => Scope::App,
            wire::PinOwner::Profile(_) => Scope::Profile,
            wire::PinOwner::Space(_) => Scope::Space,
        };
        if target_scope != scope {
            return Err(Error::UnsupportedState);
        }
    }
    if pending.record.component().sources.iter().any(|s| {
        current
            .iter()
            .find(|r| r.id == s.row)
            .is_none_or(|r| r.dormant || r.owner.scope() != scope)
    }) {
        return Err(Error::UnsupportedState);
    }
    let cursors = cursors::read(db)?;
    let current_keys = repair_identities(db)?;
    // Slice S5: one share of a group's settlement (the cases of a split of
    // three or four panes), which `place_unit` places and `finish_unit`
    // completes in the same transaction (copies' unit, the members' splits,
    // intents).
    let member = |id: &LocalTabId| current.iter().any(|r| &r.id == id && r.unit.is_some());
    let unit_settlement = settlement.as_ref().is_some_and(|s| s.unit);
    let (occupied_rows, occupied_keys) = occupancy(db, &pending)?;
    let check = resolution::plan_minting(
        pending.record.store(),
        decision.plan.operation(),
        resolution::Case {
            id: pending.record.case(),
            evidence_digest: pending.record.digest(),
            component: pending.record.component(),
        },
        decision.plan.decision(),
        &occupied_rows,
        &occupied_keys,
        settlement
            .as_ref()
            .map_or(&BTreeMap::new(), |s| &s.preferred),
    )
    .map_err(|_| Error::UnsupportedState)?;
    if check != decision.plan {
        return Err(Error::UnsupportedState);
    }
    let preview = arrivals::preview(db, &pending.record)?;
    let mut targets: BTreeMap<_, _> = current
        .iter()
        .filter(|r| !r.dormant)
        .filter_map(|r| {
            let key = current_keys.iter().find(|(id, _)| id == &r.id)?.1.clone();
            Some((
                r.id.clone(),
                Target {
                    id: r.id.clone(),
                    owner: r.owner.clone(),
                    key,
                    index: r.index,
                    rank: r.rank.clone(),
                    partner: r.partner.clone(),
                    copy: None,
                    seed: r.seed.clone(),
                    merged: None,
                    layout: None,
                    restamp: Vec::new(),
                    content: None,
                    changed: false,
                    placed: false,
                    wait: None,
                },
            ))
        })
        .collect();
    let mut arrivals_out = Vec::new();
    let mut touched = BTreeSet::new();
    for item in preview.arrivals {
        if item.disposition
            == ArrivalDisposition::Retained(pin_repairs::ArrivalHold::UnestablishedIdentity)
        {
            let mut evidence = unclaimed::plan(
                db,
                &pending,
                &current,
                &cursors,
                &current_keys,
                &item.arrival,
            )?;
            // A settlement keeps a differing source apart as a new Pin, so
            // the account's copy lands exactly as it arrived: nothing of this
            // device's version is merged into it or owed at its identity
            // (design B.2 (b)). The local projection stays as evidence.
            let stands = evidence.reconciled.is_some()
                && settlement
                    .as_ref()
                    .is_some_and(|s| s.standing.contains(&evidence.row));
            let restamps = evidence.reconciled.is_some()
                && settlement
                    .as_ref()
                    .is_some_and(|s| s.restamp.contains(&evidence.row));
            // Only this device changed (slice S4): the place follows the
            // ordinary merge; the content is the row's, stamped anew below.
            let merged_rank = match (&evidence.reconciled, restamps) {
                (Some(raw), true) => {
                    let seed = Seed::new(raw.clone()).map_err(|_| Error::InvalidData)?;
                    let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                        return Err(Error::InvalidData);
                    };
                    Some(StoredRank::from_wire(wire::value(&pin.rank).clone()))
                }
                _ => None,
            };
            if stands || restamps {
                let incoming = pending
                    .record
                    .evidence()
                    .iter()
                    .find(|e| {
                        e.kind == pin_repairs::EvidenceKind::IncomingPayload
                            && e.key == evidence.key
                    })
                    .ok_or(Error::InvalidData)?;
                evidence.reconciled = Some(incoming.bytes.clone());
            }
            if let Some(raw) = &evidence.reconciled {
                let seed = Seed::new(raw.clone()).map_err(|_| Error::InvalidData)?;
                let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                    return Err(Error::InvalidData);
                };
                let layout =
                    phi_core::split_wire::local_layout(wire::value(&pin.split_layout).str())
                        .map(str::to_owned);
                let mut restamp_fields = Vec::new();
                if restamps {
                    let row = current
                        .iter()
                        .find(|r| r.id == evidence.row)
                        .ok_or(Error::UnsupportedState)?;
                    let partner = row
                        .partner
                        .as_ref()
                        .map(|id| {
                            current_keys
                                .iter()
                                .find(|(r, _)| r == id)
                                .map(|(_, k)| k.lineage().to_owned())
                                .ok_or(Error::UnsupportedState)
                        })
                        .transpose()?
                        .unwrap_or_default();
                    let local_layout: Option<String> = db.query_row(
                        "SELECT layout FROM tab_rows WHERE local_id=?",
                        [row.id.as_str()],
                        |r| r.get(0),
                    )?;
                    let mut fields = vec![
                        (Field::Title, row.content.title.clone(), pin.title.clone()),
                        (Field::Url, row.content.url.clone(), pin.url.clone()),
                        (Field::SplitPartner, partner, pin.split_partner_uuid.clone()),
                    ];
                    if row.partner.is_some() || row.unit.is_some() {
                        fields.push((
                            Field::SplitLayout,
                            phi_core::split_wire::wire_layout(local_layout.as_deref()).to_owned(),
                            pin.split_layout.clone(),
                        ));
                    }
                    // Slice S5: a member of a group that only this device
                    // changed states its split's member list anew (`""` for a
                    // solo here), so the group is published as it stands here.
                    if row.unit.is_some() || unit_settlement {
                        fields.push((
                            Field::SplitPanes,
                            phi_core::split_wire::encode_pane_lineages(&arrivals::unit_lineages(
                                db, row,
                            )?),
                            pin.split_pane_uuids.clone(),
                        ));
                    }
                    let unit = row.unit.is_some();
                    restamp_fields = fields
                        .into_iter()
                        .filter(|(field, value, arrived)| match field {
                            Field::SplitPartner => {
                                phi_core::pin_identity::local_lineage_key(value)
                                    != phi_core::pin_identity::local_lineage_key(
                                        wire::value(arrived).str(),
                                    )
                            }
                            Field::SplitPanes => {
                                phi_core::split_wire::pane_lineages(&Some(
                                    wire::SettingValue::string(value, 0),
                                )) != phi_core::split_wire::pane_lineages(arrived)
                            }
                            Field::SplitLayout if unit => {
                                value
                                    != phi_core::split_wire::wire_layout(
                                        phi_core::split_wire::local_layout(
                                            wire::value(arrived).str(),
                                        ),
                                    )
                            }
                            _ => value != wire::value(arrived).str(),
                        })
                        .collect();
                }
                let target = targets
                    .get_mut(&evidence.row)
                    .ok_or(Error::UnsupportedState)?;
                target.key = item.arrival.key.clone();
                target.rank = Some(StoredRank::from_wire(wire::value(&pin.rank).clone()));
                target.merged = Some(seed);
                // A member of a split of three or four panes takes its split
                // and the split's layout from the ordinary planner once every
                // member's arrival is associated (`finish_unit`).
                if stands && !unit_settlement {
                    target.layout = Some(layout);
                }
                if restamps {
                    target.rank = merged_rank;
                    // A member of a unit that only this device changed whose
                    // own fields equal the arrival (slice S5) takes the
                    // arrival as its row, like an arrival that stands: no
                    // edit is owed for it.
                    if !restamp_fields.is_empty() {
                        target.restamp = restamp_fields;
                        target.merged = None;
                    }
                }
                target.changed = true;
                touched.insert(target.owner.clone());
            }
            arrivals_out.push(evidence);
            continue;
        }
        if matches!(item.disposition, ArrivalDisposition::Retained(_)) || settlement.is_some() {
            // A settlement takes only first associations (`pin_settlement`).
            return Err(Error::UnsupportedState);
        }
        let cursor = cursors
            .iter()
            .find(|c| c.key == item.arrival.key)
            .ok_or(Error::UnsupportedState)?;
        let row = cursor.claim.as_ref().ok_or(Error::UnsupportedState)?;
        if !pending
            .record
            .component()
            .sources
            .iter()
            .any(|s| &s.row == row && s.identity == cursor.key)
        {
            return Err(Error::UnsupportedState);
        }
        type Prior = (String, i64, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
        let prior:Prior=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=4 AND identity=?",[cursor.key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        let mut evidence = ResolvedArrival {
            key: pin_repairs::arrival_key(&item.arrival),
            row: row.clone(),
            origin: ArrivalOrigin::Established(PriorCursor {
                server_id: phi_core::ids::ServerEntityId::new(prior.0)
                    .map_err(|_| Error::InvalidData)?,
                version: phi_core::ids::ServerVersion::new(prior.1)
                    .map_err(|_| Error::InvalidData)?,
                server: prior.2,
                reconciled: prior.3,
                outbound: prior.4,
            }),
            projected: None,
            reconciled: None,
        };
        if let ArrivalDisposition::Merge { result, .. } = item.disposition {
            let original = current
                .iter()
                .find(|r| &r.id == row)
                .ok_or(Error::InvalidData)?;
            evidence.projected = Some(
                arrivals::project(db, &current, &cursors, original, cursor)?
                    .payload()
                    .to_vec(),
            );
            evidence.reconciled = Some(result.reconciled.payload().to_vec());
            let target = targets.get_mut(row).ok_or(Error::UnsupportedState)?;
            let Some(wire::EntityKind::PinTab(pin)) = &result.reconciled.entity().kind else {
                return Err(Error::InvalidData);
            };
            target.rank = Some(StoredRank::from_wire(wire::value(&pin.rank).clone()));
            target.merged = Some(result.reconciled);
            target.changed = true;
            touched.insert(target.owner.clone());
        }
        arrivals_out.push(evidence);
    }
    for pin in decision.plan.created() {
        let source = current
            .iter()
            .find(|r| r.id == pin.contribution.source && !r.dormant)
            .ok_or(Error::UnsupportedState)?;
        let owner = target_owner(db, &pin.identity, &source.owner)?;
        // Slice S6j8: a kept half that only the account changed holds the
        // account's version (`pin_settlement::KeptContent`).
        let content = settlement
            .as_ref()
            .and_then(|s| s.content.get(&pin.contribution))
            .cloned();
        phi_core::bookmarks::creation::UrlInput::Serialized(
            content
                .as_ref()
                .map_or_else(|| source.content.url.clone(), |c| c.url.clone()),
        )
        .resolve()
        .map_err(|_| Error::UnsupportedState)?;
        let created: TimestampValue = db.query_row(
            "SELECT created_at FROM tab_rows WHERE local_id=?",
            [source.id.as_str()],
            |r| r.get(0),
        )?;
        created
            .0
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::UnsupportedState)?;
        if owner.scope() != scope || !owner_available(db, &owner)? {
            return Err(Error::UnsupportedState);
        }
        let mut seed = cursors
            .iter()
            .find(|c| c.claim.as_ref() == Some(&source.id))
            .and_then(|c| c.seed.clone())
            .or_else(|| source.seed.clone());
        if let Some(old) = seed {
            let mut entity = old.entity().clone();
            let Some(wire::EntityKind::PinTab(p)) = &mut entity.kind else {
                return Err(Error::InvalidData);
            };
            p.pin_uuid = pin.identity.lineage().into();
            p.owner = pin.identity.owner().clone();
            seed = Some(Seed::new(entity.encode()).map_err(|_| Error::UnsupportedState)?);
        }
        touched.insert(owner.clone());
        targets.insert(
            pin.row.clone(),
            Target {
                id: pin.row.clone(),
                owner,
                key: pin.identity.clone(),
                index: i64::MAX,
                rank: None,
                partner: pin.partner.clone(),
                copy: Some(source.id.clone()),
                seed,
                merged: None,
                layout: None,
                restamp: Vec::new(),
                content,
                changed: true,
                placed: false,
                wait: None,
            },
        );
    }
    // Resolve merged links through the final admitted identity map. A missing
    // or one-sided counterpart cannot be repaired by inventing local intent.
    let mut links = Vec::new();
    let mut waits = Vec::new();
    // A group's members take their links from the ordinary planner in
    // `finish_unit`, never from a merged payload here.
    for target in targets
        .values()
        .filter(|t| t.merged.is_some() && !unit_settlement)
    {
        let Some(wire::EntityKind::PinTab(p)) = &target
            .merged
            .as_ref()
            .ok_or(Error::InvalidData)?
            .entity()
            .kind
        else {
            return Err(Error::InvalidData);
        };
        let partner = wire::value(&p.split_partner_uuid).str();
        let id = if partner.is_empty() {
            None
        } else {
            let mut matching = targets.values().filter(|t| {
                t.key.owner() == target.key.owner()
                    && phi_core::pin_identity::local_lineages_equal(t.key.lineage(), partner)
            });
            let Some(peer) = matching.next() else {
                // M5 slice S6j3 (the implementer's design under the
                // coordinator's ruling): a settlement's arrival that stands
                // and names a partner that has no row, no identity and no
                // cursor here (a new Pin of the account, whose copy the page
                // holds) leaves its row unlinked, waiting for that lineage,
                // exactly as the ordinary landing leaves a row whose partner
                // has not landed (`materialization::plan`). The new Pin's
                // copy lands on a later page and completes the wait. Every
                // other missing counterpart is refused as before.
                let lineage = phi_core::pin_identity::local_lineage_key(partner);
                let key = Key::new(lineage.clone(), target.key.owner().clone())
                    .map_err(|_| Error::UnsupportedState)?;
                let conflicts = |k: &Key| phi_core::pin_identity::conflicts(k, &key);
                if !settlement
                    .as_ref()
                    .is_some_and(|s| s.standing.contains(&target.id))
                    || target.copy.is_some()
                    || current_keys.iter().any(|(_, k)| conflicts(k))
                    || cursors.iter().any(|c| conflicts(&c.key))
                {
                    return Err(Error::UnsupportedState);
                }
                waits.push((target.id.clone(), lineage));
                links.push((target.id.clone(), None));
                continue;
            };
            if matching.next().is_some()
                || (peer.key.lineage() != partner
                    && peer.merged.is_none()
                    && !cursors.iter().any(|c| c.claim.as_ref() == Some(&peer.id)))
            {
                return Err(Error::UnsupportedState);
            }
            Some(peer.id.clone())
        };
        links.push((target.id.clone(), id));
    }
    for (id, partner) in links {
        targets.get_mut(&id).ok_or(Error::InvalidData)?.partner = partner;
    }
    for (id, lineage) in waits {
        // The row keeps the arrival's layout (the arrival stands exactly), so
        // that it stays equal to its own copy; the pair's layout is set from
        // its anchor's copy when the partner lands.
        targets.get_mut(&id).ok_or(Error::InvalidData)?.wait = Some(lineage);
    }
    // M5 slice S6j4 (the implementer's correction under the coordinator's
    // ruling): the two halves of a pair whose arrivals stand take the layout
    // that the pair's anchor states (`split_wire::layout_anchor`), as the
    // ordinary landing decides a pair's layout (wider splits, slice 6); an
    // anchor that states no layout decides nothing and each half keeps its
    // arrival's. Before S6j4 each half took its own arrival's layout, so a
    // pair whose halves state different layouts (a half that never had one
    // publishes none) was left with two; a later page that landed the
    // anchor's copy alone then rewrote the other half's layout under the
    // rejoin match that holds it, and the match's completion refused the page
    // (`InvalidData`, a failed round).
    let mut anchored = Vec::new();
    for t in targets.values() {
        let (Some(_), Some(merged), Some(partner)) = (&t.layout, &t.merged, &t.partner) else {
            continue;
        };
        let Some(p) = targets
            .get(partner)
            .filter(|p| p.layout.is_some() && p.merged.is_some())
        else {
            continue;
        };
        let Some(wire::EntityKind::PinTab(own)) = &merged.entity().kind else {
            return Err(Error::InvalidData);
        };
        let Some(anchor) = phi_core::split_wire::layout_anchor(own) else {
            continue;
        };
        let decider = [t, p]
            .into_iter()
            .find(|x| phi_core::pin_identity::local_lineages_equal(x.key.lineage(), &anchor));
        let stated =
            decider
                .and_then(|d| d.merged.as_ref())
                .and_then(|seed| match &seed.entity().kind {
                    Some(wire::EntityKind::PinTab(e)) => e.split_layout.clone(),
                    _ => None,
                });
        if let Some(field) = stated {
            anchored.push((
                t.id.clone(),
                phi_core::split_wire::local_layout(field.str()).map(str::to_owned),
            ));
        }
    }
    for (id, layout) in anchored {
        targets.get_mut(&id).ok_or(Error::InvalidData)?.layout = Some(layout);
    }
    // Wider splits (slice 4; the design is the implementer's): a member of a
    // split of three or four panes stages like a solo, as a case of its own
    // (`data_pin_page_repairs`); only the repair gates close a case over the
    // whole unit (`repairs::load_excluding`), the record's component does not
    // hold the other members. A host decision is applied per case, so the
    // members keep their rows and unit and take their merged identities in
    // place, and a choice that would split the unit is
    // `RepairApplicationBlocked`: a new copy of a member (it would be a solo,
    // the decision has no member-list choice) or a merged partner link on a
    // member. A settlement (slice S5) settles every member's case of a unit
    // in one transaction and completes the unit in `finish_unit`, so it may
    // copy members and lets the ordinary planner write their split.
    if !unit_settlement
        && (decision
            .plan
            .created()
            .iter()
            .any(|pin| member(&pin.contribution.source))
            || targets
                .values()
                .any(|t| t.partner.is_some() && member(&t.id)))
    {
        return Err(Error::UnsupportedState);
    }
    for target in targets.values() {
        if let Some(partner) = &target.partner
            && (target.changed || targets.get(partner).is_some_and(|p| p.changed))
        {
            let other = targets.get(partner).ok_or(Error::UnsupportedState)?;
            if partner == &target.id
                || other.owner != target.owner
                || other.partner.as_ref() != Some(&target.id)
            {
                return Err(Error::UnsupportedState);
            }
        }
    }
    // A unit's share is placed together with the other shares of its unit
    // (`place_unit`), so that no share places a sibling's row by the state
    // before that sibling's own share.
    if unit_settlement {
        return Ok(ApplicationPlan {
            pending,
            targets: targets.into_values().collect(),
            arrivals: arrivals_out,
            scope_guard,
            physical_scope,
            settlement,
            unit: Some(touched),
        });
    }
    place(db, &mut targets, touched)?;
    Ok(ApplicationPlan {
        pending,
        targets: targets.into_values().filter(|t| t.changed).collect(),
        arrivals: arrivals_out,
        scope_guard,
        physical_scope,
        settlement,
        unit: None,
    })
}

/// The places of the Pins of each owner in `touched` after an application:
/// existing missing ranks keep their local order and new Pins append after
/// them; every derived rank is persisted once with stamp 0.
fn place(
    db: &Connection,
    targets: &mut BTreeMap<LocalTabId, Target>,
    touched: BTreeSet<Owner>,
) -> Result<(), Error> {
    for owner in touched {
        if !owner_available(db, &owner)? {
            return Err(Error::UnsupportedState);
        }
        let mut ids: Vec<_> = targets
            .values()
            .filter(|t| t.owner == owner)
            .map(|t| t.id.clone())
            .collect();
        // Existing missing ranks retain their local order; explicit new pins
        // append after them. Every derived rank is persisted once with stamp 0.
        ids.sort_by(|a, b| {
            let a = &targets[a];
            let b = &targets[b];
            match (&a.rank, &b.rank) {
                (Some(a), Some(b)) => a.legal_value().cmp(&b.legal_value()),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => a.index.cmp(&b.index),
            }
            .then_with(|| phi_core::text::source_order(a.key.lineage(), b.key.lineage()))
            .then_with(|| a.id.cmp(&b.id))
        });
        let mut previous = None;
        for (index, id) in ids.into_iter().enumerate() {
            let target = targets.get_mut(&id).ok_or(Error::InvalidData)?;
            if target.rank.is_none() {
                let value = rank::between(previous.as_deref(), None)
                    .map_err(|_| Error::UnsupportedState)?;
                target.rank = Some(StoredRank::new(value, 0).map_err(|_| Error::UnsupportedState)?);
                target.changed = true;
            }
            previous = Some(
                target
                    .rank
                    .as_ref()
                    .and_then(StoredRank::legal_value)
                    .ok_or(Error::UnsupportedState)?
                    .to_owned(),
            );
            let index = i64::try_from(index).map_err(|_| Error::Exhausted)?;
            if target.index != index {
                // Slice S6i: a row that nothing else changes only moves.
                target.placed = !target.changed;
                target.index = index;
                target.changed = true;
            }
        }
    }
    Ok(())
}

/// Places the shares of one unit's settlement together (slice S5): each
/// share was built from the same state and holds every Pin as a target,
/// changed where the share applies something to it. A row changed by one
/// share takes that share's target (a row changed by two is refused), every
/// other row its unchanged target; the places are derived once over that
/// union, and every changed row is written by exactly one share: its own,
/// or the first share for a row that only the placing changed.
pub(in crate::data) fn place_unit(
    db: &Connection,
    plans: &mut [ApplicationPlan],
) -> Result<(), Error> {
    let mut union: BTreeMap<LocalTabId, (usize, Target)> = BTreeMap::new();
    let mut touched = BTreeSet::new();
    for (share, plan) in plans.iter_mut().enumerate() {
        touched.extend(plan.unit.take().ok_or(Error::InvalidData)?);
        for target in std::mem::take(&mut plan.targets) {
            match union.get(&target.id) {
                Some((_, old)) if old.changed && target.changed => {
                    return Err(Error::UnsupportedState);
                }
                Some((_, old)) if old.changed => {}
                _ => {
                    union.insert(target.id.clone(), (share, target));
                }
            }
        }
    }
    let owners: BTreeMap<_, _> = union
        .iter()
        .map(|(id, (share, t))| (id.clone(), t.changed.then_some(*share)))
        .collect();
    let mut targets: BTreeMap<_, _> = union.into_iter().map(|(id, (_, t))| (id, t)).collect();
    place(db, &mut targets, touched)?;
    for (id, target) in targets {
        if !target.changed {
            continue;
        }
        let share = owners.get(&id).copied().flatten().unwrap_or(0);
        plans
            .get_mut(share)
            .ok_or(Error::InvalidData)?
            .targets
            .push(target);
    }
    for plan in plans.iter_mut() {
        plan.unit = Some(BTreeSet::new());
    }
    Ok(())
}

/// The application of a settlement: `pending` is the stored open case and
/// `plan` the Store's plan for it (`pin_settlement`), recorded at `revision`
/// and `sequence` (`at`), the commit that applies it.
pub(in crate::data) fn build_settlement(
    db: &Connection,
    pending: Pending,
    plan: resolution::Plan,
    at: (phi_core::ids::StoreRevision, phi_core::ids::StorageSequence),
    preferred: BTreeMap<resolution::Contribution, phi_core::ids::PinLineage>,
    sides: Sides,
) -> Result<ApplicationPlan, Error> {
    let (revision, sequence) = at;
    let mut stored = pending.clone();
    stored.decision = Some(pin_repairs::RecordedDecision {
        plan,
        expected_revision: None,
        revision,
        sequence,
    });
    build(
        db,
        stored,
        Some(Settle {
            original: pending,
            preferred,
            standing: sides.standing,
            restamp: sides.restamp,
            content: sides.content,
            unit: sides.unit,
        }),
    )
}

/// What a settlement decided about its sources (`data_pin_settlement`).
pub(in crate::data) struct Sides {
    /// The sources whose arrival stands.
    pub standing: BTreeSet<LocalTabId>,
    /// The sources that only this device changed (slice S4).
    pub restamp: BTreeSet<LocalTabId>,
    /// What each kept copy holds (slice S6j8); empty for a group's share.
    pub content: BTreeMap<resolution::Contribution, crate::data::pin_settlement::KeptContent>,
    /// One share of a group's settlement (slice S5), placed with the other
    /// shares by `place_unit` and completed by `finish_unit`.
    pub unit: bool,
}

pub(in crate::data) fn apply_repair(
    db: &Connection,
    plan: &ApplicationPlan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: StoreRevision,
    mut after: impl FnMut(ApplicationStage) -> Result<(), Error>,
) -> Result<(), Error> {
    plan.scope_guard.unchanged(db)?;
    // A unit's settlement applies its members' cases one after another in
    // one transaction, so between them a member's case is open while its
    // arrival is already associated; `finish_unit` loads the gates once the
    // whole unit is applied and recorded instead (slice S5).
    match &plan.unit {
        None => {
            super::super::repairs::load(db, header(db)?.0)?;
        }
        Some(touched) if !touched.is_empty() => return Err(Error::InvalidData),
        Some(_) => {}
    }
    let stored = plan
        .settlement
        .as_ref()
        .map_or(&plan.pending, |s| &s.original);
    if pin_repairs::read(db, plan.pending.record.case())
        .map_err(super::super::repairs::error)?
        .as_ref()
        != Some(stored)
    {
        return Err(Error::RecoveryRequired);
    }
    for (index, t) in plan.targets.iter().filter(|t| t.copy.is_some()).enumerate() {
        let source = t.copy.as_ref().ok_or(Error::InvalidData)?;
        let (owner_kind, owner) = t.owner.canonical_key();
        let (profile, space_kind, space) = match &t.owner {
            Owner::App => (None, None, None),
            Owner::Profile(p) => (Some(p.as_str()), None, None),
            Owner::Space {
                profile,
                space: SpaceRef::Default,
            } => (Some(profile.as_str()), Some(0), None),
            Owner::Space {
                profile,
                space: SpaceRef::Space(s),
            } => (Some(profile.as_str()), Some(1), Some(s.as_str())),
        };
        let statement = db.prepare("SELECT * FROM tab_rows LIMIT 0")?;
        let fields: Vec<String> = statement
            .column_names()
            .into_iter()
            .map(|n| match n {
                "local_id" => ":id".into(),
                "profile_id" => ":profile".into(),
                "space_ref_kind" => ":space_kind".into(),
                "space_id" => ":space".into(),
                "pin_owner_kind" => ":owner_kind".into(),
                "pin_owner_id" => ":owner".into(),
                "pin_lineage" => ":lineage".into(),
                "split_partner" | "split_anchor" | "split_slot" => "NULL".into(),
                "pin_dormant" => "0".into(),
                "revision" => ":revision".into(),
                "pin_projection_seed" => ":seed".into(),
                _ => format!("\"{n}\""),
            })
            .collect();
        let sql = format!(
            "INSERT INTO tab_rows ({}) SELECT {} FROM tab_rows WHERE local_id=:source AND row_kind=3",
            statement
                .column_names()
                .into_iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(","),
            fields.join(",")
        );
        if db.execute(&sql,rusqlite::named_params!{":id":t.id.as_str(),":profile":profile,":space_kind":space_kind,":space":space,":owner_kind":i64::from(owner_kind),":owner":owner,":lineage":t.key.lineage().as_bytes(),":revision":revision.get(),":seed":t.seed.clone().map(PinSeedValue),":source":source.as_str()})?!=1 {return Err(Error::RecoveryRequired);}
        // Slice S6j8: a kept copy whose content is not its source row's (a
        // half of a kept pair that only the account changed holds the
        // account's version, and the kept pair the layout that the
        // settlement decided) takes it here, before its intents are stated
        // below, so that its first publication carries it. A changed title
        // or URL clears the metadata wait as a landed version does.
        if let Some(c) = &t.content {
            db.execute("UPDATE tab_rows SET needs_metadata=CASE WHEN title<>?1 OR url<>?2 THEN 0 ELSE needs_metadata END,title=?1,url=?2 WHERE local_id=?3",params![c.title,c.url,t.id.as_str()])?;
            db.execute(
                "UPDATE tab_rows SET layout=?1 WHERE local_id=?2 AND (CASE WHEN layout IS NULL OR layout IN ('','vertical') THEN '' ELSE layout END)<>(CASE WHEN ?1 IS NULL OR ?1 IN ('','vertical') THEN '' ELSE ?1 END)",
                params![c.layout, t.id.as_str()],
            )?;
        }
        after(ApplicationStage::Row(index))?;
        db.execute("INSERT INTO tab_assets(tab_id,pane,format,bytes,width,height) SELECT ?,pane,format,bytes,width,height FROM tab_assets WHERE tab_id=?",params![t.id.as_str(),source.as_str()])?;
        after(ApplicationStage::Asset(index))?;
    }
    for (index, t) in plan.targets.iter().enumerate() {
        if let Some(seed) = &t.merged {
            let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            let title = wire::value(&pin.title).str();
            let url = wire::value(&pin.url).str();
            let (old_title, old_url): (String, String) = db.query_row(
                "SELECT title,url FROM tab_rows WHERE local_id=?",
                [t.id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let content = wire::value(&pin.title)
                .updated_at_ms
                .max(wire::value(&pin.url).updated_at_ms);
            // The reconciled baseline takes over accepted intent, including
            // local winners still owed to the server. No new edit is stamped.
            db.execute("UPDATE tab_rows SET title=?,url=?,content_intent=NULL,content_stamp=?,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END,needs_metadata=CASE WHEN ? THEN 0 ELSE needs_metadata END WHERE local_id=?",params![title,url,content,old_title!=title || old_url!=url,TimestampValue(LocalTimestamp::from_unix_milliseconds(content)),old_title!=title || old_url!=url,t.id.as_str()])?;
            if let Some(layout) = &t.layout {
                // The default side by side keeps its stored spelling.
                db.execute(
                    "UPDATE tab_rows SET layout=?1 WHERE local_id=?2 AND (CASE WHEN layout IS NULL OR layout IN ('','vertical') THEN '' ELSE layout END)<>(CASE WHEN ?1 IS NULL OR ?1 IN ('','vertical') THEN '' ELSE ?1 END)",
                    params![layout, t.id.as_str()],
                )?;
            }
        }
        if !t.restamp.is_empty() {
            let stamp = stamp.ok_or(Error::InvalidData)?;
            let mut intent = Intents::default();
            for (field, value, arrived) in &t.restamp {
                intent
                    .edit(*field, value.clone(), stamp, arrived.as_ref())
                    .map_err(|_| Error::InvalidData)?;
            }
            db.execute("UPDATE tab_rows SET content_intent=?,content_stamp=?,content_edited_at=? WHERE local_id=?",params![ContentIntentValue(intent),stamp,TimestampValue(date),t.id.as_str()])?;
        }
        if t.copy.is_some() {
            let stamp = stamp.ok_or(Error::InvalidData)?;
            let (title, url): (String, String) = db.query_row(
                "SELECT title,url FROM tab_rows WHERE local_id=?",
                [t.id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let partner = t
                .partner
                .as_ref()
                .map(|id| {
                    plan.targets
                        .iter()
                        .find(|p| &p.id == id)
                        .map(|p| p.key.lineage().to_owned())
                        .ok_or(Error::InvalidData)
                })
                .transpose()?
                .unwrap_or_default();
            let mut intent = Intents::default();
            let carrier = t.seed.as_ref().and_then(|s| {
                if let Some(wire::EntityKind::PinTab(p)) = &s.entity().kind {
                    Some(p)
                } else {
                    None
                }
            });
            for (field, value, saved) in [
                (Field::Title, title, carrier.and_then(|p| p.title.as_ref())),
                (Field::Url, url, carrier.and_then(|p| p.url.as_ref())),
                (
                    Field::SplitPartner,
                    partner,
                    carrier.and_then(|p| p.split_partner_uuid.as_ref()),
                ),
            ] {
                intent
                    .edit(field, value, stamp, saved)
                    .map_err(|_| Error::InvalidData)?;
            }
            // A settlement's copy of a pair states the layout of its row (the
            // layout that the settlement decided, slice S6j8) as an intent:
            // without it its first publication would carry the seed's layout.
            if plan.settlement.is_some() && t.partner.is_some() {
                let layout: Option<String> = db.query_row(
                    "SELECT layout FROM tab_rows WHERE local_id=?",
                    [t.id.as_str()],
                    |r| r.get(0),
                )?;
                intent
                    .edit(
                        Field::SplitLayout,
                        phi_core::split_wire::wire_layout(layout.as_deref()).to_owned(),
                        stamp,
                        carrier.and_then(|p| p.split_layout.as_ref()),
                    )
                    .map_err(|_| Error::InvalidData)?;
            }
            db.execute("UPDATE tab_rows SET content_intent=?,content_stamp=?,content_edited_at=? WHERE local_id=?",params![ContentIntentValue(intent),stamp,TimestampValue(date),t.id.as_str()])?;
        }
        db.execute(
            "UPDATE tab_rows SET split_partner=?,local_index=?,rank=?,revision=? WHERE local_id=?",
            params![
                t.partner.as_ref().map(LocalTabId::as_str),
                t.index,
                t.rank.clone().map(RankValue),
                revision.get(),
                t.id.as_str()
            ],
        )?;
        after(ApplicationStage::Row(index + plan.targets.len()))?;
    }
    for (index, a) in plan.arrivals.iter().enumerate() {
        if let Some(reconciled) = &a.reconciled {
            let arrival = plan
                .pending
                .record
                .component()
                .pins
                .iter()
                .flat_map(|p| &p.arrivals)
                .find(|item| pin_repairs::arrival_key(item) == a.key)
                .ok_or(Error::InvalidData)?;
            let incoming = &plan
                .pending
                .record
                .evidence()
                .iter()
                .find(|e| e.kind == pin_repairs::EvidenceKind::IncomingPayload && e.key == a.key)
                .ok_or(Error::InvalidData)?
                .bytes;
            match &a.origin {
                ArrivalOrigin::Established(p) => {
                    if db.execute("UPDATE entity_cursors SET server_version=?,server_payload=?,reconciled_payload=?,server_provenance=3,reconciled_provenance=3,pending_outbound=NULL,pending_partner_lineage=NULL WHERE kind=4 AND identity=? AND local_claim=? AND server_id=? AND server_version=? AND server_payload=? AND reconciled_payload IS ? AND pending_outbound IS ?",params![arrival.version.get(),incoming,reconciled,arrival.key.encode(),a.row.as_str(),p.server_id.as_str(),p.version.get(),p.server,p.reconciled,p.outbound])?!=1 {return Err(Error::RecoveryRequired);}
                }
                ArrivalOrigin::Unclaimed { birthday } => {
                    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,owner_uuid,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,?,?,?,3,3,1,?,?,0,0,0,0,0,0,0,0,0)",params![arrival.key.encode(),arrival.server_id.as_str(),arrival.version.get(),incoming,reconciled,arrival.key.owner_key().as_bytes(),a.row.as_str()])?;
                    after(ApplicationStage::Cursor(index))?;
                    let tag = phi_core::merge::client_tag_hash(&arrival.key.client_tag());
                    if db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE birthday=? AND tag_hash=? AND server_id=? AND server_version=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![birthday,tag,arrival.server_id.as_str(),arrival.version.get()])? != 1 { return Err(Error::RecoveryRequired); }
                    after(ApplicationStage::Arrival(index))?;
                    continue;
                }
            }
            after(ApplicationStage::Cursor(index))?;
        }
    }
    // Slice S6j3: a standing arrival whose partner has not landed waits for it
    // at its newly associated cursor, as the ordinary landing writes a wait.
    for t in &plan.targets {
        if let Some(lineage) = &t.wait
            && db.execute(
                "UPDATE entity_cursors SET pending_partner_lineage=? WHERE kind=4 AND identity=? AND local_claim=? AND pending_partner_lineage IS NULL",
                params![lineage.as_bytes(), t.key.encode(), t.id.as_str()],
            )? != 1
        {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

/// Records a settlement's completion (status 5) in the transaction that
/// applied it, after the view revision advanced. The written envelope is
/// decoded again, which recomputes every choice and identity from the case's
/// record; a failure rolls the transaction back.
pub(in crate::data) fn finish_settlement(
    db: &Connection,
    plan: &ApplicationPlan,
    stamp: Option<i64>,
    revision: StoreRevision,
    sequence: i64,
) -> Result<(), Error> {
    let bytes = write_settlement(db, plan, stamp, revision, sequence)?;
    pin_repairs::codec::decode_settlement(&bytes).map_err(|_| Error::InvalidData)?;
    validate(db, revision.get())?;
    Ok(())
}

/// Records one member's case of a unit's settlement (slice S5) in the
/// transaction that applied the unit. Its envelope is the one of every
/// settlement; the caller reads the whole group back afterwards, since a
/// member's record is checked together with its siblings.
pub(in crate::data) fn finish_unit_member(
    db: &Connection,
    plan: &ApplicationPlan,
    stamp: Option<i64>,
    revision: StoreRevision,
    sequence: i64,
) -> Result<(), Error> {
    write_settlement(db, plan, stamp, revision, sequence)?;
    validate(db, revision.get())?;
    Ok(())
}

/// Completes the settlement of a split of three or four panes (slice S5; the
/// coordinator's ruling on option 1, the design is the implementer's) after
/// every member's share was applied in the same transaction:
/// - the copies of the members of each split here (a group kept apart) form
///   a new whole unit: the copy of the slot-0 member is the anchor, every
///   copy keeps its source's slot and layout, and each states the new member
///   list and the layout as intents, so their first publication carries this
///   device's unit (without them it would carry the seed's, which is the
///   account's); the copy of a solo here stays a solo;
/// - members whose arrivals stand take exactly the splits the arrivals
///   state, through the ordinary physical planner (`land_membership`), as a
///   page lands a member-list change; a member that the account shows as a
///   solo becomes one;
/// - (slice S6g) a Pin of the account that landed here as an ordinary Pin and
///   that the account's split names (`landed`: its row, identity and the
///   account's version, which is its own) takes that split together with
///   them, through the same planner; it has no share and nothing of it is
///   written but its membership.
#[allow(clippy::too_many_arguments)]
pub(in crate::data) fn finish_unit(
    db: &Connection,
    plans: &[ApplicationPlan],
    slots: &BTreeMap<LocalTabId, Option<(String, u8)>>,
    landed: &BTreeMap<LocalTabId, (Key, Vec<u8>)>,
    standing: bool,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: StoreRevision,
) -> Result<(), Error> {
    let mut units: BTreeMap<&str, Vec<(u8, LocalTabId)>> = BTreeMap::new();
    let mut copied = 0;
    for plan in plans {
        for target in &plan.targets {
            if let Some(source) = &target.copy {
                copied += 1;
                if let Some((anchor, slot)) = slots.get(source).ok_or(Error::InvalidData)? {
                    units
                        .entry(anchor.as_str())
                        .or_default()
                        .push((*slot, target.id.clone()));
                }
            }
        }
    }
    if (copied != 0 && copied != slots.len()) || (!standing && !landed.is_empty()) {
        return Err(Error::InvalidData);
    }
    let mut copies = Vec::new();
    for members in units.values_mut() {
        members.sort();
        if members
            .iter()
            .enumerate()
            .any(|(n, (slot, _))| usize::from(*slot) != n)
        {
            return Err(Error::InvalidData);
        }
        let anchor = members[0].1.clone();
        for (slot, id) in members.iter() {
            if db.execute(
                "UPDATE tab_rows SET split_anchor=?,split_slot=? WHERE local_id=? AND row_kind=3 AND split_partner IS NULL AND split_anchor IS NULL",
                params![anchor.as_str(), i64::from(*slot), id.as_str()],
            )? != 1
            {
                return Err(Error::RecoveryRequired);
            }
            copies.push((*slot, id.clone()));
        }
    }
    if standing {
        let mut arrived = BTreeMap::new();
        for plan in plans {
            for a in plan.arrivals.iter().filter(|a| a.reconciled.is_some()) {
                let arrival = plan
                    .pending
                    .record
                    .component()
                    .pins
                    .iter()
                    .flat_map(|p| &p.arrivals)
                    .find(|item| pin_repairs::arrival_key(item) == a.key)
                    .ok_or(Error::InvalidData)?;
                let incoming = &plan
                    .pending
                    .record
                    .evidence()
                    .iter()
                    .find(|e| {
                        e.kind == pin_repairs::EvidenceKind::IncomingPayload && e.key == a.key
                    })
                    .ok_or(Error::InvalidData)?
                    .bytes;
                arrived.insert(arrival.key.clone(), incoming.clone());
            }
        }
        for (key, payload) in landed.values() {
            arrived.insert(key.clone(), payload.clone());
        }
        if arrived.len() != slots.len() + landed.len() {
            return Err(Error::UnsupportedState);
        }
        let scope = plans
            .first()
            .ok_or(Error::InvalidData)?
            .scope_guard
            .scope
            .actual;
        let wall = date
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        let members: BTreeSet<_> = slots.keys().chain(landed.keys()).cloned().collect();
        super::page::land_membership(db, scope, &arrived, &members, revision.get(), wall)?;
    }
    if !copies.is_empty() {
        let stamp = stamp.ok_or(Error::InvalidData)?;
        let rows = read(db)?;
        for (_, id) in &copies {
            let row = rows
                .iter()
                .find(|r| &r.id == id)
                .ok_or(Error::InvalidData)?;
            let panes = arrivals::unit_lineages(db, row)?;
            let layout: Option<String> = db.query_row(
                "SELECT layout FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| r.get(0),
            )?;
            let carrier = row.seed.as_ref().and_then(|s| match &s.entity().kind {
                Some(wire::EntityKind::PinTab(p)) => Some(p.clone()),
                _ => None,
            });
            let mut intent = row.intent.clone();
            intent
                .edit(
                    Field::SplitPanes,
                    phi_core::split_wire::encode_pane_lineages(&panes),
                    stamp,
                    carrier.as_ref().and_then(|p| p.split_pane_uuids.as_ref()),
                )
                .map_err(|_| Error::InvalidData)?;
            intent
                .edit(
                    Field::SplitLayout,
                    phi_core::split_wire::wire_layout(layout.as_deref()).to_owned(),
                    stamp,
                    carrier.as_ref().and_then(|p| p.split_layout.as_ref()),
                )
                .map_err(|_| Error::InvalidData)?;
            db.execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                params![ContentIntentValue(intent), id.as_str()],
            )?;
        }
    }
    Ok(())
}

fn write_settlement(
    db: &Connection,
    plan: &ApplicationPlan,
    stamp: Option<i64>,
    revision: StoreRevision,
    sequence: i64,
) -> Result<Vec<u8>, Error> {
    plan.scope_guard.unchanged(db)?;
    if plan.settlement.is_none() {
        return Err(Error::InvalidData);
    }
    let record = &plan.pending.record;
    let decision = plan.pending.decision.as_ref().ok_or(Error::InvalidData)?;
    if decision.revision != revision || decision.sequence.get() != sequence {
        return Err(Error::InvalidData);
    }
    let rows = pin_evidence::capture_in_view(
        db,
        record.store(),
        revision,
        &plan
            .targets
            .iter()
            .map(|t| t.id.clone())
            .collect::<Vec<_>>(),
    )
    .map_err(|_| Error::InvalidData)?
    .into_iter()
    .map(|i| i.original)
    .collect();
    let resolved = Resolved {
        operation: decision.plan.operation(),
        expected_revision: None,
        revision,
        sequence: decision.sequence,
        stamp,
        // Slice S6a: a settlement applied while a scope choice is pending
        // finishes in the unchanged actual scope through the accepted
        // physical-repair owner and keeps its fence (settlement envelope v2).
        physical_scope: plan.physical_scope.then(|| plan.scope_guard.scope.clone()),
        arrivals: plan.arrivals.clone(),
        rows,
    };
    let bytes = pin_repairs::codec::encode_settlement(record, &decision.plan, &resolved);
    if db.execute("UPDATE pin_identity_repairs SET status=5,resolution_digest=?,resolution_operation=?,case_record=? WHERE operation_uuid=? AND status=0 AND resolution_digest IS NULL AND resolution_operation IS NULL AND evidence_digest=?",params![Sha256::digest(&bytes).as_slice(),decision.plan.operation().as_bytes().as_slice(),&bytes,record.case().as_bytes().as_slice(),record.digest().as_slice()])?!=1 {return Err(Error::RecoveryRequired);}
    Ok(bytes)
}

pub(in crate::data) fn finish_repair(
    db: &Connection,
    plan: &ApplicationPlan,
    request: &Request,
    stamp: Option<i64>,
    revision: StoreRevision,
    sequence: i64,
) -> Result<(), Error> {
    plan.scope_guard.unchanged(db)?;
    let rows = pin_evidence::capture_in_view(
        db,
        request.store,
        revision,
        &plan
            .targets
            .iter()
            .map(|t| t.id.clone())
            .collect::<Vec<_>>(),
    )
    .map_err(|_| Error::InvalidData)?
    .into_iter()
    .map(|i| i.original)
    .collect();
    let resolved = Resolved {
        operation: request.operation,
        expected_revision: request.expected_revision,
        revision,
        sequence: phi_core::ids::StorageSequence::new(sequence).map_err(|_| Error::InvalidData)?,
        stamp,
        physical_scope: plan.physical_scope.then(|| plan.scope_guard.scope.clone()),
        arrivals: plan.arrivals.clone(),
        rows,
    };
    let decision = plan.pending.decision.as_ref().ok_or(Error::InvalidData)?;
    resolved
        .validate(&plan.pending.record, decision)
        .map_err(|_| Error::InvalidData)?;
    let bytes = resolved.encode(&plan.pending.record, decision);
    let status = if plan.physical_scope { 4 } else { 2 };
    if db.execute("UPDATE pin_identity_repairs SET status=?,resolution_digest=?,resolution_operation=?,case_record=? WHERE operation_uuid=? AND status=1 AND resolution_operation=? AND evidence_digest=?",params![status,Sha256::digest(&bytes).as_slice(),request.operation.as_bytes().as_slice(),bytes,plan.pending.record.case().as_bytes().as_slice(),decision.plan.operation().as_bytes().as_slice(),plan.pending.record.digest().as_slice()])?!=1 {return Err(Error::RecoveryRequired);}
    // Resolved evidence is no longer checked against mutable current sources;
    // all newly visible rows still have to satisfy ordinary pin admission.
    validate(db, revision.get())?;
    Ok(())
}
