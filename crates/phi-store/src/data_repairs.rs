//! Local command gates for fully inspected pending pin evidence. Publication,
//! scope conversion and resolution must integrate their own transaction gates.
use super::*;
use crate::{
    pin_evidence,
    pin_repairs::{self, EvidenceKind},
};
use phi_core::{
    bookmarks::movement::Parent,
    ids::{LocalTabId, generate_local_tab_id},
    pin_identity::{Key, Seed, local_lineage_key, resolution},
};
use std::collections::{BTreeMap, BTreeSet};

/// Joins the rows of every edge to the smallest case that gates either end.
fn close(rows: &mut BTreeMap<String, OperationId>, edges: &[(String, String)]) {
    loop {
        let mut changed = false;
        for (a, b) in edges {
            if let Some(case) = [rows.get(a), rows.get(b)]
                .into_iter()
                .flatten()
                .min()
                .copied()
            {
                for id in [a, b] {
                    if rows.get(id) != Some(&case) {
                        rows.insert(id.clone(), case);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

#[derive(Default)]
pub(super) struct Gates {
    rows: BTreeMap<String, OperationId>,
    /// The rows gated only through the membership of a split of three or
    /// four panes, with the case that closes over them (slice S5b).
    via_unit: BTreeMap<String, OperationId>,
    keys: Vec<(Key, OperationId)>,
    local_owners: BTreeMap<phi_core::pins::Owner, OperationId>,
    scope_cases: BTreeSet<OperationId>,
    pub high_water: i64,
}

pub(super) fn error(error: pin_repairs::Error) -> Error {
    match error {
        pin_repairs::Error::Storage(e) => e.into(),
        pin_repairs::Error::ScopeDependency(error) => *error,
        pin_repairs::Error::UnsupportedState => Error::UnsupportedState,
        _ => Error::InvalidData,
    }
}

pub(super) fn load(db: &Connection, revision: i64) -> Result<Gates, Error> {
    load_except(db, revision, None)
}
pub(super) fn load_except(
    db: &Connection,
    revision: i64,
    exclude: Option<OperationId>,
) -> Result<Gates, Error> {
    load_excluding(db, revision, &exclude.into_iter().collect())
}
pub(super) fn load_excluding(
    db: &Connection,
    revision: i64,
    exclude: &BTreeSet<OperationId>,
) -> Result<Gates, Error> {
    let all = pin_repairs::pending_in_view(db).map_err(error)?;
    let mut gates = Gates::default();
    if let Some(scope) = scope_conversion::repair::active(db)? {
        gates.scope_cases.insert(scope.case);
        if let Some(decision) = &scope.decision {
            for pin in decision.plan.created() {
                gates.row(&pin.row, scope.case);
                gates
                    .local_owners
                    .insert(pin.identity.owner.clone(), scope.case);
                if let Some(key) =
                    pins::repair_key(db, pin.identity.lineage.as_str(), &pin.identity.owner)?
                {
                    gates.keys.push((key, scope.case));
                }
            }
        }
        for row in &scope.rows {
            gates.row(&row.row.id, scope.case);
            gates.local_owners.insert(row.row.owner.clone(), scope.case);
            if let Some(key) = pins::repair_key(
                db,
                &local_lineage_key(row.row.lineage.as_str()),
                &row.row.owner,
            )? {
                gates.keys.push((key, scope.case));
            }
        }
        for candidate in &scope.staging.candidates {
            gates
                .local_owners
                .insert(candidate.owner.clone(), scope.case);
            if let Some(key) = pins::repair_key(
                db,
                &local_lineage_key(candidate.lineage.as_str()),
                &candidate.owner,
            )? {
                gates.keys.push((key, scope.case));
            }
        }
    }
    for pending in &all {
        if pending.superseded.is_some() || pending.ended.is_some() {
            gates.high_water = gates.high_water.max(
                pin_repairs::record_high_water(&pending.record).map_err(|_| Error::InvalidData)?,
            );
        }
        if let Some(resolved) = &pending.resolved {
            gates.high_water = gates.high_water.max(
                resolved
                    .high_water(&pending.record)
                    .map_err(|_| Error::InvalidData)?,
            );
        }
    }
    let records: Vec<_> = all
        .into_iter()
        .filter(|r| r.is_pending() && !exclude.contains(&r.record.case()))
        .collect();
    if records.is_empty() {
        return Ok(gates);
    }
    let generation: Option<i64> = db
        .query_row(
            "SELECT scope_generation FROM data_settings WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let identities: BTreeMap<_, _> = pins::repair_identities(db)?.into_iter().collect();
    let source_ids: BTreeSet<_> = records
        .iter()
        .flat_map(|r| r.record.component().sources.iter().map(|s| s.row.clone()))
        .collect();
    let current = pin_evidence::capture_in_view(
        db,
        records[0].record.store(),
        StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        &source_ids.into_iter().collect::<Vec<_>>(),
    )
    .map_err(|_| Error::InvalidData)?;
    let current: BTreeMap<_, _> = current.into_iter().map(|i| (i.row, i.original)).collect();
    for pending in records {
        if let Some(decision) = &pending.decision {
            for pin in decision.plan.created() {
                gates.row(&pin.row, pending.record.case());
                gates
                    .keys
                    .push((pin.identity.clone(), pending.record.case()));
            }
        }
        let record = pending.record;
        let component = record.component();
        // Opaque external references and request/page context cannot yet
        // prove a closed dependency footprint. Preserve them but refuse a writer.
        if generation != Some(record.context().generation.get())
            || resolution::unresolved(component)
            || record.evidence().iter().any(|e| {
                !matches!(
                    e.kind,
                    EvidenceKind::IncomingPayload
                        | EvidenceKind::IncomingEnvelope
                        | EvidenceKind::Cursor
                )
            })
        {
            return Err(Error::UnsupportedState);
        }
        for evidence in record
            .evidence()
            .iter()
            .filter(|e| e.kind == EvidenceKind::Cursor)
        {
            if !pin_repairs::cursor::recognized(&evidence.bytes) {
                return Err(Error::UnsupportedState);
            }
            if !pin_repairs::cursor::current_matches(db, &record, evidence).map_err(error)? {
                return Err(Error::InvalidData);
            }
            gates.high_water = gates.high_water.max(
                pin_repairs::cursor::decode_bound(&record, evidence)
                    .map_err(|_| Error::InvalidData)?
                    .high_water,
            );
        }
        let case = record.case();
        for source in &component.sources {
            // Slice S6i: a held row may have moved (its local place and
            // revision); every other cell must still be the recorded one.
            if current
                .get(&source.row)
                .is_none_or(|now| !pin_evidence::same_but_place(now, &source.original))
                || identities.get(&source.row) != Some(&source.identity)
            {
                return Err(Error::InvalidData);
            }
            gates.row(&source.row, case);
            gates.keys.push((source.identity.clone(), case));
        }
        for binding in &component.bindings {
            for source in &binding.sources {
                gates.row(source, case);
            }
        }
        for pin in &component.pins {
            let a = &pin.allocation;
            gates.row(&a.row, case);
            gates.row(&a.source_row, case);
            for key in [&a.base, &a.target, &a.source_identity] {
                gates.keys.push((key.clone(), case));
            }
            for member in &a.members {
                gates.row(&member.row, case);
                gates.row(&member.source_row, case);
                for key in [&member.base, &member.source_identity] {
                    gates.keys.push((key.clone(), case));
                }
            }
            for arrival in &pin.arrivals {
                gates.keys.push((arrival.key.clone(), case));
            }
        }
        for evidence in record.evidence() {
            if evidence.kind == EvidenceKind::IncomingPayload {
                let seed = Seed::new(evidence.bytes.clone()).map_err(|_| Error::InvalidData)?;
                phi_core::projection::validate_known_scalars(seed.entity())
                    .map_err(|_| Error::UnsupportedState)?;
                if let Some(high) = phi_core::projection::logical_max(seed.entity()) {
                    gates.high_water = gates.high_water.max(high);
                }
            }
        }
    }
    for (row, key) in identities {
        if let Some(case) = gates.key(&key) {
            gates.row(&row, case);
        }
    }
    // Include both inbound and outbound live edges, even when only one side is
    // present in retained evidence. Never let a partner edit bypass a case.
    // Membership in a split of three or four panes joins its members to the
    // anchor exactly as a partner link joins a pair.
    let partners = db
        .prepare("SELECT local_id,split_partner FROM tab_rows WHERE split_partner IS NOT NULL")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let edges = db
        .prepare("SELECT local_id,split_partner FROM tab_rows WHERE split_partner IS NOT NULL UNION ALL SELECT local_id,split_anchor FROM tab_rows WHERE split_anchor IS NOT NULL AND split_anchor<>local_id")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    // M5 slice S5b: the rows that the closure reaches only through the
    // membership of a split of three or four panes are remembered, so page
    // staging can tell a member that its siblings' cases close over from a
    // row that a case itself names (`Gates::footprint_beyond_units`). The
    // closure is the same fixpoint as before (partners first, then all).
    close(&mut gates.rows, &partners);
    let before_units = gates.rows.clone();
    close(&mut gates.rows, &edges);
    gates.via_unit = gates
        .rows
        .iter()
        .filter(|(row, _)| !before_units.contains_key(*row))
        .map(|(row, case)| (row.clone(), *case))
        .collect();
    Ok(gates)
}

impl Gates {
    pub(super) fn local_profile_owner(&self, local: &str) -> Option<OperationId> {
        self.local_owners
            .iter()
            .filter(|(owner, _)| match owner {
                phi_core::pins::Owner::Profile(p)
                | phi_core::pins::Owner::Space { profile: p, .. } => p.as_str() == local,
                phi_core::pins::Owner::App => false,
            })
            .map(|(_, case)| *case)
            .min()
    }
    pub(super) fn local_space_owner(&self, local: &str) -> Option<OperationId> {
        self.local_owners.iter().filter(|(owner, _)| matches!(owner, phi_core::pins::Owner::Space {space: SpaceRef::Space(s), ..} if s.as_str() == local))
            .map(|(_, case)| *case).min()
    }
    /// Cases planned from this page's coherent view reserve the complete
    /// physical component before insertion at the outer transaction boundary.
    pub(super) fn reserve_staged(&mut self, records: &[pin_repairs::Record]) {
        for record in records {
            let case = record.case();
            for source in &record.component().sources {
                self.row(&source.row, case);
                self.keys.push((source.identity.clone(), case));
            }
            for pin in &record.component().pins {
                let a = &pin.allocation;
                self.row(&a.row, case);
                self.row(&a.source_row, case);
                for key in [&a.base, &a.target, &a.source_identity] {
                    self.keys.push((key.clone(), case));
                }
                for member in &a.members {
                    self.row(&member.row, case);
                    self.row(&member.source_row, case);
                    self.keys.push((member.base.clone(), case));
                    self.keys.push((member.source_identity.clone(), case));
                }
                for arrival in &pin.arrivals {
                    self.keys.push((arrival.key.clone(), case));
                }
            }
        }
    }
    pub(super) fn reserve_pending(&mut self, pending: &pin_repairs::Pending) {
        self.reserve_staged(std::slice::from_ref(&pending.record));
        if let Some(decision) = &pending.decision {
            for pin in decision.plan.created() {
                self.row(&pin.row, pending.record.case());
                self.keys
                    .push((pin.identity.clone(), pending.record.case()));
            }
        }
    }
    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.rows.keys().any(|r| other.rows.contains_key(r))
            || self.keys.iter().any(|(key, _)| other.key(key).is_some())
    }
    pub(super) fn profile_owner(&self, global: &str) -> Option<OperationId> {
        self.keys
            .iter()
            .filter(|(key, _)| matches!(key.owner(),wire::PinOwner::Profile(id) if id==global))
            .map(|(_, case)| *case)
            .min()
    }
    pub(super) fn space_owner(&self, global: &str) -> Option<OperationId> {
        self.keys
            .iter()
            .filter(|(key, _)| matches!(key.owner(),wire::PinOwner::Space(id) if id==global))
            .map(|(_, case)| *case)
            .min()
    }
    pub(super) fn footprint(&self, rows: &[LocalTabId], keys: &[Key]) -> Option<OperationId> {
        self.selected(rows)
            .into_iter()
            .chain(keys.iter().filter_map(|k| self.key(k)))
            .min()
    }
    /// [`Self::footprint`] without the rows that only a split's membership
    /// gates (slice S5b), and the cases that gate those rows of `rows`.
    pub(super) fn footprint_beyond_units(
        &self,
        rows: &[LocalTabId],
        keys: &[Key],
    ) -> (Option<OperationId>, BTreeSet<OperationId>) {
        let direct = rows
            .iter()
            .filter(|id| !self.via_unit.contains_key(id.as_str()))
            .filter_map(|id| self.rows.get(id.as_str()).copied())
            .chain(keys.iter().filter_map(|k| self.key(k)))
            .min();
        let closing = rows
            .iter()
            .filter_map(|id| self.via_unit.get(id.as_str()).copied())
            .collect();
        (direct, closing)
    }
    fn row(&mut self, row: &LocalTabId, case: OperationId) {
        self.rows
            .entry(row.as_str().into())
            .and_modify(|old| *old = (*old).min(case))
            .or_insert(case);
    }
    /// The pending repair case that protects one row, if any.
    pub fn protecting(&self, id: &str) -> Option<OperationId> {
        self.rows.get(id).copied()
    }
    fn selected<'a>(&self, rows: impl IntoIterator<Item = &'a LocalTabId>) -> Option<OperationId> {
        rows.into_iter()
            .filter_map(|id| self.rows.get(id.as_str()))
            .min()
            .copied()
    }
    fn key(&self, key: &Key) -> Option<OperationId> {
        self.keys
            .iter()
            .filter(|(reserved, _)| resolution::conflicts(reserved, key))
            .map(|(_, case)| *case)
            .min()
    }
    /// Explicit access to a protected row is rejected even when the ordinary
    /// planner would produce a no-op. This also reserves future physical IDs.
    pub fn command(&self, request: &Request) -> Option<OperationId> {
        let mut rows = Vec::new();
        let mut destination = None;
        match &request.command {
            Command::ChangePinScope(_) | Command::ApplyPinScope(_) | Command::CancelPinScope(_) => {
                return self
                    .rows
                    .values()
                    .copied()
                    .chain(self.keys.iter().map(|(_, case)| *case))
                    .filter(|case| !self.scope_cases.contains(case))
                    .min();
            }
            Command::CreateSpace(_) | Command::InitializeAccount(_) => {
                rows.push(generate_local_tab_id(request.store, request.operation, 0))
            }
            Command::EditPin(c) => rows.push(c.id.clone()),
            Command::DeletePin(c) => rows.push(c.id.clone()),
            Command::SetPinSplit(c) => {
                rows.push(c.id.clone());
                rows.extend(c.partner.clone());
                rows.extend(c.panes.iter().cloned());
            }
            Command::TransferPin(c) => {
                rows.push(c.transfer.id.clone());
                rows.extend(c.transfer.partner_hint.clone());
            }
            Command::RenameBookmark(c) => rows.push(c.id.clone()),
            Command::EditBookmark(c) => rows.push(c.id.clone()),
            Command::DeleteBookmarks(c) => rows.extend_from_slice(c.selection.items()),
            Command::MoveBookmarks(c) => {
                rows.extend_from_slice(c.selection.items());
                destination = Some(&c.destination.parent);
            }
            Command::MoveBookmarkSelection(c) => {
                rows.extend_from_slice(&c.selection);
                destination = Some(&c.destination.parent);
            }
            Command::CreateFolder(c) => {
                rows.push(generate_local_tab_id(request.store, request.operation, 0));
                destination = Some(&c.destination.parent);
            }
            Command::CreateBookmark(c) => {
                rows.push(generate_local_tab_id(request.store, request.operation, 0));
                destination = Some(&c.destination.parent);
            }
            Command::CreateFolderWithBookmarks(c) => {
                rows.extend((0..=c.bookmarks.len() as u64).map(|ordinal| {
                    generate_local_tab_id(request.store, request.operation, ordinal)
                }));
                destination = Some(&c.folder.destination.parent);
            }
            Command::ConvertBookmarksToPins(c) => {
                rows.extend(c.bookmarks.iter().map(|b| b.id.clone()));
                rows.extend((0..c.pin_count() as u64).map(|ordinal| {
                    generate_local_tab_id(request.store, request.operation, ordinal)
                }));
            }
            Command::CloneBookmarks(c) => {
                rows.extend(c.rows.iter().map(|r| r.id.clone()));
                rows.extend((0..c.rows.len() as u64).map(|ordinal| {
                    generate_local_tab_id(request.store, request.operation, ordinal)
                }));
                destination = Some(&c.destination.parent);
            }
            Command::ImportBookmarks(c) => {
                rows.extend((0..c.rows.len() as u64).map(|ordinal| {
                    generate_local_tab_id(request.store, request.operation, ordinal)
                }));
                destination = Some(&c.destination.parent);
            }
            Command::ConvertPinToBookmark(c) => {
                rows.push(c.pin.clone());
                rows.push(generate_local_tab_id(request.store, request.operation, 0));
                destination = Some(&c.destination.parent);
            }
            Command::CreatePins(c) => rows.extend(
                (0..c.entries.len())
                    .map(|i| generate_local_tab_id(request.store, request.operation, i as u64)),
            ),
            Command::ImportPins(c) => rows.extend(c.planned(request.store, request.operation)),
            Command::EditRules(_)
            | Command::SetSpacePresentation(_)
            | Command::EditSpaceOpacity(_)
            | Command::SetSpaceTheme(_)
            | Command::ReorderSpaces(_)
            | Command::RebindSpace(_)
            | Command::EditSpace(_)
            | Command::EditSetting { .. }
            | Command::SetDefaultSpace(_)
            | Command::RecordPinRepairDecision(_) => {}
            Command::ApplyPinRepair(_) => {}
        }
        if let Some(Parent::Explicit(id)) = destination {
            rows.push(id.clone());
        }
        self.selected(&rows)
    }
    /// Check the complete write footprint, including reranking, copied partners
    /// and surviving inbound links, before reserving a clock or starting writes.
    pub fn mutation(
        &self,
        db: &Connection,
        mutation: &Mutation,
    ) -> Result<Option<OperationId>, Error> {
        if self.rows.is_empty() && self.keys.is_empty() && self.local_owners.is_empty() {
            return Ok(None);
        }
        let mut rows = Vec::new();
        let mut keys = Vec::new();
        match mutation {
            Mutation::ChangePinScope(_) | Mutation::ApplyPinScope(_) => {}
            Mutation::CreateSpace(p) => rows.push(p.root.clone()),
            Mutation::InitializeAccount(p) => rows.push(p.root.clone()),
            Mutation::RebindSpace(p) => {
                return super::space_binding::repair_case(db, &p.local, self);
            }
            Mutation::SetPinSplit(p) => rows.extend(p.repair_rows()),
            Mutation::TransferPin(p) => {
                rows.extend(p.repair_rows());
                keys.extend(p.repair_claims(db)?);
            }
            Mutation::DeletePin(p) => {
                rows.extend_from_slice(&p.removed);
                rows.extend(p.placements.iter().map(|p| p.id.clone()));
                rows.extend(p.relinks.iter().map(|r| r.id.clone()));
            }
            Mutation::CreatePins(p) => {
                rows.extend(p.placements.iter().map(|p| p.id.clone()));
                for pin in &p.created {
                    rows.push(pin.id.clone());
                    if let Some(key) =
                        pins::repair_key(db, &local_lineage_key(pin.lineage.as_str()), &pin.owner)?
                    {
                        keys.push(key);
                    }
                }
            }
            Mutation::EditPin(p) => rows.extend(p.repair_rows()),
            Mutation::Rename { id, .. } | Mutation::EditBookmark { id, .. } => {
                rows.push(LocalTabId::new(id.clone()).map_err(|_| Error::InvalidData)?);
            }
            Mutation::Move(p) => rows.extend(p.iter().map(|p| p.id.clone())),
            Mutation::MoveSelection(p) => rows.extend(p.changes.iter().map(|p| p.id.clone())),
            Mutation::Delete(p) => {
                rows.extend_from_slice(&p.deleted);
                rows.extend(p.reindexed.iter().map(|(id, _)| id.clone()));
                for id in &p.deleted {
                    let inbound = db
                        .prepare(
                            "SELECT local_id FROM tab_rows WHERE split_partner=? AND row_kind<>3",
                        )?
                        .query_map([id.as_str()], |r| r.get::<_, String>(0))?
                        .collect::<Result<Vec<_>, _>>()?;
                    for id in inbound {
                        rows.push(LocalTabId::new(id).map_err(|_| Error::InvalidData)?);
                    }
                }
            }
            Mutation::CreateFolder(p) => {
                rows.push(p.id.clone());
                rows.extend(p.neighbors.iter().map(|p| p.id.clone()));
            }
            Mutation::CreateBookmark(p) => {
                rows.push(p.node.id.clone());
                rows.extend(p.node.neighbors.iter().map(|p| p.id.clone()));
            }
            Mutation::Clone(p) => {
                for step in &p.steps {
                    let node = match step {
                        phi_core::bookmarks::cloning::CloneStep::Folder(plan) => plan,
                        phi_core::bookmarks::cloning::CloneStep::Bookmark(plan) => &plan.node,
                    };
                    rows.push(node.id.clone());
                    rows.extend(node.neighbors.iter().map(|p| p.id.clone()));
                }
            }
            Mutation::Import(p) => {
                for step in &p.steps {
                    let node = step.node();
                    rows.push(node.id.clone());
                    rows.extend(node.neighbors.iter().map(|p| p.id.clone()));
                }
            }
            Mutation::ImportPins(p) => {
                // Each owner's copies as its `CreatePins` mutation is checked.
                let mut first = None;
                for create in &p.creates {
                    if let Some(case) = self.mutation(db, create)? {
                        first = Some(first.map_or(case, |f: OperationId| f.min(case)));
                    }
                }
                return Ok(first);
            }
            Mutation::Conversion(p) => {
                // Each half as its single command's mutation is checked.
                let create = self.mutation(db, &p.create)?;
                let delete = self.mutation(db, &p.delete)?;
                return Ok(create.into_iter().chain(delete).min());
            }
            Mutation::CreateFolderWithBookmarks(p) => {
                rows.push(p.folder.id.clone());
                rows.extend(p.folder.neighbors.iter().map(|p| p.id.clone()));
                rows.extend(p.bookmarks.iter().map(|b| b.node.id.clone()));
            }
            Mutation::EditRules(_)
            | Mutation::SetSpacePresentation(_)
            | Mutation::EditSpaceOpacity(_)
            | Mutation::SetSpaceTheme(_)
            | Mutation::ReorderSpaces(_)
            | Mutation::EditSpace(_)
            | Mutation::EditSetting(_)
            | Mutation::SetDefaultSpace(_)
            | Mutation::RecordPinRepairDecision(_)
            | Mutation::RecordPinScopeRepairDecision(_) => {}
            Mutation::ApplyPinRepair(_) => {}
        }
        Ok(self
            .selected(&rows)
            .into_iter()
            .chain(keys.iter().filter_map(|k| self.key(k)))
            .min())
    }
}

pub(super) struct DecisionPlan {
    pub record: pin_repairs::Record,
    plan: resolution::Plan,
}
pub(super) fn plan_decision(
    db: &Connection,
    request: &Request,
    decision: &resolution::Decision,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let Some(pending) = pin_repairs::read(db, decision.case).map_err(error)? else {
        return Ok(Err(Rejection::NotFound));
    };
    if let Some(link) = &pending.superseded {
        return Ok(Err(Rejection::PinIdentityRepairRequired(link.successor)));
    }
    if pending.resolved.is_some() {
        return Ok(Err(Rejection::RepairAlreadyResolved));
    }
    if pending.decision.is_some() {
        return Ok(Err(Rejection::RepairDecisionAlreadyRecorded));
    }
    let gates = load(db, header(db)?.0)?;
    let mut rows = db
        .prepare("SELECT local_id FROM tab_rows")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|s| LocalTabId::new(s).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    for row in gates.rows.keys() {
        rows.push(LocalTabId::new(row.clone()).map_err(|_| Error::InvalidData)?);
    }
    let mut keys = pins::repair_reserved_keys(db)?;
    rows.extend(pins::choice_reservations::capture(db)?.rows().cloned());
    keys.extend(gates.keys.into_iter().map(|(key, _)| key));
    let record = pending.record;
    let planned = resolution::plan(
        request.store,
        request.operation,
        resolution::Case {
            id: record.case(),
            evidence_digest: record.digest(),
            component: record.component(),
        },
        decision,
        &rows,
        &keys,
    );
    match planned {
        Ok(plan) => Ok(Ok(Some(Planned {
            mutation: Mutation::RecordPinRepairDecision(Box::new(DecisionPlan { record, plan })),
            overwritten: None,
        }))),
        Err(resolution::Error::StaleEvidence) => Ok(Err(Rejection::StaleRepairEvidence)),
        Err(_) => Ok(Err(Rejection::InvalidRepairDecision)),
    }
}
pub(super) fn apply_decision(
    db: &rusqlite::Transaction<'_>,
    plan: &DecisionPlan,
    expected_revision: Option<StoreRevision>,
    revision: StoreRevision,
    sequence: i64,
) -> Result<(), Error> {
    let pending = pin_repairs::read(db, plan.record.case())
        .map_err(error)?
        .ok_or(Error::InvalidData)?;
    if pending.record != plan.record || pending.decision.is_some() {
        return Err(Error::RecoveryRequired);
    }
    let decision = pin_repairs::RecordedDecision {
        plan: plan.plan.clone(),
        expected_revision,
        revision,
        sequence: phi_core::ids::StorageSequence::new(sequence).map_err(|_| Error::InvalidData)?,
    };
    let bytes = decision.encode(&plan.record);
    if db.execute("UPDATE pin_identity_repairs SET status=1,resolution_digest=?,resolution_operation=?,case_record=? WHERE operation_uuid=? AND status=0 AND evidence_digest=?",params![Sha256::digest(&bytes).as_slice(),decision.plan.operation().as_bytes().as_slice(),bytes,plan.record.case().as_bytes().as_slice(),plan.record.digest().as_slice()])?!=1 {return Err(Error::RecoveryRequired);}
    Ok(())
}
