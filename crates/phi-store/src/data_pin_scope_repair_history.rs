//! Validated historical evidence reserves identity without permanently blocking scope.
//! References bind exact retained records; none of their rows or claims are adopted.
use super::*;
use crate::pin_repairs::{self, Pending};
use phi_core::pin_identity::{ConflictIndex, Key};

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct Snapshot {
    pub entries: Vec<Entry>,
    pub deletions: Vec<pins::local_deletion::Reservation>,
    pub retired: Vec<pins::retired_history::Reference>,
    pub choices: Vec<repair::choice_history::Reservation>,
    pub locals: Vec<history::LocalReservation>,
}
#[derive(Clone, Eq, PartialEq)]
pub(super) struct Entry {
    pub case: OperationId,
    pub digest: [u8; 32],
    pub revision: StoreRevision,
    pub sequence: i64,
    pub rows: Vec<LocalTabId>,
    pub keys: Vec<Key>,
}

fn entry(p: &Pending) -> Result<Entry, Error> {
    let (raw, revision, sequence) = if let Some(done) = &p.resolved {
        let decision = p.decision.as_ref().ok_or(Error::InvalidData)?;
        (
            if p.settled {
                crate::pin_repairs::codec::encode_settlement(&p.record, &decision.plan, done)
            } else {
                done.encode(&p.record, decision)
            },
            done.revision,
            done.sequence.get(),
        )
    } else if let Some(link) = &p.superseded {
        (
            link.encode(&p.record, p.decision.as_ref()),
            link.revision,
            link.sequence.get(),
        )
    } else if let Some(end) = &p.ended {
        (
            crate::pin_repairs::codec::encode_ended(&p.record, p.decision.as_ref(), end),
            end.revision,
            end.sequence.get(),
        )
    } else {
        return Err(blocked());
    };
    let mut rows = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for source in &p.record.component().sources {
        rows.insert(source.row.clone());
        keys.insert(source.identity.clone());
    }
    for pin in &p.record.component().pins {
        let a = &pin.allocation;
        rows.extend([a.row.clone(), a.source_row.clone()]);
        keys.extend([a.base.clone(), a.target.clone(), a.source_identity.clone()]);
        for m in &a.members {
            rows.extend([m.row.clone(), m.source_row.clone()]);
            keys.extend([m.base.clone(), m.source_identity.clone()]);
        }
        keys.extend(pin.arrivals.iter().map(|a| a.key.clone()));
    }
    if let Some(decision) = &p.decision {
        for pin in decision.plan.created() {
            rows.insert(pin.row.clone());
            keys.insert(pin.identity.clone());
        }
    }
    if let Some(done) = &p.resolved {
        for raw in &done.rows {
            rows.insert(
                LocalTabId::new(
                    pin_evidence::decode_original(raw)
                        .map_err(invalid)?
                        .row()
                        .into(),
                )
                .map_err(invalid)?,
            );
        }
    }
    Ok(Entry {
        case: p.record.case(),
        digest: Sha256::digest(raw).into(),
        revision,
        sequence,
        rows: rows.into_iter().collect(),
        keys: keys.into_iter().collect(),
    })
}

/// Read one bounded case at a time. The optional cutoff reconstructs the complete
/// historical set at the Apply transaction, excluding subsequently created cases.
pub(super) fn capture(
    db: &Connection,
    excluded_decision: Option<OperationId>,
    cutoff: Option<(StoreRevision, i64)>,
) -> Result<Snapshot, Error> {
    let mut snapshot = capture_base(db, cutoff)?;
    snapshot.choices = repair::choice_history::capture(db, excluded_decision, cutoff)?;
    snapshot.bytes()?;
    Ok(snapshot)
}
pub(super) fn capture_base(
    db: &Connection,
    cutoff: Option<(StoreRevision, i64)>,
) -> Result<Snapshot, Error> {
    pins::retired_history::preflight(db)?;
    // Kinds 25/26 introduce no additional identity: their canonical owners must
    // prove every captured/finalized key belongs to an exact kind-24 decision.
    pins::publication::tombstones::validate_local_history(db)?;
    let mut q = db.prepare("SELECT operation_uuid,length(case_record) FROM pin_identity_repairs WHERE (?1 IS NULL OR created_sequence<?1) ORDER BY operation_uuid")?;
    let mut rows = q.query([cutoff.map(|(_, sequence)| sequence)])?;
    let mut snapshot = Snapshot::default();
    let mut remaining = wire::MAX_MESSAGE_BYTES - 8;
    while let Some(row) = rows.next()? {
        let len: i64 = row.get(1)?;
        if len < 0 || len > wire::MAX_MESSAGE_BYTES as i64 {
            return Err(blocked());
        }
        let id: Vec<u8> = row.get(0)?;
        let id = OperationId::from_bytes(id.try_into().map_err(invalid)?);
        let pending = pin_repairs::read(db, id)
            .map_err(repairs::error)?
            .ok_or(Error::InvalidData)?;
        let value = entry(&pending)?;
        budget::spend(&mut remaining, value.bytes()?)?;
        snapshot.entries.push(value);
    }
    snapshot.deletions = pins::local_deletion::reservations(db, cutoff.map(|(view, _)| view))?;
    snapshot.retired = pins::retired_history::capture(db, cutoff.map(|(view, _)| view))?;
    snapshot.locals = history::runtime_catalog(db, cutoff.map(|(view, _)| view))?.1;
    snapshot.bytes()?;
    Ok(snapshot)
}
impl Entry {
    fn bytes(&self) -> Result<usize, Error> {
        let mut remaining = wire::MAX_MESSAGE_BYTES;
        budget::spend(&mut remaining, 16 + 32 + 8 + 8 + 8 + 8)?;
        for row in &self.rows {
            budget::spend(&mut remaining, 8 + row.as_str().len())?;
        }
        for key in &self.keys {
            budget::spend(&mut remaining, 8 + key.encode().len())?;
        }
        Ok(wire::MAX_MESSAGE_BYTES - remaining)
    }
}
impl Snapshot {
    pub fn rows(&self) -> impl Iterator<Item = &LocalTabId> {
        self.entries
            .iter()
            .flat_map(|e| &e.rows)
            .chain(self.deletions.iter().map(|d| &d.local))
            .chain(self.locals.iter().map(|r| &r.row))
            .chain(
                self.choices
                    .iter()
                    .flat_map(|c| c.pins.iter().map(|p| &p.row)),
            )
    }
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.entries
            .iter()
            .flat_map(|e| &e.keys)
            .chain(self.deletions.iter().map(|d| &d.identity))
            .chain(self.retired.iter().map(|r| &r.key))
            .chain(
                self.choices
                    .iter()
                    .flat_map(|c| c.pins.iter().filter_map(|p| p.key.as_ref())),
            )
    }
    /// Current bindings can reveal aliases of an originally unmapped chosen
    /// identity. This is a reservation projection, never an association proof.
    pub fn projected_keys(&self, plan: &Plan) -> Result<BTreeSet<Key>, Error> {
        let mut result = BTreeSet::new();
        let mut remaining = wire::MAX_MESSAGE_BYTES;
        for key in self.keys() {
            if !result.contains(key) {
                budget::spend(&mut remaining, 8 + key.encode().len())?;
                result.insert(key.clone());
            }
        }
        let bindings: BTreeMap<_, _> = plan.runtime.bindings.iter().map(|(o, w)| (o, w)).collect();
        for (local_owner, local_lineage) in self.local_identities() {
            let Some(Some(owner)) = bindings.get(local_owner) else {
                continue;
            };
            let lineage = phi_core::pin_identity::local_lineage_key(local_lineage.as_str());
            let owner_len = match owner {
                wire::PinOwner::App => 0,
                wire::PinOwner::Profile(v) | wire::PinOwner::Space(v) => 4 + v.len(),
            };
            // Check before cloning a possibly large current owner name.
            let size = 14usize
                .checked_add(lineage.len())
                .and_then(|v| v.checked_add(owner_len))
                .ok_or_else(blocked)?;
            if size > wire::MAX_MESSAGE_BYTES {
                return Err(blocked());
            }
            let key = Key::new(lineage, owner.clone()).map_err(invalid)?;
            if !result.contains(&key) {
                budget::spend(&mut remaining, size)?;
                result.insert(key);
            }
        }
        Ok(result)
    }
    fn local_identities(&self) -> impl Iterator<Item = (&Owner, &PinLineage)> {
        self.choices
            .iter()
            .flat_map(|c| {
                c.pins
                    .iter()
                    .map(|p| (&p.identity.owner, &p.identity.lineage))
            })
            .chain(self.locals.iter().map(|p| (&p.owner, &p.lineage)))
    }
    fn local_keys(&self) -> BTreeSet<(u8, String, String)> {
        self.local_identities()
            .map(|(owner, lineage)| {
                scope::repair::LocalIdentity {
                    owner: owner.clone(),
                    lineage: lineage.clone(),
                }
                .canonical_key()
            })
            .collect()
    }
    /// Historical identity conflicts join the same complete candidate/split
    /// closure as ordinary local ambiguity; history never becomes a new source.
    pub fn affected(
        &self,
        plan: &Plan,
        proposals: &[scope::allocation::Proposal],
        seeds: &BTreeMap<LocalTabId, Option<phi_core::pin_identity::Seed>>,
    ) -> Result<BTreeSet<u64>, Error> {
        let mut affected = BTreeSet::new();
        if self.is_empty() {
            return Ok(affected);
        }
        self.validate(plan)?;
        let local = self.local_keys();
        let projected = self.projected_keys(plan)?;
        let mut keys = ConflictIndex::default();
        for key in &projected {
            keys.insert(key);
        }
        let bindings: BTreeMap<_, _> = plan
            .runtime
            .bindings
            .iter()
            .map(|(owner, wire)| (owner, wire))
            .collect();
        for proposal in proposals {
            let a = &proposal.allocation;
            if local.contains(
                &scope::repair::LocalIdentity {
                    owner: a.owner.clone(),
                    lineage: a.target.clone(),
                }
                .canonical_key(),
            ) {
                affected.extend(&proposal.members);
            }
            let Some(owner) = bindings.get(&a.owner).ok_or(Error::InvalidData)?.as_ref() else {
                if !projected.is_empty() {
                    return Err(blocked());
                }
                continue;
            };
            let lineage = seeds
                .get(&a.source)
                .and_then(Option::as_ref)
                .filter(|s| {
                    phi_core::pin_identity::local_lineages_equal(
                        s.key().lineage(),
                        a.target.as_str(),
                    )
                })
                .map(|s| s.key().lineage().to_owned())
                .unwrap_or_else(|| phi_core::pin_identity::local_lineage_key(a.target.as_str()));
            let key = Key::new(lineage, owner.clone()).map_err(invalid)?;
            if keys.conflicts(&key) {
                affected.extend(&proposal.members);
            }
        }
        Ok(affected)
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.deletions.is_empty()
            && self.retired.is_empty()
            && self.choices.is_empty()
            && self.locals.is_empty()
    }
    pub fn bytes(&self) -> Result<usize, Error> {
        let mut remaining = wire::MAX_MESSAGE_BYTES - 8;
        for entry in &self.entries {
            budget::spend(&mut remaining, entry.bytes()?)?;
        }
        if !self.deletions.is_empty() || !self.retired.is_empty() || !self.choices.is_empty() {
            budget::spend(&mut remaining, 8)?;
            for deletion in &self.deletions {
                budget::spend(
                    &mut remaining,
                    16 + 32
                        + 8
                        + 16
                        + deletion.local.as_str().len()
                        + deletion.identity.encode().len(),
                )?;
            }
        }
        if !self.retired.is_empty() || !self.choices.is_empty() {
            budget::spend(&mut remaining, 8)?;
            for reference in &self.retired {
                budget::spend(&mut remaining, reference.bytes())?;
            }
        }
        if !self.choices.is_empty() {
            budget::spend(&mut remaining, 8)?;
            for choice in &self.choices {
                budget::spend(&mut remaining, choice.bytes()?)?;
            }
        }
        if !self.locals.is_empty() {
            budget::spend(&mut remaining, 16)?;
            for local in &self.locals {
                budget::spend(&mut remaining, local.bytes())?;
            }
        }
        Ok(wire::MAX_MESSAGE_BYTES - remaining)
    }
    pub fn validate(&self, plan: &Plan) -> Result<(), Error> {
        self.bytes()?;
        if self
            .locals
            .windows(2)
            .any(|w| (w[0].operation, w[0].key.encode()) >= (w[1].operation, w[1].key.encode()))
        {
            return Err(Error::InvalidData);
        }
        for local in &self.locals {
            if local.revision.get() < 1
                || local.revision > local.completed
                || local.completed > plan.view
                || !phi_core::pin_identity::local_lineages_equal(
                    local.lineage.as_str(),
                    local.key.lineage(),
                )
                || !self.retired.iter().any(|r| {
                    r.kind == 31
                        && r.operation == local.operation
                        && r.digest == local.digest
                        && r.revision == local.completed
                        && r.key == local.key
                })
            {
                return Err(Error::InvalidData);
            }
        }
        if self.entries.windows(2).any(|w| w[0].case >= w[1].case) {
            return Err(Error::InvalidData);
        }
        for e in &self.entries {
            if e.sequence < 1
                || e.sequence >= plan.sequence
                || e.revision > plan.view
                || e.rows.is_empty()
                || e.keys.is_empty()
                || e.rows.windows(2).any(|w| w[0] >= w[1])
                || e.keys.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(Error::InvalidData);
            }
        }
        if self
            .deletions
            .windows(2)
            .any(|w| w[0].operation >= w[1].operation)
            || self.deletions.iter().any(|d| {
                d.revision.get() < 1
                    || d.revision > plan.view
                    || !phi_core::pin_identity::accepts_lineage(d.identity.lineage())
            })
        {
            return Err(Error::InvalidData);
        }
        if self.retired.windows(2).any(|w| {
            (w[0].kind, w[0].operation, w[0].key.encode())
                >= (w[1].kind, w[1].operation, w[1].key.encode())
        }) || self.retired.iter().any(|r| {
            !matches!(r.kind, 27..=29 | 31)
                || r.revision.get() < 1
                || r.revision > plan.view
                || !phi_core::pin_identity::accepts_lineage(r.key.lineage())
        }) {
            return Err(Error::InvalidData);
        }
        if self
            .choices
            .windows(2)
            .any(|w| w[0].operation >= w[1].operation)
        {
            return Err(Error::InvalidData);
        }
        for c in &self.choices {
            if c.revision.get() < 1
                || c.revision > plan.view
                || c.sequence < 1
                || c.sequence >= plan.sequence
                || c.pins.windows(2).any(|w| w[0].row >= w[1].row)
            {
                return Err(Error::InvalidData);
            }
            let mut locals = BTreeSet::new();
            for pin in &c.pins {
                if !locals.insert(pin.identity.canonical_key())
                    || pin.key.as_ref().is_some_and(|k| {
                        !phi_core::pin_identity::local_lineages_equal(
                            k.lineage(),
                            pin.identity.lineage.as_str(),
                        )
                    })
                {
                    return Err(Error::InvalidData);
                }
            }
        }
        Ok(())
    }
    pub fn verify_base(&self, db: &Connection, plan: &Plan) -> Result<(), Error> {
        self.validate(plan)?;
        let original = capture_base(db, Some((plan.view, plan.sequence)))?;
        if original.entries != self.entries
            || original.deletions != self.deletions
            || original.retired != self.retired
            || original.locals != self.locals
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    pub fn verify(&self, db: &Connection, plan: &Plan) -> Result<(), Error> {
        self.verify_base(db, plan)?;
        // Older encodings did not retain local scope-choice references. Current
        // planning always captures them; an old pending source must be refreshed.
        if !self.choices.is_empty()
            && repair::choice_history::capture(
                db,
                repair::selected_decision(plan),
                Some((plan.view, plan.sequence)),
            )? != self.choices
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    /// Existing rows keep their current identity; no fresh or retagged row can
    /// reuse an identity reserved by a completed or superseded repair.
    pub fn check(&self, plan: &Plan, after: &[Vec<u8>]) -> Result<(), Error> {
        if self.is_empty() {
            return Ok(());
        }
        self.validate(plan)?;
        let mut reserved_keys = ConflictIndex::default();
        let reserved_rows: BTreeSet<_> = self.rows().collect();
        let local_keys = self.local_keys();
        let projected = self.projected_keys(plan)?;
        for key in &projected {
            reserved_keys.insert(key);
        }
        let claims = plan.runtime.physical_reservations()?;
        let bindings = plan
            .runtime
            .bindings
            .iter()
            .map(|(o, w)| (o.canonical_key(), w))
            .collect::<BTreeMap<_, _>>();
        let identity = |raw: &[u8]| -> Result<_, Error> {
            let row = scope_row(raw, plan.version)?.row;
            let lineage = runtime_lineage(raw, &row)?;
            let key = if let Some(key) = claims.get(&row.id) {
                Some(key.clone())
            } else {
                bindings
                    .get(&row.owner.canonical_key())
                    .ok_or(Error::InvalidData)?
                    .as_ref()
                    .map(|owner| Key::new(lineage.clone(), owner.clone()).map_err(invalid))
                    .transpose()?
            };
            Ok((row.id, row.owner, lineage, key))
        };
        let before = plan
            .before
            .iter()
            .map(|raw| {
                let (id, owner, lineage, key) = identity(raw)?;
                Ok((id, (owner, lineage, key)))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        for raw in after {
            let (id, owner, lineage, key) = identity(raw)?;
            if before.get(&id) == Some(&(owner.clone(), lineage.clone(), key.clone())) {
                continue;
            }
            let unresolved_wire = !projected.is_empty();
            let local = scope::repair::LocalIdentity {
                owner,
                lineage: PinLineage::new(lineage).map_err(invalid)?,
            };
            if reserved_rows.contains(&id)
                || local_keys.contains(&local.canonical_key())
                || key
                    .as_ref()
                    .map_or(unresolved_wire, |key| reserved_keys.conflicts(key))
            {
                return Err(blocked());
            }
        }
        Ok(())
    }
}
