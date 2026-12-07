//! Immutable local-domain evidence for a whole pending scope conversion. A case
//! is neither a completed conversion nor authority to claim a wire identity.
use super::*;
use phi_core::pin_identity::allocation::OrdinalZero;
use phi_core::pins::scope::repair::Contribution;

#[path = "data_pin_scope_choice_history.rs"]
pub(super) mod choice_history;
#[path = "data_pin_scope_repair_completion.rs"]
mod completion;
#[path = "data_pin_scope_repair_decision.rs"]
pub(in crate::data) mod decision;
#[path = "data_pin_scope_choice_occupancy.rs"]
pub(in crate::data) mod reservations;
pub use completion::Completed;
pub(in crate::data) use completion::{
    Completion, attach, decode_completion, encode_completion, finish, verify_history,
    verify_pending,
};
use completion::{ENDED_FORMAT, ENDED_STAGE, Ended};
pub(super) use completion::{materialize, materialize_merged, selected_decision};

#[path = "data_pin_scope_repair_retained.rs"]
mod retained;
use retained::Rules;
/// Coupled source whose ordinal-zero collisions always join the case
/// (`OrdinalZero::Refuse`). Kept readable; new captures write v5.
const COUPLED_MAGIC: &[u8] = b"phi-pin-scope-repair-source-v4\0";
/// Same layout as v4. Its member set and v16/v17 application evaluate the v9
/// ordinal-zero rules (`OrdinalZero::Automatic`); only failing components and
/// their closure stay prompted. The policy is selected from the magic alone.
const COUPLED_MAGIC_V5: &[u8] = b"phi-pin-scope-repair-source-v5\0";
/// Same layout and ordinal-zero policy as v5. Its diagnosis and v16/v17
/// application use the replica-independent ordinal order (A27,
/// `OrdinalOrder::OwnerIdentity`); v1-v5 keep the legacy order. New coupled
/// captures write v6; the applying kind-31 body carries the v22 wrapper.
pub(super) const COUPLED_MAGIC_V6: &[u8] = b"phi-pin-scope-repair-source-v6\0";
/// Non-coupled successor of v1-v3 recording the owner-identity ordinal order
/// (A27): the v3 layout (rule byte 0 local / 1 retained targets, previous-case
/// link, canonical inner source) with or without completed-repair history, so
/// one number covers the three shapes. Semantics are v1-v3 plus the order; its
/// v10/v11 Apply carries the kind-31 v22 wrapper. v1-v3 keep the legacy order.
pub(super) const ORDERED_MAGIC: &[u8] = b"phi-pin-scope-repair-source-v7\0";
const RETAINED_MAGIC: &[u8] = b"phi-pin-scope-repair-source-v2\0";
const HISTORY_MAGIC: &[u8] = b"phi-pin-scope-repair-source-v3\0";
const MAGIC: &[u8] = b"phi-pin-scope-repair-source-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inspection {
    pub case: OperationId,
    pub digest: [u8; 32],
    pub pending: pin_scope::Pending,
    pub current: bool,
    pub completion: Option<Completed>,
    pub decision: Option<decision::Recorded>,
    pub sources: Vec<(LocalTabId, StoreRevision)>,
    /// Exact captured row/asset images in the same order as `sources`, including
    /// local-only differences that are absent from the wire signature.
    pub originals: Vec<Vec<u8>>,
    pub rows: Vec<ScopeRow>,
    pub staging: scope::ScopeStaging,
    pub members: Vec<u64>,
    /// Established target associations and partners retained by the conversion.
    /// Authenticated ordinary updates are planned separately from local choices.
    pub retained_targets: Vec<LocalTabId>,
    pub contributions: Vec<Contribution>,
    /// Exact authenticated envelope/plaintext pairs retained by this source.
    pub inputs: Vec<(Vec<u8>, Vec<u8>)>,
}
#[derive(Clone)]
struct Record {
    rules: Rules,
    /// Coupled ordinal-zero policy: `Refuse` for v1-v4 sources, `Automatic`
    /// for v5 and v6. Never stored separately; it is implied by the magic.
    zero: OrdinalZero,
    /// `source.order` is `OwnerIdentity` for v6 only, implied by the magic.
    source: Plan,
    previous: Option<OperationId>,
    completed: Option<Completed>,
    /// M5 slice S6c: ended by the retirement of a cleanup or by a local
    /// replace while it was still open. Never together with `completed`.
    ended: Option<Ended>,
}
struct Diagnosis {
    rows: Vec<ScopeRow>,
    staging: scope::ScopeStaging,
    members: Vec<u64>,
    retained_targets: BTreeSet<LocalTabId>,
}
/// Coupled ordinal-zero policy of a new capture. Tests may force the legacy
/// v4 policy to create a pre-v5 case.
fn capture_policy() -> OrdinalZero {
    #[cfg(test)]
    if tests::LEGACY_COUPLED_POLICY.with(std::cell::Cell::get) {
        return OrdinalZero::Refuse;
    }
    OrdinalZero::Automatic
}
fn diagnose(plan: &Plan, rules: Rules, zero: OrdinalZero) -> Result<Diagnosis, Error> {
    if plan.version != 9 {
        return Err(blocked());
    }
    budget::source(&plan.inventory, &plan.before)?;
    plan.runtime.bytes()?;
    let seeds = plan.runtime.seeds(plan)?;
    let rows = plan
        .before
        .iter()
        .map(|r| scope_row(r, 9))
        .collect::<Result<Vec<_>, _>>()?;
    let mut originals = BTreeMap::new();
    for (raw, row) in plan.before.iter().zip(&rows) {
        let image = pin_evidence::decode_original(raw).map_err(invalid)?;
        if image.revision() > plan.view || originals.insert(row.row.id.clone(), image).is_some() {
            return Err(Error::InvalidData);
        }
    }
    if originals.keys().ne(rows.iter().map(|r| &r.row.id)) {
        return Err(Error::InvalidData);
    }
    let staging = scope::stage_scope_with_reserved_space(
        &rows,
        &plan.inventory,
        &plan.pending.intent,
        2 * wire::MAX_MESSAGE_BYTES,
    )
    .map_err(|_| blocked())?
    .ok_or(Error::InvalidData)?;
    if !staging.unrepresented.is_empty() {
        return Err(blocked());
    }
    let proposals =
        scope::allocation::diagnose_ordered(&rows, &staging, plan.order, &bound_owners(plan))
            .map_err(|_| blocked())?;
    let retained_targets = match rules {
        Rules::Local => BTreeSet::new(),
        Rules::RetainedTargets => retained::targets(plan, &rows, &staging)?,
    };
    let mut members = if retained_targets.is_empty() {
        BTreeSet::new()
    } else {
        retained::affected(plan, &rows, &retained_targets, &proposals, &seeds)?
    };
    members.extend(plan.completed_repairs.affected(plan, &proposals, &seeds)?);
    members.extend(plan.runtime.affected(plan, &proposals, &seeds)?);
    let impact = if !plan.inputs.records.is_empty() {
        let impact = coupled::affected(plan, &staging, &proposals, &seeds, zero)?;
        members.extend(&impact.members);
        Some(impact)
    } else {
        None
    };
    for p in &proposals {
        if !p.reasons.is_empty() {
            members.extend(&p.members);
        }
    }
    let mut partners = Vec::new();
    for (i, candidate) in staging.candidates.iter().enumerate() {
        let first = candidate.sources.first().ok_or(Error::InvalidData)?;
        for source in &candidate.sources {
            if originals
                .get(source)
                .ok_or(Error::InvalidData)?
                .comparable()
                != originals[first].comparable()
                || seeds.get(source) != seeds.get(first)
            {
                members.insert(i as u64);
            }
        }
        let mut partner = None;
        for (n, edge) in candidate.partners.iter().enumerate() {
            let current = match &edge.target {
                None => None,
                Some(PartnerTarget::Candidate(p))
                    if *p < staging.candidates.len()
                        && *p != i
                        && staging.candidates[*p].owner == candidate.owner =>
                {
                    Some(*p)
                }
                _ => {
                    members.insert(i as u64);
                    None
                }
            };
            if n > 0 && current != partner {
                members.insert(i as u64);
            }
            partner = current;
        }
        partners.push(partner);
    }
    for (i, partner) in partners.iter().enumerate() {
        if partner.is_some_and(|p| partners[p] != Some(i)) {
            members.insert(i as u64);
        }
    }
    // Wider splits (slice 4): a unit that cannot be placed whole is affected.
    for (i, unit) in scope::unit_targets_each(&staging).iter().enumerate() {
        if unit.is_err() {
            members.insert(i as u64);
        }
    }
    // Close every equal-target group and both sides of every staged split. The
    // original candidate IDs survive grouping and are the UI choice indices.
    let identities = proposals
        .iter()
        .map(|p| scope::repair::LocalIdentity {
            owner: p.allocation.owner.clone(),
            lineage: p.allocation.target.clone(),
        })
        .collect::<Vec<_>>();
    loop {
        let before = members.len();
        for component in impact.iter().flat_map(|impact| &impact.components) {
            if component.iter().any(|id| members.contains(id)) {
                members.extend(component);
            }
        }
        for (i, p) in proposals.iter().enumerate() {
            if p.members.iter().any(|m| members.contains(m)) {
                members.extend(&p.members);
                for (j, other) in proposals.iter().enumerate() {
                    if identities[i].conflicts(&identities[j]) {
                        members.extend(&other.members);
                    }
                }
            }
        }
        for (i, candidate) in staging.candidates.iter().enumerate() {
            // Membership edges of a split of three or four panes close a
            // component exactly as partner edges do.
            let members_of = candidate
                .units
                .iter()
                .flat_map(|u| u.panes.iter().flatten())
                .filter_map(|t| match t {
                    PartnerTarget::Candidate(p) => Some(*p),
                    PartnerTarget::Unresolved(_) => None,
                });
            let partners_of = candidate.partners.iter().filter_map(|e| match e.target {
                Some(PartnerTarget::Candidate(p)) => Some(p),
                _ => None,
            });
            for p in partners_of.chain(members_of).collect::<Vec<_>>() {
                if p >= staging.candidates.len() {
                    return Err(Error::InvalidData);
                }
                if members.contains(&(i as u64)) || members.contains(&(p as u64)) {
                    members.extend([i as u64, p as u64]);
                }
            }
        }
        if members.len() == before {
            break;
        }
    }
    if let Some(impact) = impact {
        impact.validate(plan, &members)?;
    }
    Ok(Diagnosis {
        rows,
        staging,
        members: members.into_iter().collect(),
        retained_targets,
    })
}
fn source_request(store: StoreId, pending: &pin_scope::Pending) -> Request {
    let mut h = Sha256::new();
    h.update(b"phi-pin-scope-repair-source-request-v1\0");
    h.update(store.as_bytes());
    h.update(pending.operation.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    Request {
        store,
        operation: OperationId::from_bytes(digest[..16].try_into().expect("fixed digest")),
        expected_revision: None,
        command: Command::ApplyPinScope(scope::ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    }
}
fn source(db: &Connection, store: StoreId) -> Result<Option<Plan>, Error> {
    let Some(pending) = pin_scope::state(db)?.and_then(|s| s.pending) else {
        return Ok(None);
    };
    let mut plan = match source_plan(db, &source_request(store, &pending))? {
        Ok(plan) => plan,
        Err(_) => return Ok(None),
    };
    // A source record always captures complete local owner bindings, even when
    // the automatic conversion's older format could omit them.
    plan.version = 9;
    plan.runtime = runtime::capture(db, &plan.inventory, true)?;
    plan.order = writer_order();
    Ok(Some(plan))
}
fn context(plan: &Plan) -> Result<Vec<u8>, Error> {
    let mut normalized = plan.clone();
    // Capture bounds remain immutable in the record, but unrelated commands do
    // not create new repair cases. Every source row's own revision is retained.
    normalized.view = StoreRevision::new(0).expect("zero revision");
    normalized.sequence = 0;
    normalized.runtime.retained = normalized
        .runtime
        .retained
        .iter()
        .map(|raw| pins::retained::comparison(raw))
        .collect::<Result<_, _>>()?;
    Ok(history::encode_source(&normalized))
}
impl Record {
    fn pending_format(&self) -> i64 {
        if !self.source.inputs.records.is_empty() {
            if self.source.order == scope::allocation::OrdinalOrder::OwnerIdentity {
                7
            } else if self.zero == OrdinalZero::Automatic {
                6
            } else {
                5
            }
        } else if self.source.order == scope::allocation::OrdinalOrder::OwnerIdentity {
            8
        } else if self.source.completed_repairs.is_empty() {
            self.rules.pending_format()
        } else {
            4
        }
    }
    fn encode(&self) -> Vec<u8> {
        let mut raw = if !self.source.inputs.records.is_empty() {
            let mut raw = if self.source.order == scope::allocation::OrdinalOrder::OwnerIdentity {
                COUPLED_MAGIC_V6
            } else if self.zero == OrdinalZero::Automatic {
                COUPLED_MAGIC_V5
            } else {
                COUPLED_MAGIC
            }
            .to_vec();
            raw.push(u8::from(self.rules == Rules::RetainedTargets));
            raw
        } else if self.source.order == scope::allocation::OrdinalOrder::OwnerIdentity {
            let mut raw = ORDERED_MAGIC.to_vec();
            raw.push(u8::from(self.rules == Rules::RetainedTargets));
            raw
        } else if self.source.completed_repairs.is_empty() {
            match self.rules {
                Rules::Local => MAGIC,
                Rules::RetainedTargets => RETAINED_MAGIC,
            }
            .to_vec()
        } else {
            let mut raw = HISTORY_MAGIC.to_vec();
            raw.push(u8::from(self.rules == Rules::RetainedTargets));
            raw
        };
        raw.push(u8::from(self.previous.is_some()));
        if let Some(previous) = self.previous {
            raw.extend(previous.as_bytes());
        }
        raw.extend(history::encode_source(&self.source));
        raw
    }
    fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
    fn id(&self) -> OperationId {
        let mut h = Sha256::new();
        h.update(b"phi-pin-scope-repair-case-id-v1\0");
        h.update(self.digest());
        let digest: [u8; 32] = h.finalize().into();
        OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
    }
    fn stored(&self) -> Vec<u8> {
        completion::wrap(self)
    }
    fn decode(raw: &[u8]) -> Result<Self, Error> {
        let (source, completed, ended) = completion::unwrap(raw)?;
        let mut record = Self::decode_source(source)?;
        record.completed = completed;
        record.ended = ended;
        // An end follows the capture (`view.next()`, `sequence`) in a later
        // transaction.
        if record.stored() != raw
            || record.ended.as_ref().is_some_and(|end| {
                end.sequence <= record.source.sequence
                    || record
                        .source
                        .view
                        .get()
                        .checked_add(1)
                        .is_none_or(|captured| end.revision.get() <= captured)
            })
        {
            return Err(Error::InvalidData);
        }
        Ok(record)
    }
    fn decode_source(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let v6 = raw.starts_with(COUPLED_MAGIC_V6);
        let v7 = raw.starts_with(ORDERED_MAGIC);
        let v5 = v6 || raw.starts_with(COUPLED_MAGIC_V5);
        let coupled = v5 || raw.starts_with(COUPLED_MAGIC);
        let (rules, body) = if let Some(body) = raw
            .strip_prefix(HISTORY_MAGIC)
            .or_else(|| raw.strip_prefix(COUPLED_MAGIC))
            .or_else(|| raw.strip_prefix(COUPLED_MAGIC_V5))
            .or_else(|| raw.strip_prefix(COUPLED_MAGIC_V6))
            .or_else(|| raw.strip_prefix(ORDERED_MAGIC))
        {
            match body.split_first() {
                Some((0, rest)) => (Rules::Local, rest),
                Some((1, rest)) => (Rules::RetainedTargets, rest),
                _ => return Err(Error::InvalidData),
            }
        } else if let Some(body) = raw.strip_prefix(MAGIC) {
            (Rules::Local, body)
        } else {
            (
                Rules::RetainedTargets,
                raw.strip_prefix(RETAINED_MAGIC).ok_or(Error::InvalidData)?,
            )
        };
        let (previous, body) = match body.split_first() {
            Some((0, rest)) => (None, rest),
            Some((1, rest)) => (
                Some(OperationId::from_bytes(
                    rest.get(..16)
                        .ok_or(Error::InvalidData)?
                        .try_into()
                        .map_err(invalid)?,
                )),
                &rest[16..],
            ),
            _ => return Err(Error::InvalidData),
        };
        let mut source = history::decode_source(body)?;
        if v6 || v7 {
            source.order = scope::allocation::OrdinalOrder::OwnerIdentity;
        }
        if coupled == source.inputs.records.is_empty()
            || (!coupled
                && !v7
                && raw.starts_with(HISTORY_MAGIC) == source.completed_repairs.is_empty())
            || source.request != source_request(source.request.store, &source.pending)
        {
            return Err(Error::InvalidData);
        }
        let record = Self {
            rules,
            zero: if v5 {
                OrdinalZero::Automatic
            } else {
                OrdinalZero::Refuse
            },
            source,
            previous,
            completed: None,
            ended: None,
        };
        let diagnosis = diagnose(&record.source, record.rules, record.zero)?;
        if record.encode() != raw
            || (diagnosis.members.is_empty() && diagnosis.retained_targets.is_empty())
        {
            return Err(Error::InvalidData);
        }
        Ok(record)
    }
    fn inspect(&self, current: bool) -> Result<Inspection, Error> {
        let Diagnosis {
            rows,
            staging,
            members,
            retained_targets,
        } = diagnose(&self.source, self.rules, self.zero)?;
        let sources = self
            .source
            .before
            .iter()
            .map(|raw| {
                let image = pin_evidence::decode_original(raw).map_err(invalid)?;
                Ok((
                    LocalTabId::new(image.row().into()).map_err(invalid)?,
                    image.revision(),
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let contributions = members
            .iter()
            .flat_map(|i| {
                staging.candidates[*i as usize]
                    .sources
                    .iter()
                    .map(|source| Contribution {
                        candidate: *i,
                        source: source.clone(),
                    })
            })
            .collect();
        Ok(Inspection {
            case: self.id(),
            digest: self.digest(),
            pending: self.source.pending.clone(),
            current,
            completion: self.completed.clone(),
            decision: None,
            sources,
            originals: self.source.before.clone(),
            rows,
            staging,
            members,
            retained_targets: retained_targets.into_iter().collect(),
            contributions,
            inputs: self
                .source
                .inputs
                .sources(
                    self.source.request.store,
                    self.source.view,
                    self.source.sequence,
                )?
                .into_iter()
                .map(|(e, p)| (e.raw, p))
                .collect(),
        })
    }
    /// The bounds of an ended case: its store, the header, and a recorded
    /// decision that precedes the end.
    fn ended_bounds(&self, db: &Connection, end: &Ended) -> Result<(), Error> {
        let (view, sequence) = header(db)?;
        let store: Vec<u8> = db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if store != self.source.request.store.as_bytes()
            || end.revision.get() > view
            || end.sequence > sequence
            || decision::load(db, self)?
                .is_some_and(|d| d.revision >= end.revision || d.sequence >= end.sequence)
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    fn bounds_base(&self, db: &Connection) -> Result<(), Error> {
        self.source.runtime.verify(db, &self.source)?;
        if !self.source.completed_repairs.is_empty() {
            self.source
                .completed_repairs
                .verify_base(db, &self.source)?;
        }
        let (view, sequence) = header(db)?;
        let decision = pin_scope::remote::decision(
            db,
            self.source.pending.operation,
            pin_scope::View::committed(db)?,
        )?;
        let store: Vec<u8> = db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if store != self.source.request.store.as_bytes()
            || self.source.view.get() >= view
            || self.source.sequence > sequence
            || decision.pending != self.source.pending
            || decision.digest != self.source.remote_decision
            || decision.sequence >= self.source.sequence
        {
            return Err(Error::InvalidData);
        }
        self.source.inputs.verify_sources(
            db,
            self.source.request.store,
            self.source.view,
            self.source.sequence,
        )
    }
}
fn read_all(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q = db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=35 ORDER BY expected_revision,operation_uuid"))?;
    let mut rows = q.query([])?;
    let mut result = Vec::new();
    let mut latest = BTreeMap::new();
    let mut last_sequence = 0;
    while let Some(row) = rows.next()? {
        if !(0..=wire::MAX_MESSAGE_BYTES as i64).contains(&row.get::<_, i64>(14)?) {
            return Err(Error::InvalidData);
        }
        let raw: Vec<u8> = row.get(10)?;
        let record = Record::decode(&raw)?;
        if row.get::<_, Vec<u8>>(0)? != record.id().as_bytes()
            || row.get::<_, i64>(1)?
                != if record.completed.is_some() {
                    2
                } else if record.ended.is_some() {
                    ENDED_FORMAT
                } else {
                    record.pending_format()
                }
            || row.get::<_, i64>(2)?
                != if record.completed.is_some() {
                    2
                } else if record.ended.is_some() {
                    ENDED_STAGE
                } else {
                    1
                }
            || row.get::<_, i64>(3)? != 0
            || row.get::<_, i64>(4)? != 0
            || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
                != Some(record.source.pending.operation.as_bytes())
            || row.get::<_, Option<i64>>(6)?
                != Some(record.source.view.next().map_err(invalid)?.get())
            || row.get::<_, Option<String>>(7)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
            || row.get::<_, Option<String>>(9)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(11)?.as_deref()
                != Some(Sha256::digest(&raw).as_slice())
            || row.get::<_, i64>(12)? != 0
            || row.get::<_, Option<i64>>(13)? != Some(1)
            || record.source.sequence <= last_sequence
            || latest.insert(record.source.pending.operation, record.id()) != record.previous
        {
            return Err(Error::InvalidData);
        }
        match &record.ended {
            // An ended case is validated from itself: the retirement and the
            // replace that end it delete the cursors, mappings, held input and
            // sync state that `bounds_base` would read.
            Some(end) => record.ended_bounds(db, end)?,
            None => record.bounds_base(db)?,
        }
        last_sequence = record.source.sequence;
        result.push(record);
    }
    choice_history::verify_sources(db, &result)?;
    Ok(result)
}
pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    read_all(db)?.iter().try_fold(0, |high, r| {
        completion::check_record(db, r)?;
        Ok(high.max(link_floor(&r.source)?))
    })
}
/// A later source refresh replaces the choices, not the pending conversion's
/// ownership gates. Cancellation or another desired choice releases these gates.
pub(in crate::data) fn active(db: &Connection) -> Result<Option<Inspection>, Error> {
    // With no scope cases, this gate owns no scope interpretation. In
    // particular, retention's existing changed-round-scope check must still be
    // able to defer a cursor without interpreting an unsupported scope choice.
    // Only an open case (stage 1) can be active: a completed (stage 2) or an
    // ended (stage 3, slice S6c) case is history, so a store that holds only
    // such history interprets no scope here either. This matters inside a
    // pull page whose Settings landing registered a remote choice before the
    // page commits: that choice is not yet readable in the committed view
    // (M5 slice S6c, found with a replace after an ended case).
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=35 AND stage=1)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    let Some(pending) = pin_scope::state(db)?.and_then(|s| s.pending) else {
        return Ok(None);
    };
    read_all(db)?
        .iter()
        .rev()
        .find(|r| r.source.pending == pending)
        .filter(|r| r.ended.is_none())
        .map(|r| inspection(db, r, false))
        .transpose()
}
/// M5 slice S6c (the implementer's design, after the owner's principle of
/// 2026-11-25): ends the latest case of the pending choice when it is neither
/// completed nor ended, in the caller's transaction (the retirement of a
/// cleanup or a local replace) at that transaction's revision and sequence.
/// The case's evidence and a recorded decision stay as they are; no row is
/// touched and nothing is published. Returns the ended case.
pub(in crate::data) fn end_current(
    db: &Connection,
    revision: i64,
    sequence: i64,
) -> Result<Option<OperationId>, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=35)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    let Some(pending) = pin_scope::state(db)?.and_then(|s| s.pending) else {
        return Ok(None);
    };
    let records = read_all(db)?;
    let Some(record) = records
        .iter()
        .rev()
        .find(|r| r.source.pending == pending)
        .filter(|r| r.completed.is_none() && r.ended.is_none())
    else {
        return Ok(None);
    };
    let mut ended = record.clone();
    ended.ended = Some(Ended {
        revision: StoreRevision::new(revision).map_err(invalid)?,
        sequence,
    });
    let raw = ended.stored();
    if raw.len() > wire::MAX_MESSAGE_BYTES || Record::decode(&raw)?.stored() != raw {
        return Err(Error::InvalidData);
    }
    if db.execute(
        "UPDATE lifecycle_journals SET format_version=?,stage=?,evidence=?,decision_digest=? WHERE kind=35 AND operation_uuid=? AND format_version=? AND stage=1 AND decision_digest=?",
        params![
            ENDED_FORMAT,
            ENDED_STAGE,
            raw,
            Sha256::digest(&raw).as_slice(),
            record.id().as_bytes().as_slice(),
            record.pending_format(),
            record.digest().as_slice()
        ],
    )? != 1
    {
        return Err(Error::RecoveryRequired);
    }
    Ok(Some(record.id()))
}
/// Whether the latest case of the pending choice is current (its complete
/// source context is unchanged) and carries a recorded decision. Such a case is
/// honored by Apply instead of the automatic conversion (owner decision
/// 2026-10-31); a stale or undecided case is not.
pub(in crate::data) fn decided_current(db: &Connection, store: StoreId) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=36)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let Some(now) = (match source(db, store) {
        Ok(source) => source,
        Err(Error::UnsupportedState) => None,
        Err(error) => return Err(error),
    }) else {
        return Ok(false);
    };
    let records = read_all(db)?;
    let Some(record) = records
        .iter()
        .rev()
        .find(|r| r.source.pending == now.pending)
    else {
        return Ok(false);
    };
    Ok(record.completed.is_none()
        && record.ended.is_none()
        && Rules::current(&now)? == record.rules
        && context(&record.source)? == context(&now)?
        && decision::load(db, record)?.is_some())
}
fn reserve(db: &Connection, record: &Record) -> Result<(), Error> {
    let id = record.id();
    if enrollment::contains(db, id)? || read_receipt(db, id)?.is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)", [id.as_bytes().as_slice()], |r|r.get::<_,bool>(0))? {
        return Err(Error::OperationIdConflict);
    }
    Ok(())
}
impl Store<'_, '_> {
    /// Retain a bounded complete source view for locally diagnosable ambiguity.
    /// This neither applies scope nor records a user's repair decision.
    pub fn capture_pin_scope_repair(
        &mut self,
        token: MountToken,
    ) -> Result<Option<Inspection>, Error> {
        Ok(self.capture_scope_case(token)?.map(|(case, _)| case))
    }
    /// Capture as above; the flag says whether this call durably recorded a new
    /// case. A case is reported to the host (`RepairRequired` or the public
    /// capture result) in the call that records it, so the immutable kind-35
    /// row is the durable "reported" marker: a case's evidence digest never
    /// changes, and changed evidence always records a fresh linked case (review
    /// G2-F4, 2026-11-03).
    pub(in crate::data) fn capture_scope_case(
        &mut self,
        token: MountToken,
    ) -> Result<Option<(Inspection, bool)>, Error> {
        self.ready(token)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let write = (|| {
            let records = read_all(&tx)?;
            let Some(source) = source(&tx, token.store)? else {
                return Ok(None);
            };
            let rules = Rules::current(&source)?;
            let zero = if source.inputs.records.is_empty() {
                OrdinalZero::Refuse
            } else {
                capture_policy()
            };
            let mut source = source;
            // A coupled automatic case (v6) and a non-coupled case (v7) record
            // the owner-identity order; the legacy coupled policy (v4) keeps
            // the legacy order.
            if !source.inputs.records.is_empty() && zero != OrdinalZero::Automatic {
                source.order = scope::allocation::OrdinalOrder::Legacy;
            }
            let previous = records
                .iter()
                .rev()
                .find(|r| r.source.pending == source.pending);
            // An ended case (M5 slice S6c) is history: a capture after it
            // records a fresh case linked to it.
            let same = match previous {
                Some(previous) if previous.ended.is_some() => false,
                Some(previous) => {
                    previous.rules == rules && context(&previous.source)? == context(&source)?
                }
                None => false,
            };
            // A decided case of an older coupled policy (v4) or order (v1-v3,
            // v5) is honored as recorded. An undecided one is superseded by this
            // policy through the ordinary previous-case link.
            let policy = |r: &Record| (r.zero, r.source.order);
            if let Some(previous) = previous
                && same
                && policy(previous) != (zero, source.order)
                && decision::load(&tx, previous)?.is_some()
            {
                return inspection(&tx, previous, true).map(|i| Some((i, false)));
            }
            let diagnosis = diagnose(&source, rules, zero)?;
            if diagnosis.members.is_empty() && diagnosis.retained_targets.is_empty() {
                return Ok(None);
            }
            if let Some(previous) = previous
                && same
                && policy(previous) == (zero, source.order)
            {
                return inspection(&tx, previous, true).map(|i| Some((i, false)));
            }
            let record = Record {
                rules,
                zero,
                source,
                previous: previous.map(Record::id),
                completed: None,
                ended: None,
            };
            let raw = record.encode();
            if raw.len() > wire::MAX_MESSAGE_BYTES {
                return Err(Error::UnsupportedState);
            }
            reserve(&tx, &record)?;
            tx.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,35,?,1,0,0,?,?,?,?,0,1)", params![record.id().as_bytes().as_slice(),record.pending_format(), record.source.pending.operation.as_bytes().as_slice(), record.source.view.next().map_err(invalid)?.get(),raw,record.digest().as_slice()])?;
            #[cfg(test)]
            tests::fail(self.failure, tests::Failure::PinScopeRepairJournal)?;
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![
                    record.source.view.next().map_err(invalid)?.get(),
                    record.source.sequence
                ],
            )?;
            #[cfg(test)]
            tests::fail(self.failure, tests::Failure::Sequence)?;
            record.bounds_base(&tx)?;
            record
                .source
                .completed_repairs
                .verify(&tx, &record.source)?;
            record.inspect(true).map(|i| Some((i, true)))
        })();
        let result = match write {
            Ok(result) => result,
            Err(error) => {
                if tx.rollback().is_err() {
                    self.fenced = true;
                    return Err(Error::CommitOutcomeUnknown);
                }
                return Err(error);
            }
        };
        if tx.commit().is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        #[cfg(test)]
        if self.failure == Some(tests::Failure::Commit) {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(result)
    }
    pub fn inspect_pin_scope_repair(
        &self,
        token: MountToken,
        case: OperationId,
    ) -> Result<Option<Inspection>, Error> {
        self.ready(token)?;
        let tx = self.db.unchecked_transaction()?;
        let records = read_all(&tx)?;
        let result = if let Some(record) = records.iter().find(|r| r.id() == case) {
            let latest = records
                .iter()
                .rev()
                .find(|r| r.source.pending == record.source.pending)
                .is_some_and(|r| r.id() == case);
            let current = latest
                && record.completed.is_none()
                && record.ended.is_none()
                && match source(&tx, token.store) {
                    Ok(Some(source)) => {
                        Rules::current(&source)? == record.rules
                            && context(&source)? == context(&record.source)?
                    }
                    Ok(None) | Err(Error::UnsupportedState) => false,
                    Err(error) => return Err(error),
                };
            Some(inspection(&tx, record, current)?)
        } else {
            None
        };
        tx.commit()?;
        Ok(result)
    }
}

fn inspection(db: &Connection, record: &Record, current: bool) -> Result<Inspection, Error> {
    completion::check_record(db, record)?;
    let mut value = record.inspect(current)?;
    value.decision = decision::load(db, record)?;
    if let Some(decision) = &value.decision {
        decision::check_receipt(db, decision)?;
    }
    Ok(value)
}
