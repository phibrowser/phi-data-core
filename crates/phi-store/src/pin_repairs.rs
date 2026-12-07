//! Immutable pending repair records. No live rows/cursors are adopted or resolved.
//! The account worker owns the surrounding transaction, authority and closed-view
//! admission. Local command gates admit a validated subset of pending evidence;
//! opaque context and publication still require their own handlers. Stable-scope
//! application retains original evidence and both decision/completion receipts.
#[path = "pin_repair_codec.rs"]
pub(crate) mod codec;
#[path = "pin_repair_cursor.rs"]
pub(crate) mod cursor;
#[path = "pin_repair_owner_gate.rs"]
pub(crate) mod owner_gate;
#[path = "pin_repair_replacement.rs"]
mod replacement;
#[path = "pin_repair_resolution.rs"]
mod resolution;
use crate::{pin_evidence, schema};
use phi_core::{
    ids::*,
    pin_identity::{self, Key, allocation as a, components as c},
};
pub use replacement::Superseded;
pub(crate) use replacement::{
    complete_successor, has_first_arrival, has_newer_arrival, supersede_in_page,
};
pub(crate) use resolution::high_water as evidence_high_water;
pub(crate) use resolution::record_high_water;
pub use resolution::{
    ArrivalOrigin, PhysicalScope, PhysicalScopeChoice, PriorCursor, Resolved, ResolvedArrival,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum EvidenceKind {
    Cursor,
    PreparedRequest,
    IncomingPayload,
    IncomingEnvelope,
    Reservation,
    Page,
}
/// Exact public evidence from the admitted staged view. Authentication tokens,
/// private keys and recovery codes never belong here. Keys identify the original
/// record; incoming payload/envelope keys use `arrival_key`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub key: Vec<u8>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    store: StoreId,
    case: OperationId,
    view: StoreRevision,
    component: c::Component,
    evidence: Vec<Evidence>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordError {
    Format,
    Truncated,
    Encoding,
    NonCanonical,
    InvalidPlan,
    InvalidImage,
    MissingEvidence,
}
impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid pin repair record: {self:?}")
    }
}
impl std::error::Error for RecordError {}

impl Record {
    pub fn new(
        store: StoreId,
        case: OperationId,
        view: StoreRevision,
        component: c::Component,
        evidence: Vec<Evidence>,
    ) -> Result<Self, RecordError> {
        Self::assemble(store, case, view, component, evidence, true)
    }
    pub(crate) fn allocation_evidence(
        store: StoreId,
        case: OperationId,
        view: StoreRevision,
        component: c::Component,
        evidence: Vec<Evidence>,
    ) -> Result<Self, RecordError> {
        Self::assemble(store, case, view, component, evidence, false)
    }
    fn assemble(
        store: StoreId,
        case: OperationId,
        view: StoreRevision,
        mut component: c::Component,
        mut evidence: Vec<Evidence>,
        repair: bool,
    ) -> Result<Self, RecordError> {
        component.pins.sort_by_key(|p| p.allocation.candidate);
        component.sources.sort_by(|a, b| a.row.cmp(&b.row));
        component.bindings.sort_by_key(|b| b.candidate);
        for binding in &mut component.bindings {
            binding.sources.sort();
        }
        component.external.sort();
        component.external.dedup();
        evidence.sort();
        evidence.dedup();
        let record = Self {
            store,
            case,
            view,
            component,
            evidence,
        };
        record.validate_contents(repair)?;
        Ok(record)
    }
    pub fn store(&self) -> StoreId {
        self.store
    }
    pub fn case(&self) -> OperationId {
        self.case
    }
    pub fn view(&self) -> StoreRevision {
        self.view
    }
    pub fn component(&self) -> &c::Component {
        &self.component
    }
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }
    pub fn context(&self) -> &a::Context {
        &self.component.pins[0].allocation.context
    }
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    fn has_alias_arrivals(&self) -> bool {
        self.component
            .pins
            .iter()
            .any(|p| p.arrivals.iter().any(|a| a.key != p.allocation.target))
    }

    /// Evidence-bound source for an explicit first association. Aliases alone
    /// are never an association: the original allocation and complete binding
    /// must identify one unchanged physical source under the exact same owner.
    pub(crate) fn unclaimed_source(&self, arrival: &a::Arrival) -> Option<&c::RowEvidence> {
        if let Some(source) = self
            .component
            .sources
            .iter()
            .find(|s| s.identity == arrival.key)
        {
            return Some(source);
        }
        let mut sources = self
            .component
            .sources
            .iter()
            .filter(|s| pin_identity::conflicts(&s.identity, &arrival.key));
        let source = sources.next()?;
        if sources.next().is_some() || source.identity.owner() != arrival.key.owner() {
            return None;
        }
        let bound = self.component.pins.iter().any(|pin| {
            let a = &pin.allocation;
            pin.arrivals.contains(arrival)
                && a.ordinal == 0
                && a.target == source.identity
                && a.source_identity == source.identity
                && a.row == source.row
                && a.source_row == source.row
                && a.source_revision == source.revision
                && a.members.len() == 1
                && self
                    .component
                    .bindings
                    .iter()
                    .any(|b| b.candidate == a.candidate && b.sources == [source.row.clone()])
        });
        // Several distinct incoming identities cannot consume one physical
        // source, even when each separately resembles its local lineage.
        let competing = self
            .component
            .pins
            .iter()
            .flat_map(|p| &p.arrivals)
            .any(|a| a.key != arrival.key && pin_identity::conflicts(&a.key, &source.identity));
        (bound && !competing).then_some(source)
    }

    fn validate_contents(&self, repair: bool) -> Result<(), RecordError> {
        let bad = RecordError::InvalidPlan;
        let component = &self.component;
        if component.pins.is_empty()
            || component.sources.is_empty()
            || (repair == component.reasons.is_empty())
        {
            return Err(bad);
        }
        let mut sources = BTreeMap::new();
        for source in &component.sources {
            let decoded = pin_evidence::decode_original(&source.original)
                .map_err(|_| RecordError::InvalidImage)?;
            if decoded.row() != source.row.as_str()
                || decoded.revision() != source.revision
                || source.revision > self.view
                || decoded.comparable() != source.comparable
                || sources.insert(source.row.clone(), source).is_some()
            {
                return Err(RecordError::InvalidImage);
            }
            use rusqlite::types::ValueRef;
            for (id, expected) in [
                (4, ValueRef::Text(source.signature.parts().0.as_bytes())),
                (5, ValueRef::Text(source.signature.parts().1.as_bytes())),
                (
                    21,
                    source
                        .partner
                        .as_ref()
                        .map_or(ValueRef::Null, |p| ValueRef::Text(p.as_str().as_bytes())),
                ),
            ] {
                if decoded
                    .pin()
                    .iter()
                    .find(|c| c.id() == id)
                    .map(|c| c.value())
                    != Some(expected)
                {
                    return Err(RecordError::InvalidImage);
                }
            }
        }
        let mut members = BTreeMap::new();
        let mut representatives = BTreeSet::new();
        for pin in &component.pins {
            let allocation = &pin.allocation;
            let first = allocation.members.first().ok_or(bad)?;
            if allocation.context != *self.context()
                || allocation.rule_version != a::RULE_VERSION
                || (
                    allocation.candidate,
                    &allocation.row,
                    &allocation.source_row,
                    allocation.source_revision,
                    &allocation.source_identity,
                    &allocation.base,
                ) != (
                    first.id,
                    &first.row,
                    &first.source_row,
                    first.source_revision,
                    &first.source_identity,
                    &first.base,
                )
                || !representatives.insert(allocation.candidate)
                || (repair && pin.match_arrival.is_some())
            {
                return Err(bad);
            }
            let target = if allocation.ordinal == 0 {
                allocation.base.clone()
            } else {
                Key::new(
                    pin_identity::derived_lineage(
                        &pin_identity::local_lineage_key(allocation.base.lineage()),
                        allocation.ordinal,
                    )
                    .as_str()
                    .to_owned(),
                    allocation.base.owner().clone(),
                )
                .map_err(|_| bad)?
            };
            if allocation.target != target {
                return Err(bad);
            }
            for member in &allocation.members {
                let source = sources.get(&member.source_row).ok_or(bad)?;
                if members.insert(member.id, member).is_some()
                    || member.base != allocation.base
                    || member.source_revision > self.view
                    || ((member.source_revision != source.revision
                        || member.source_identity != source.identity
                        || !member.signature.equivalent(&source.signature))
                        && !component.reasons.contains(&c::Reason::ChangedSource))
                {
                    return Err(bad);
                }
            }
        }
        let mut bindings = BTreeSet::new();
        for binding in &component.bindings {
            let member = members.get(&binding.candidate).ok_or(bad)?;
            if !bindings.insert(binding.candidate)
                || !binding.sources.contains(&member.source_row)
                || binding.sources.windows(2).any(|p| p[0] == p[1])
                || binding.sources.iter().any(|id| !sources.contains_key(id))
            {
                return Err(bad);
            }
        }
        if bindings.len() != members.len()
            || component.external.iter().any(|e| {
                e.source.is_empty() || e.original.is_empty() || !sources.contains_key(&e.target)
            })
        {
            return Err(bad);
        }
        let mut evidence = BTreeMap::new();
        for item in &self.evidence {
            if item.key.is_empty()
                || item.bytes.is_empty()
                || evidence
                    .insert((item.kind, item.key.clone()), &item.bytes)
                    .is_some()
            {
                return Err(RecordError::MissingEvidence);
            }
            if item.kind == EvidenceKind::Cursor && cursor::recognized(&item.bytes) {
                cursor::decode_bound(self, item)?;
            }
        }
        for pin in &component.pins {
            if pin
                .partner_candidate
                .is_some_and(|id| !representatives.contains(&id))
            {
                return Err(bad);
            }
            for arrival in &pin.arrivals {
                if arrival.version.get() == 0
                    || (arrival.key != pin.allocation.target
                        && (!pin_identity::conflicts(&arrival.key, &pin.allocation.target)
                            || !component
                                .reasons
                                .contains(&c::Reason::Allocation(a::Reason::ClientTagAlias))))
                {
                    return Err(bad);
                }
                let key = arrival_key(arrival);
                let payload = evidence
                    .get(&(EvidenceKind::IncomingPayload, key.clone()))
                    .ok_or(RecordError::MissingEvidence)?;
                if !evidence.contains_key(&(EvidenceKind::IncomingEnvelope, key))
                    || <[u8; 32]>::from(Sha256::digest(payload)) != arrival.payload_digest
                {
                    return Err(RecordError::MissingEvidence);
                }
                // The outer envelope stays exact opaque evidence; crypto/transport
                // authentication belongs to M3/M4 admission, not this journal.
                let seed = pin_identity::Seed::new((*payload).clone())
                    .map_err(|_| RecordError::MissingEvidence)?;
                let Some(phi_core::wire::EntityKind::PinTab(p)) = &seed.entity().kind else {
                    return Err(bad);
                };
                let signature = a::Signature::new(
                    p.title.as_ref().map_or("", |v| v.str()).into(),
                    p.url.as_ref().map_or("", |v| v.str()).into(),
                    p.split_partner_uuid.as_ref().map(|v| v.str().to_owned()),
                );
                if seed.key() != &arrival.key || !signature.equivalent(&arrival.signature) {
                    return Err(RecordError::MissingEvidence);
                }
            }
        }
        Ok(())
    }
}

/// Exact tuple + server ID + version, length framed independently of native tags.
pub fn arrival_key(arrival: &a::Arrival) -> Vec<u8> {
    let mut out = Vec::new();
    for field in [
        arrival.key.encode(),
        arrival.server_id.as_str().as_bytes().to_vec(),
    ] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(&field);
    }
    out.extend_from_slice(&arrival.version.get().to_be_bytes());
    out
}

#[derive(Debug)]
pub enum Error {
    Record(RecordError),
    Schema,
    Storage(rusqlite::Error),
    /// Typed historical scope admission preserves operational read errors.
    ScopeDependency(Box<crate::data::Error>),
    WrongStore,
    StaleEvidence,
    CaseConflict,
    UnsupportedState,
    Exhausted,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pin repair storage failed")
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pending {
    pub record: Record,
    pub created_sequence: StorageSequence,
    /// Recorded choices still gate the case until a validated application.
    pub decision: Option<RecordedDecision>,
    /// Completed cases retain both receipts and original evidence for recovery.
    pub resolved: Option<Resolved>,
    /// Replacement is not successful application. Original evidence and choices remain.
    pub superseded: Option<Superseded>,
    /// Status 5: the Store recorded and applied its own decision (a
    /// settlement). `decision` then carries the Store's plan with the
    /// completion's revision and sequence, and `resolved` the completion.
    pub settled: bool,
    /// Status 6: a cleanup ended the case while it was still open (M5 slice
    /// S3); its rows were kept and nothing of it was applied.
    pub ended: Option<Ended>,
}
impl Pending {
    pub fn is_pending(&self) -> bool {
        self.resolved.is_none() && self.superseded.is_none() && self.ended.is_none()
    }
}
/// The end of an open case by the retirement of a cleanup (status 6, M5
/// slice S3; the design is the implementer's): the retirement's revision and
/// storage sequence. A host decision that was recorded and not applied is
/// kept as evidence and dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ended {
    pub revision: StoreRevision,
    pub sequence: StorageSequence,
}

/// A coherent, read-only result, not a cursor update or resolution receipt.
/// Application must revalidate this view and commit the whole component/page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArrivalPreview {
    pub case: OperationId,
    pub evidence_digest: [u8; 32],
    pub view: StoreRevision,
    pub generation: Generation,
    pub arrivals: Vec<PreviewedArrival>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviewedArrival {
    pub arrival: a::Arrival,
    pub disposition: ArrivalDisposition,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArrivalDisposition {
    /// A candidate result for an already established claim. It does not imply
    /// that split/reference dependencies or the repair component can commit.
    Merge {
        row: LocalTabId,
        row_revision: StoreRevision,
        result: Box<pin_identity::projection::Merged>,
    },
    Superseded,
    Retained(ArrivalHold),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArrivalHold {
    UnestablishedIdentity,
    ServerAssociationChanged,
    ContradictoryVersion,
    UnsupportedPayload,
    UnprojectableLocal,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedDecision {
    pub plan: pin_identity::resolution::Plan,
    pub expected_revision: Option<StoreRevision>,
    pub revision: StoreRevision,
    pub sequence: StorageSequence,
}
impl RecordedDecision {
    pub fn request(&self) -> phi_core::commands::Request {
        phi_core::commands::Request {
            store: self.plan.store(),
            operation: self.plan.operation(),
            expected_revision: self.expected_revision,
            command: phi_core::commands::Command::RecordPinRepairDecision(
                self.plan.decision().clone(),
            ),
        }
    }
    pub fn outcome(&self) -> phi_core::commands::Outcome {
        phi_core::commands::Outcome::PinRepairDecisionRecorded {
            revision: self.revision,
            case: self.plan.decision().case,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Staged {
    pub revision: StoreRevision,
    pub sequence: StorageSequence,
    pub replay: bool,
}

fn read_unlinked(db: &Connection, case: OperationId) -> Result<Option<Pending>, Error> {
    type Row = (
        i64,
        i64,
        i64,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        i64,
        Vec<u8>,
    );
    let row:Option<Row> = db.query_row("SELECT scope_generation,reason,status,evidence_digest,resolution_digest,resolution_operation,created_sequence,case_record FROM pin_identity_repairs WHERE operation_uuid=?", [case.as_bytes().as_slice()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;
    row.map(|(generation,reason,status,digest,resolution,operation,sequence,bytes)| {
        if reason != 1 { return Err(Error::UnsupportedState); }
        let settled = status == 5;
        let mut ended = None;
        let (record, decision, resolved, superseded) = match status {
            6 if operation.is_none() => {
                let (record, decision, end) = codec::decode_ended(&bytes).map_err(Error::Record)?;
                if resolution.as_deref()!=Some(<[u8;32]>::from(Sha256::digest(&bytes)).as_slice()) {
                    return Err(Error::Record(RecordError::InvalidPlan));
                }
                ended = Some(end);
                (record, decision, None, None)
            },
            5 => {
                // Slice S5: a member's case of a split of three or four panes
                // is checked with its siblings, the other settled cases.
                let siblings = || -> Result<Vec<Vec<u8>>, RecordError> {
                    let mut q = db
                        .prepare("SELECT case_record FROM pin_identity_repairs WHERE status=5 ORDER BY operation_uuid")
                        .map_err(|_| RecordError::InvalidPlan)?;
                    q.query_map([], |r| r.get::<_, Vec<u8>>(0))
                        .and_then(|rows| rows.collect())
                        .map_err(|_| RecordError::InvalidPlan)
                };
                let (record, decision, resolved) = codec::decode_settlement_with(&bytes, siblings).map_err(Error::Record)?;
                if resolution.as_deref()!=Some(<[u8;32]>::from(Sha256::digest(&bytes)).as_slice())
                    || operation.as_deref()!=Some(decision.plan.operation().as_bytes().as_slice()) {return Err(Error::Record(RecordError::InvalidPlan));}
                (record, Some(decision), Some(resolved), None)
            },
            0 if resolution.is_none() && operation.is_none() => (Record::decode(&bytes).map_err(Error::Record)?, None, None, None),
            1 => {
                let (record, decision) = RecordedDecision::decode(&bytes).map_err(Error::Record)?;
                if resolution.as_deref()!=Some(<[u8;32]>::from(Sha256::digest(&bytes)).as_slice())
                    || operation.as_deref()!=Some(decision.plan.operation().as_bytes().as_slice()) {return Err(Error::Record(RecordError::InvalidPlan));}
                (record, Some(decision), None, None)
            },
            2 | 4 => {
                let (record, decision, resolved) = Resolved::decode(&bytes).map_err(Error::Record)?;
                if (status == 4) != resolved.physical_scope.is_some() {
                    return Err(Error::Record(RecordError::InvalidPlan));
                }
                if resolution.as_deref()!=Some(<[u8;32]>::from(Sha256::digest(&bytes)).as_slice())
                    || operation.as_deref()!=Some(resolved.operation.as_bytes().as_slice()) {return Err(Error::Record(RecordError::InvalidPlan));}
                (record, Some(decision), Some(resolved), None)
            },
            3 if operation.is_none() => {
                let (record, decision, superseded) = Superseded::decode(&bytes).map_err(Error::Record)?;
                if resolution.as_deref()!=Some(<[u8;32]>::from(Sha256::digest(&bytes)).as_slice()) {
                    return Err(Error::Record(RecordError::InvalidPlan));
                }
                (record, decision, None, Some(superseded))
            },
            _ => return Err(Error::UnsupportedState),
        };
        if record.case != case || generation != record.context().generation.get() || digest.as_slice() != record.digest() { return Err(Error::Record(RecordError::InvalidPlan)); }
        let (store, view, current):(Vec<u8>,i64,i64) = db.query_row("SELECT store_uuid,view_revision,storage_commit_sequence FROM store_meta WHERE singleton=1",[],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        if store != record.store.as_bytes() { return Err(Error::WrongStore); }
        if sequence <= 0 || sequence > current || record.view.get() >= view { return Err(Error::StaleEvidence); }
        if let Some(end) = &ended
            && (end.sequence.get() <= sequence || end.sequence.get() > current || end.revision.get() > view
                || decision.as_ref().is_some_and(|d| end.sequence <= d.sequence || end.revision <= d.revision)) {
            return Err(Error::StaleEvidence);
        }
        if settled {
            // One transaction: no decision receipt, no completion receipt. A
            // command receipt under the derived operation is foreign.
            let resolved = resolved.as_ref().ok_or(Error::StaleEvidence)?;
            if resolved.sequence.get() <= sequence || resolved.sequence.get() > current || resolved.revision.get() > view {
                return Err(Error::StaleEvidence);
            }
            if db.query_row("SELECT EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?)",[resolved.operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
                return Err(Error::Record(RecordError::InvalidPlan));
            }
            // Slice S6a: a settlement applied under a pending scope choice
            // keeps its fence, whose original choice is checked as a status-4
            // completion's is.
            if let Some(scope) = &resolved.physical_scope {
                crate::data::pin_scope::physical_repair::validate(db, scope)
                    .map_err(|error| Error::ScopeDependency(Box::new(error)))?;
            }
        } else if let Some(decision) = &decision {
            if decision.sequence.get() <= sequence || decision.sequence.get() > current
                || decision.revision.get() <= record.view.get().saturating_add(1) || decision.revision.get()>view
                || decision.expected_revision.is_some_and(|r|r.get()!=decision.revision.get()-1) {return Err(Error::StaleEvidence);}
            type Receipt=(Vec<u8>,i64,i64,Vec<u8>,i64,i64);
            let receipt:Option<Receipt>=db.query_row("SELECT command_digest,status,result_version,result,committed_revision,committed_sequence FROM command_receipts WHERE operation_uuid=?",[decision.plan.operation().as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
            if receipt != Some((decision.request().digest().to_vec(),1,1,decision.outcome().encode(),decision.revision.get(),decision.sequence.get())) {return Err(Error::Record(RecordError::InvalidPlan));}
        }
        if let Some(resolved) = resolved.as_ref().filter(|_| !settled) {
            if let Some(scope) = &resolved.physical_scope {
                crate::data::pin_scope::physical_repair::validate(db, scope)
                    .map_err(|error| Error::ScopeDependency(Box::new(error)))?;
            }
            let decision = decision.as_ref().ok_or(Error::StaleEvidence)?;
            if resolved.sequence.get() <= decision.sequence.get() || resolved.sequence.get() > current
                || resolved.revision <= decision.revision || resolved.revision.get() > view
                || resolved.expected_revision.is_some_and(|r| r.get()!=resolved.revision.get()-1) {return Err(Error::StaleEvidence);}
            type Receipt=(Vec<u8>,i64,i64,Vec<u8>,i64,i64);
            let receipt:Option<Receipt>=db.query_row("SELECT command_digest,status,result_version,result,committed_revision,committed_sequence FROM command_receipts WHERE operation_uuid=?",[resolved.operation.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
            if receipt!=Some((resolved.request(&record,decision).digest().to_vec(),1,1,resolved.outcome(record.case()).encode(),resolved.revision.get(),resolved.sequence.get())) {return Err(Error::Record(RecordError::InvalidPlan));}
        }
        if let Some(link) = &superseded
            && (link.sequence.get() <= sequence || link.sequence.get() > current || link.revision.get() > view) {
            return Err(Error::StaleEvidence);
        }
        // v1 has one authoritative complete record, not a second independently
        // mutable normalized representation. Future formats must migrate explicitly.
        if db.query_row("SELECT EXISTS(SELECT 1 FROM pin_repair_candidates WHERE operation_uuid=?)",[case.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? { return Err(Error::UnsupportedState); }
        Ok(Pending {record, created_sequence:StorageSequence::new(sequence).map_err(|_| Error::StaleEvidence)?, decision, resolved, superseded, settled, ended})
    }).transpose()
}
/// Follow links iteratively: malformed history cannot recurse or hide a broken successor.
pub(crate) fn read(db: &Connection, case: OperationId) -> Result<Option<Pending>, Error> {
    let Some(root) = read_unlinked(db, case)? else {
        return Ok(None);
    };
    let mut current = root.clone();
    while let Some(link) = &current.superseded {
        let next = read_unlinked(db, link.successor)?.ok_or(Error::StaleEvidence)?;
        replacement::validate_link(&current, &next)?;
        // validate_link strictly advances the creation sequence, excluding cycles.
        current = next;
    }
    Ok(Some(root))
}

pub fn inspect(db: &Transaction<'_>, case: OperationId) -> Result<Option<Pending>, Error> {
    schema::verify_data(db).map_err(|_| Error::Schema)?;
    read(db, case)
}

/// Enumerate every record in the caller's already schema-validated account view.
/// A malformed or unsupported case may never disappear from command admission.
pub(crate) fn pending_in_view(db: &Connection) -> Result<Vec<Pending>, Error> {
    let ids = db
        .prepare("SELECT operation_uuid FROM pin_identity_repairs ORDER BY operation_uuid")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let records: Vec<Pending> = ids
        .into_iter()
        .map(|bytes| {
            let case =
                OperationId::from_bytes(bytes.try_into().map_err(|_| Error::UnsupportedState)?);
            read_unlinked(db, case)?.ok_or(Error::StaleEvidence)
        })
        .collect::<Result<_, Error>>()?;
    let indexed: BTreeMap<_, _> = records.iter().map(|p| (p.record.case(), p)).collect();
    for old in &records {
        if let Some(link) = &old.superseded {
            replacement::validate_link(
                old,
                indexed.get(&link.successor).ok_or(Error::StaleEvidence)?,
            )?;
        }
    }
    Ok(records)
}
pub(crate) fn has_pending_in_view(db: &Connection) -> Result<bool, Error> {
    Ok(pending_in_view(db)?.iter().any(Pending::is_pending))
}

/// Stage one immutable pending component and its storage/view revision inside
/// an account-owned outer transaction. A savepoint rolls back all local changes
/// on error, even if the caller subsequently commits unrelated outer work.
/// Outer commit and control checkpoint handling are still the worker's duty.
/// This does not commit a page marker, scope conversion, match or resolution.
pub fn stage(db: &mut Transaction<'_>, record: &Record) -> Result<Staged, Error> {
    stage_batch(db, std::slice::from_ref(record))
}
/// All components of one admitted view share a single revision and sequence.
/// Replays must find every requested case intact; a partly present batch is not
/// silently completed from a changed view.
pub fn stage_batch(db: &mut Transaction<'_>, records: &[Record]) -> Result<Staged, Error> {
    stage_with(db, records, |_, _| Ok(()))
}
#[cfg(test)]
pub(crate) fn stage_failure(
    db: &mut Transaction<'_>,
    record: &Record,
    sqlite: bool,
) -> Result<Staged, Error> {
    stage_with(db, std::slice::from_ref(record), |db, _| {
        if sqlite {
            db.execute_batch("CREATE TEMP TRIGGER repair_test_abort BEFORE UPDATE ON store_meta BEGIN SELECT RAISE(ABORT,'synthetic repair failure'); END;")?;
            Ok(())
        } else {
            Err(Error::Storage(rusqlite::Error::InvalidQuery))
        }
    })
}
#[cfg(test)]
pub(crate) fn stage_batch_failure(
    db: &mut Transaction<'_>,
    records: &[Record],
    index: usize,
) -> Result<Staged, Error> {
    stage_with(db, records, |_, at| {
        if at == index {
            Err(Error::Storage(rusqlite::Error::InvalidQuery))
        } else {
            Ok(())
        }
    })
}
fn prepare_batch(db: &Connection, records: &[Record]) -> Result<Staged, Error> {
    let record = records.first().ok_or(Error::CaseConflict)?;
    let mut cases = BTreeSet::new();
    let mut candidates = BTreeSet::new();
    let mut originals = BTreeMap::new();
    let mut replayed = Vec::new();
    for item in records {
        // Shared structural framing also serves allocation evidence internally.
        // Only an actual unresolved repair may enter this pending-case journal.
        item.validate_contents(true).map_err(Error::Record)?;
        if item.store != record.store
            || item.view != record.view
            || item.context() != record.context()
            || !cases.insert(item.case)
        {
            return Err(Error::CaseConflict);
        }
        for candidate in item
            .component
            .pins
            .iter()
            .flat_map(|p| &p.allocation.members)
        {
            if !candidates.insert(candidate.id) {
                return Err(Error::CaseConflict);
            }
        }
        for source in &item.component.sources {
            if originals
                .insert(source.row.clone(), &source.original)
                .is_some_and(|old| old != &source.original)
            {
                return Err(Error::CaseConflict);
            }
        }
        if let Some(previous) = read(db, item.case)? {
            if previous.record != *item {
                return Err(Error::CaseConflict);
            }
            replayed.push(previous.created_sequence);
        }
    }
    if let Some(&sequence) = replayed.first() {
        if replayed.len() != records.len() || replayed.iter().any(|s| *s != sequence) {
            return Err(Error::CaseConflict);
        }
        return Ok(Staged {
            revision: record.view.next().map_err(|_| Error::Exhausted)?,
            sequence,
            replay: true,
        });
    }
    let (store, view, sequence): (Vec<u8>, i64, i64) = db.query_row(
        "SELECT store_uuid,view_revision,storage_commit_sequence FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if store != record.store.as_bytes() {
        return Err(Error::WrongStore);
    }
    let generation: i64 = db.query_row(
        "SELECT scope_generation FROM data_settings WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if view != record.view.get() || generation != record.context().generation.get() {
        return Err(Error::StaleEvidence);
    }
    let source_ids: Vec<_> = originals.keys().cloned().collect();
    let captured = pin_evidence::capture_in_view(db, record.store, record.view, &source_ids)
        .map_err(|_| Error::StaleEvidence)?;
    // Slice S6i: a source that a successor record carries over from its
    // stored case may have moved since (its place and the write's
    // bookkeeping); every other cell must be the recorded one. A record that a
    // page stages was captured in the same transaction, and the page's
    // landing protects its rows whole, so it is still exact.
    if captured.iter().any(|a| {
        originals
            .get(&a.row)
            .is_none_or(|original| !pin_evidence::same_but_place(original, &a.original))
    }) {
        return Err(Error::StaleEvidence);
    }
    owner_gate::require_available(db, records)?;
    for record in records {
        for item in record
            .evidence()
            .iter()
            .filter(|e| e.kind == EvidenceKind::Cursor && cursor::recognized(&e.bytes))
        {
            if !cursor::current_matches(db, record, item)? {
                return Err(Error::StaleEvidence);
            }
        }
    }
    let revision = record.view.next().map_err(|_| Error::Exhausted)?;
    let sequence = sequence
        .checked_add(1)
        .and_then(|s| StorageSequence::new(s).ok())
        .ok_or(Error::Exhausted)?;
    Ok(Staged {
        revision,
        sequence,
        replay: false,
    })
}

fn insert_batch(
    db: &Connection,
    records: &[Record],
    staged: &Staged,
    after_case: &mut impl FnMut(&Connection, usize) -> Result<(), Error>,
) -> Result<(), Error> {
    for (index, record) in records.iter().enumerate() {
        db.execute(
            "INSERT INTO pin_identity_repairs(operation_uuid,scope_generation,reason,status,evidence_digest,resolution_digest,resolution_operation,created_sequence,case_record) VALUES(?,?,1,0,?,NULL,NULL,?,?)",
            params![record.case.as_bytes().as_slice(),record.context().generation.get(),record.digest().as_slice(),staged.sequence.get(),record.encode()],
        )?;
        after_case(db, index)?;
    }
    Ok(())
}

/// The already admitted page transaction owns its sole revision/sequence update.
/// Call only after its other writers finish: the new records become readable
/// when that outer transaction advances the header and validates the whole store.
/// Any error must roll back the outer page, including its marker and raw ledger.
pub(crate) fn stage_in_page(
    db: &Connection,
    records: &[Record],
    mut after_case: impl FnMut(&Connection, usize) -> Result<(), Error>,
) -> Result<Staged, Error> {
    if db.is_autocommit() {
        return Err(Error::StaleEvidence);
    }
    let staged = prepare_batch(db, records)?;
    if !staged.replay {
        insert_batch(db, records, &staged, &mut after_case)?;
    }
    Ok(staged)
}

fn stage_with(
    db: &mut Transaction<'_>,
    records: &[Record],
    mut after_case: impl FnMut(&Connection, usize) -> Result<(), Error>,
) -> Result<Staged, Error> {
    schema::verify_data(db).map_err(|_| Error::Schema)?;
    let staged = prepare_batch(db, records)?;
    if staged.replay {
        return Ok(staged);
    }
    let mut savepoint = db.savepoint()?;
    let write = (|| {
        insert_batch(&savepoint, records, &staged, &mut after_case)?;
        if savepoint.execute("UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1 AND view_revision=? AND storage_commit_sequence=?",params![staged.revision.get(),staged.sequence.get(),staged.revision.get()-1,staged.sequence.get()-1])? != 1 {return Err(Error::StaleEvidence)}
        Ok(())
    })();
    if let Err(error) = write {
        savepoint.rollback()?;
        savepoint.commit()?;
        return Err(error);
    }
    savepoint.commit()?;
    Ok(staged)
}
