//! Whole-scope repair proofs. Original source/decision bytes remain independent
//! of terminal case metadata and are linked to the real Apply transaction.
use super::*;
#[path = "data_pin_scope_repair_materialize.rs"]
mod materialization;
const COUPLED_SELECTION: &[u8] = b"phi-pin-scope-repair-selection-v4\0";
/// Selection of a kind-35 v5 coupled source (same layout as v4).
const COUPLED_SELECTION_V5: &[u8] = b"phi-pin-scope-repair-selection-v5\0";
const TERMINAL: &[u8] = b"phi-pin-scope-repair-completed-v1\0";
/// M5 slice S6c: a case that the retirement of a cleanup or a local replace
/// ended while it was still current. The original source bytes, unchanged, and
/// the revision and sequence of the ending transaction. Additive: every earlier
/// kind-35 envelope keeps its bytes and its rule.
const ENDED: &[u8] = b"phi-pin-scope-repair-ended-v1\0";
/// The journal columns of an ended case: format/stage 3, as a completed case
/// has format/stage 2 and an open case stage 1 with its source's format.
pub(super) const ENDED_FORMAT: i64 = 3;
pub(super) const ENDED_STAGE: i64 = 3;
const RETAINED_SELECTION: &[u8] = b"phi-pin-scope-repair-selection-v2\0";
const HISTORY_SELECTION: &[u8] = b"phi-pin-scope-repair-selection-v3\0";
const SELECTION: &[u8] = b"phi-pin-scope-repair-selection-v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Completed {
    pub operation: OperationId,
    pub revision: StoreRevision,
    pub sequence: i64,
    pub digest: [u8; 32],
}
/// The end of a case that no Apply completed (M5 slice S6c). It names the
/// transaction that ended it; the case's evidence stays as it was captured.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ended {
    pub revision: StoreRevision,
    pub sequence: i64,
}
#[derive(Clone)]
pub(in crate::data) struct Completion {
    record: Record,
    decision: decision::Recorded,
}
impl Completion {
    /// Whether the applied case is a kind-35 v5 coupled source, whose
    /// automatic P4 matches are named in a v20/v21 wrapper.
    pub(in crate::data) fn automatic_zero(&self) -> bool {
        self.record.zero == OrdinalZero::Automatic
    }
}
pub(in crate::data::scope_conversion) fn selected_decision(plan: &Plan) -> Option<OperationId> {
    plan.repair.as_ref().map(|r| r.decision.plan.operation())
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let value = self
            .0
            .get(..N)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(invalid)?;
        self.0 = &self.0[N..];
        Ok(value)
    }
    fn field(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(u64::from_be_bytes(self.take()?)).map_err(invalid)?;
        let raw = self.0.get(..n).ok_or(Error::InvalidData)?;
        self.0 = &self.0[n..];
        Ok(raw)
    }
    fn revision(&mut self) -> Result<StoreRevision, Error> {
        StoreRevision::new(i64::from_be_bytes(self.take()?)).map_err(invalid)
    }
    fn previous(&mut self) -> Result<Option<OperationId>, Error> {
        match self.take::<1>()?[0] {
            0 => Ok(None),
            1 => Ok(Some(OperationId::from_bytes(self.take()?))),
            _ => Err(Error::InvalidData),
        }
    }
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes);
}
pub(super) fn wrap(record: &Record) -> Vec<u8> {
    let source = record.encode();
    if let Some(end) = &record.ended {
        let mut out = ENDED.to_vec();
        field(&mut out, &source);
        out.extend(end.revision.get().to_be_bytes());
        out.extend(end.sequence.to_be_bytes());
        return out;
    }
    let Some(done) = &record.completed else {
        return source;
    };
    let mut out = TERMINAL.to_vec();
    field(&mut out, &source);
    out.extend(done.operation.as_bytes());
    out.extend(done.revision.get().to_be_bytes());
    out.extend(done.sequence.to_be_bytes());
    out.extend(done.digest);
    out
}
fn is_source(raw: &[u8]) -> bool {
    raw.starts_with(MAGIC)
        || raw.starts_with(RETAINED_MAGIC)
        || raw.starts_with(HISTORY_MAGIC)
        || raw.starts_with(COUPLED_MAGIC)
        || raw.starts_with(COUPLED_MAGIC_V5)
        || raw.starts_with(COUPLED_MAGIC_V6)
        || raw.starts_with(ORDERED_MAGIC)
}
/// A stored kind-35 envelope: the source and, for a terminal envelope, its
/// completion (stage 2) or its end (stage 3, M5 slice S6c).
pub(super) type Unwrapped<'a> = (&'a [u8], Option<Completed>, Option<Ended>);
pub(super) fn unwrap(raw: &[u8]) -> Result<Unwrapped<'_>, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    if is_source(raw) {
        return Ok((raw, None, None));
    }
    if let Some(body) = raw.strip_prefix(ENDED) {
        let mut r = Reader(body);
        let source = r.field()?;
        if !is_source(source) {
            return Err(Error::InvalidData);
        }
        let end = Ended {
            revision: r.revision()?,
            sequence: i64::from_be_bytes(r.take()?),
        };
        if !r.0.is_empty() || end.sequence < 1 {
            return Err(Error::InvalidData);
        }
        return Ok((source, None, Some(end)));
    }
    let mut r = Reader(raw.strip_prefix(TERMINAL).ok_or(Error::InvalidData)?);
    let source = r.field()?;
    if !is_source(source) {
        return Err(Error::InvalidData);
    }
    let completed = Completed {
        operation: OperationId::from_bytes(r.take()?),
        revision: r.revision()?,
        sequence: i64::from_be_bytes(r.take()?),
        digest: r.take()?,
    };
    if !r.0.is_empty() || completed.sequence < 1 {
        return Err(Error::InvalidData);
    }
    Ok((source, Some(completed), None))
}
fn original(plan: &Plan, view: StoreRevision, sequence: i64, history: bool) -> Result<Plan, Error> {
    let mut source = plan.clone();
    source.version = 9;
    source.sealed = false;
    source.stamp = None;
    source.wall = 0;
    source.repair = None;
    if !history {
        source.completed_repairs = repair_history::Snapshot::default();
    }
    source.request = source_request(plan.request.store, &plan.pending);
    source.view = view;
    source.sequence = sequence;
    source.after.clear();
    source.allocations.clear();
    // Named matches belong to the completed v20/v21 wrapper, never the source.
    source.named.clear();
    source.runtime.retained = source
        .runtime
        .retained
        .iter()
        .map(|raw| pins::retained::at_view(raw, view))
        .collect::<Result<_, _>>()?;
    Ok(source)
}
pub(in crate::data) fn encode_completion(value: &Completion) -> Vec<u8> {
    let mut out = if !value.record.source.inputs.records.is_empty() {
        let mut out = if value.record.zero == OrdinalZero::Automatic {
            COUPLED_SELECTION_V5
        } else {
            COUPLED_SELECTION
        }
        .to_vec();
        out.push(u8::from(value.record.rules == Rules::RetainedTargets));
        out
    } else if value.record.source.completed_repairs.is_empty() {
        match value.record.rules {
            Rules::Local => SELECTION,
            Rules::RetainedTargets => RETAINED_SELECTION,
        }
        .to_vec()
    } else {
        let mut out = HISTORY_SELECTION.to_vec();
        out.push(u8::from(value.record.rules == Rules::RetainedTargets));
        out
    };
    out.extend(value.record.id().as_bytes());
    out.extend(value.record.digest());
    out.extend(value.record.source.view.get().to_be_bytes());
    out.extend(value.record.source.sequence.to_be_bytes());
    out.push(u8::from(value.record.previous.is_some()));
    if let Some(previous) = value.record.previous {
        out.extend(previous.as_bytes());
    }
    field(&mut out, &value.decision.encode());
    out
}
pub(in crate::data) fn decode_completion(plan: &Plan, raw: &[u8]) -> Result<Completion, Error> {
    let v5 = raw.starts_with(COUPLED_SELECTION_V5);
    let coupled = v5 || raw.starts_with(COUPLED_SELECTION);
    // A selection inside a v22-wrapped body binds an ordered case (the
    // reconstructed source takes the plan's order): a v5 selection in v16/v17
    // a source-v6 case, a v1-v3 selection in v10/v11 a source-v7 case. Without
    // v22 it binds the legacy-order case; a v4 selection never takes v22.
    if coupled == plan.inputs.records.is_empty()
        || (plan.order == scope::allocation::OrdinalOrder::OwnerIdentity && coupled && !v5)
    {
        return Err(Error::InvalidData);
    }
    let has_history = raw.starts_with(HISTORY_SELECTION) || coupled;
    let (rules, body) = if let Some(body) = raw
        .strip_prefix(HISTORY_SELECTION)
        .or_else(|| raw.strip_prefix(COUPLED_SELECTION))
        .or_else(|| raw.strip_prefix(COUPLED_SELECTION_V5))
    {
        if !coupled && plan.completed_repairs.is_empty() {
            return Err(Error::InvalidData);
        }
        match body.split_first() {
            Some((0, rest)) => (Rules::Local, rest),
            Some((1, rest)) => (Rules::RetainedTargets, rest),
            _ => return Err(Error::InvalidData),
        }
    } else if let Some(body) = raw.strip_prefix(SELECTION) {
        (Rules::Local, body)
    } else {
        (
            Rules::RetainedTargets,
            raw.strip_prefix(RETAINED_SELECTION)
                .ok_or(Error::InvalidData)?,
        )
    };
    let mut r = Reader(body);
    let id = OperationId::from_bytes(r.take()?);
    let digest: [u8; 32] = r.take()?;
    let view = r.revision()?;
    let sequence = i64::from_be_bytes(r.take()?);
    let previous = r.previous()?;
    let record = Record {
        rules,
        zero: if v5 {
            OrdinalZero::Automatic
        } else {
            OrdinalZero::Refuse
        },
        source: original(plan, view, sequence, has_history)?,
        previous,
        completed: None,
        ended: None,
    };
    let record = Record::decode_source(&record.encode())?;
    let decision = decision::Recorded::decode(r.field()?, &record)?;
    let value = Completion { record, decision };
    if !r.0.is_empty()
        || value.record.id() != id
        || value.record.digest() != digest
        || encode_completion(&value) != raw
    {
        return Err(Error::InvalidData);
    }
    check(plan, &value)?;
    Ok(value)
}
fn check(plan: &Plan, value: &Completion) -> Result<(), Error> {
    if plan.version
        != value
            .record
            .rules
            .conversion(!value.record.source.inputs.records.is_empty())
        || value.record.completed.is_some()
        || value.record.ended.is_some()
        || value.decision.revision > plan.view
        || value.decision.sequence >= plan.sequence
        || value.decision.plan.operation() == plan.request.operation
        || value.record.id() == plan.request.operation
        || context(&original(
            plan,
            value.record.source.view,
            value.record.source.sequence,
            !value.record.source.completed_repairs.is_empty(),
        )?)? != context(&value.record.source)?
        || decision::Recorded::decode(&value.decision.encode(), &value.record)? != value.decision
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn attach(db: &Connection, plan: &mut Plan) -> Result<bool, Error> {
    let Some(source) = source(db, plan.request.store)? else {
        return Ok(false);
    };
    let records = read_all(db)?;
    let Some(record) = records
        .iter()
        .rev()
        .find(|r| r.source.pending == source.pending)
    else {
        return Ok(false);
    };
    if record.completed.is_some()
        || record.ended.is_some()
        || Rules::current(&source)? != record.rules
        || context(&record.source)? != context(&source)?
    {
        return Ok(false);
    }
    let Some(decision) = decision::load(db, record)? else {
        return Ok(false);
    };
    decision::check_receipt(db, &decision)?;
    if plan.before != source.before
        || plan.inventory != source.inventory
        || plan.pending != source.pending
        || plan.inputs != source.inputs
        || plan.remote_decision != source.remote_decision
    {
        return Err(Error::InvalidData);
    }
    plan.version = record
        .rules
        .conversion(!record.source.inputs.records.is_empty());
    plan.runtime = source.runtime;
    // A decided case applies in the order it was diagnosed in.
    plan.order = record.source.order;
    let value = Completion {
        record: record.clone(),
        decision,
    };
    check(plan, &value)?;
    let mut terminal = record.clone();
    terminal.completed = Some(Completed {
        operation: plan.request.operation,
        revision: plan.view.next().map_err(invalid)?,
        sequence: plan.sequence,
        digest: [0; 32],
    });
    if terminal.stored().len() > wire::MAX_MESSAGE_BYTES {
        return Ok(false);
    }
    plan.repair = Some(Box::new(value));
    Ok(true)
}
fn completed(plan: &Plan) -> Result<Completed, Error> {
    Ok(Completed {
        operation: plan.request.operation,
        revision: plan.view.next().map_err(invalid)?,
        sequence: plan.sequence,
        digest: Sha256::digest(history::encode(plan)).into(),
    })
}
fn proof(db: &Connection, plan: &Plan, terminal: bool) -> Result<Record, Error> {
    let value = plan.repair.as_ref().ok_or(Error::InvalidData)?;
    check(plan, value)?;
    let records = read_all(db)?;
    let record = records
        .iter()
        .find(|r| r.id() == value.record.id())
        .ok_or(Error::InvalidData)?;
    let expected = if terminal {
        Some(completed(plan)?)
    } else {
        None
    };
    if record.encode() != value.record.encode()
        || record.completed != expected
        || record.ended.is_some()
        || records
            .iter()
            .rev()
            .filter(|r| r.source.sequence < plan.sequence)
            .find(|r| r.source.pending == record.source.pending)
            .is_none_or(|r| r.id() != record.id())
        || decision::load(db, record)?.as_ref() != Some(&value.decision)
    {
        return Err(Error::InvalidData);
    }
    decision::check_receipt(db, &value.decision)?;
    Ok(record.clone())
}
pub(in crate::data) fn verify_pending(db: &Connection, plan: &Plan) -> Result<(), Error> {
    proof(db, plan, false).map(|_| ())
}
pub(in crate::data) fn verify_history(db: &Connection, plan: &Plan) -> Result<(), Error> {
    proof(db, plan, true).map(|_| ())
}
pub(in crate::data) fn finish(db: &Connection, plan: &Plan) -> Result<(), Error> {
    let mut record = proof(db, plan, false)?;
    record.completed = Some(completed(plan)?);
    let raw = record.stored();
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    if db.execute("UPDATE lifecycle_journals SET format_version=2,stage=2,evidence=?,decision_digest=? WHERE kind=35 AND operation_uuid=? AND format_version=? AND stage=1 AND decision_digest=?",params![raw,Sha256::digest(record.stored()).as_slice(),record.id().as_bytes().as_slice(),record.pending_format(),record.digest().as_slice()])?!=1 {return Err(Error::RecoveryRequired)}
    Ok(())
}
pub(super) fn check_record(db: &Connection, record: &Record) -> Result<(), Error> {
    let Some(done) = &record.completed else {
        return Ok(());
    };
    let Some((plan, digest)) = history::by_operation(db, done.operation)? else {
        return Err(Error::InvalidData);
    };
    if plan.version
        != record
            .rules
            .conversion(!record.source.inputs.records.is_empty())
        || completed(&plan)? != *done
        || digest != done.digest
        || plan
            .repair
            .as_ref()
            .is_none_or(|c| c.record.encode() != record.encode())
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
/// The recorded decision is checked against the original plan; the merged
/// view (held updates of claimed sources already merged)
/// supplies the source images, cursors and remaining input.
pub(in crate::data::scope_conversion) fn materialize_merged(
    plan: &Plan,
    merged: &Plan,
    stamp: Option<i64>,
) -> Result<Materialization, Error> {
    let value = plan.repair.as_ref().ok_or(Error::InvalidData)?;
    check(plan, value)?;
    materialization::materialize(merged, stamp, value)
}
pub(in crate::data::scope_conversion) fn materialize(
    plan: &Plan,
    stamp: Option<i64>,
) -> Result<Materialization, Error> {
    let value = plan.repair.as_ref().ok_or(Error::InvalidData)?;
    check(plan, value)?;
    materialization::materialize(plan, stamp, value)
}
