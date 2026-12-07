//! Separate local-domain decisions; their receipt never claims a scope change.
use super::*;
use phi_core::pins::scope::repair::{self as choices, Decision};
const RETAINED_MAGIC: &[u8] = b"phi-pin-scope-repair-decision-v2\0";
const MAGIC: &[u8] = b"phi-pin-scope-repair-decision-v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recorded {
    pub plan: choices::Plan,
    pub expected_revision: Option<StoreRevision>,
    pub revision: StoreRevision,
    pub sequence: i64,
}
impl Recorded {
    fn format(&self) -> i64 {
        if self.plan.retained_targets().is_empty() {
            1
        } else {
            2
        }
    }
    fn request(&self) -> Request {
        Request {
            store: self.plan.store(),
            operation: self.plan.operation(),
            expected_revision: self.expected_revision,
            command: Command::RecordPinRepairDecision(self.plan.decision().clone()),
        }
    }
    fn outcome(&self) -> Outcome {
        Outcome::PinRepairDecisionRecorded {
            revision: self.revision,
            case: self.plan.decision().case,
        }
    }
    fn id(&self) -> OperationId {
        let mut h = Sha256::new();
        h.update(b"phi-pin-scope-repair-decision-id-v1\0");
        h.update(self.plan.store().as_bytes());
        h.update(self.plan.operation().as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut raw = if self.format() == 1 {
            MAGIC
        } else {
            RETAINED_MAGIC
        }
        .to_vec();
        raw.extend(self.plan.store().as_bytes());
        raw.extend(self.plan.operation().as_bytes());
        raw.push(u8::from(self.expected_revision.is_some()));
        if let Some(revision) = self.expected_revision {
            raw.extend(revision.get().to_be_bytes());
        }
        raw.extend(self.revision.get().to_be_bytes());
        raw.extend(self.sequence.to_be_bytes());
        raw.extend(self.plan.decision().encode());
        raw
    }
    pub(super) fn decode(raw: &[u8], record: &Record) -> Result<Self, Error> {
        if raw.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let magic = match record.rules {
            Rules::Local => MAGIC,
            Rules::RetainedTargets => RETAINED_MAGIC,
        };
        let mut r = Reader(raw.strip_prefix(magic).ok_or(Error::InvalidData)?);
        let store = StoreId::from_bytes(r.take()?);
        let operation = OperationId::from_bytes(r.take()?);
        let expected_revision = match r.take::<1>()?[0] {
            0 => None,
            1 => Some(r.revision()?),
            _ => return Err(Error::InvalidData),
        };
        let revision = r.revision()?;
        let sequence = i64::from_be_bytes(r.take()?);
        let decision = match record.rules {
            Rules::Local => Decision::decode(r.0),
            Rules::RetainedTargets => choices::decode_retained_decision(r.0),
        }
        .map_err(invalid)?;
        let inspection = record.inspect(false)?;
        let plan =
            choice_plan(store, operation, &inspection, &decision, &[], &[]).map_err(invalid)?;
        let result = Self {
            plan,
            expected_revision,
            revision,
            sequence,
        };
        if store != record.source.request.store
            || record
                .source
                .view
                .get()
                .checked_add(1)
                .is_none_or(|v| revision.get() <= v)
            || sequence <= record.source.sequence
            || expected_revision.is_some_and(|r| r.get().checked_add(1) != Some(revision.get()))
            || operation == record.id()
            || operation == record.source.pending.operation
            || result.encode() != raw
        {
            return Err(Error::InvalidData);
        }
        Ok(result)
    }
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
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
    fn revision(&mut self) -> Result<StoreRevision, Error> {
        StoreRevision::new(i64::from_be_bytes(self.take()?)).map_err(invalid)
    }
}
fn choice_plan(
    store: StoreId,
    operation: OperationId,
    case: &Inspection,
    decision: &Decision,
    rows: &[LocalTabId],
    identities: &[choices::LocalIdentity],
) -> Result<choices::Plan, choices::Error> {
    choices::plan(
        store,
        operation,
        choices::Case {
            id: case.case,
            evidence_digest: case.digest,
            transition: case.pending.operation,
            rows: &case.rows,
            staging: &case.staging,
            members: &case.members,
            retained_targets: &case.retained_targets,
            source_revisions: &case.sources,
        },
        decision,
        rows,
        identities,
    )
}
pub(super) fn load(db: &Connection, record: &Record) -> Result<Option<Recorded>, Error> {
    let mut q=db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=36 AND target_identity=?"))?;
    let mut rows = q.query([record.id().as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if !(0..=wire::MAX_MESSAGE_BYTES as i64).contains(&row.get::<_, i64>(14)?) {
        return Err(Error::InvalidData);
    }
    let raw: Vec<u8> = row.get(10)?;
    let value = Recorded::decode(&raw, record)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if row.get::<_, Vec<u8>>(0)? != value.id().as_bytes()
        || row.get::<_, i64>(1)? != value.format()
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != 0
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref() != Some(record.id().as_bytes())
        || row.get::<_, Option<i64>>(6)? != Some(value.revision.get())
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
        || value.revision.get() > header(db)?.0
        || value.sequence > header(db)?.1
        || rows.next()?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(value))
}
pub(super) fn check_receipt(db: &Connection, value: &Recorded) -> Result<(), Error> {
    // Read raw receipt columns to avoid recursive semantic receipt inspection.
    type Receipt = (Vec<u8>, i64, i64, Vec<u8>, i64, i64);
    let receipt:Option<Receipt>=db.query_row("SELECT command_digest,status,result_version,result,committed_revision,committed_sequence FROM command_receipts WHERE operation_uuid=?",[value.plan.operation().as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
    if receipt
        != Some((
            value.request().digest().to_vec(),
            1,
            1,
            value.outcome().encode(),
            value.revision.get(),
            value.sequence,
        ))
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let records = read_all(db)?
        .into_iter()
        .map(|r| (r.id(), r))
        .collect::<BTreeMap<_, _>>();
    let ids = db
        .prepare("SELECT target_identity FROM lifecycle_journals WHERE kind=36")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut cases = BTreeSet::new();
    for id in ids {
        let case = OperationId::from_bytes(id.try_into().map_err(invalid)?);
        if !cases.insert(case) {
            return Err(Error::InvalidData);
        }
        let record = records.get(&case).ok_or(Error::InvalidData)?;
        check_receipt(db, &load(db, record)?.ok_or(Error::InvalidData)?)?;
    }
    Ok(())
}
pub(in crate::data) fn receipt(
    db: &Connection,
    operation: OperationId,
    case: OperationId,
) -> Result<Option<([u8; 32], Outcome)>, Error> {
    let records = read_all(db)?;
    let Some(record) = records.iter().find(|r| r.id() == case) else {
        return Ok(None);
    };
    let value = load(db, record)?.ok_or(Error::InvalidData)?;
    if value.plan.operation() != operation {
        return Err(Error::InvalidData);
    }
    check_receipt(db, &value)?;
    Ok(Some((value.request().digest(), value.outcome())))
}
pub(in crate::data) struct Plan {
    record: Record,
    pub(in crate::data) recorded: Recorded,
}
fn current(db: &Connection, record: &Record) -> Result<bool, Error> {
    if record.completed.is_some() || record.ended.is_some() {
        return Ok(false);
    }
    if read_all(db)?
        .iter()
        .rev()
        .find(|r| r.source.pending == record.source.pending)
        .is_none_or(|r| r.id() != record.id())
    {
        return Ok(false);
    }
    match source(db, record.source.request.store) {
        Ok(Some(now)) => {
            Ok(Rules::current(&now)? == record.rules && context(&now)? == context(&record.source)?)
        }
        Ok(None) | Err(Error::UnsupportedState) => Ok(false),
        Err(error) => Err(error),
    }
}
pub(in crate::data) fn plan(
    db: &Connection,
    request: &Request,
    decision: &Decision,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let records = read_all(db)?;
    let Some(record) = records.iter().find(|r| r.id() == decision.case) else {
        return Ok(Err(Rejection::NotFound));
    };
    // Owner decision 2026-10-30: a case replaced by a fresh capture of the same
    // pending choice can no longer be decided. Point at its immediate successor;
    // the superseded record and any recorded decision stay immutable evidence.
    if let Some(successor) = records.iter().find(|r| r.previous == Some(record.id())) {
        return Ok(Err(Rejection::PinIdentityRepairRequired(successor.id())));
    }
    if !current(db, record)? {
        return Ok(Err(Rejection::StaleRepairEvidence));
    }
    if load(db, record)?.is_some() {
        return Ok(Err(Rejection::RepairDecisionAlreadyRecorded));
    }
    let mut rows = db
        .prepare("SELECT local_id FROM tab_rows")?
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| LocalTabId::new(r?).map_err(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let mut identities = Vec::new();
    let mut wire_keys = pins::repair_reserved_keys(db)?;
    for (incoming, raw) in
        record
            .source
            .inputs
            .sources(request.store, record.source.view, record.source.sequence)?
    {
        let seed = phi_core::pin_identity::Seed::new(raw).map_err(invalid)?;
        rows.push(pins::remote_row(
            request.store.as_bytes(),
            seed.key(),
            &incoming.id,
            incoming.version,
        )?);
        wire_keys.push(seed.key().clone());
    }
    let history = repair_history::capture(db, None, None)?;
    rows.extend(history.rows().cloned());
    wire_keys.extend(history.projected_keys(&record.source)?);
    for historical in &records {
        if let Some(saved) = load(db, historical)? {
            check_receipt(db, &saved)?;
            for pin in saved.plan.created() {
                rows.push(pin.row.clone());
                identities.push(pin.identity.clone());
                if let Some(key) =
                    pins::repair_key(db, pin.identity.lineage.as_str(), &pin.identity.owner)?
                {
                    wire_keys.push(key);
                }
            }
        }
    }
    let planned = choice_plan(
        request.store,
        request.operation,
        &record.inspect(true)?,
        decision,
        &rows,
        &identities,
    );
    let plan = match planned {
        Ok(plan) => plan,
        Err(choices::Error::StaleEvidence) => return Ok(Err(Rejection::StaleRepairEvidence)),
        Err(_) => return Ok(Err(Rejection::InvalidRepairDecision)),
    };
    for pin in plan.created() {
        if let Some(key) = pins::repair_key(db, pin.identity.lineage.as_str(), &pin.identity.owner)?
        {
            if wire_keys
                .iter()
                .any(|old| phi_core::pin_identity::conflicts(old, &key))
            {
                return Ok(Err(Rejection::InvalidRepairDecision));
            }
            wire_keys.push(key);
        }
    }
    let (view, sequence) = header(db)?;
    let recorded = Recorded {
        plan,
        expected_revision: request.expected_revision,
        revision: StoreRevision::new(view)
            .map_err(invalid)?
            .next()
            .map_err(invalid)?,
        sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
    };
    if recorded.encode().len() > wire::MAX_MESSAGE_BYTES {
        return Ok(Err(Rejection::InvalidRepairDecision));
    }
    let id = recorded.id();
    if id==request.operation || enrollment::contains(db,id)? || read_receipt(db,id)?.is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[id.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    Ok(Ok(Some(Planned {
        mutation: Mutation::RecordPinScopeRepairDecision(Box::new(Plan {
            record: record.clone(),
            recorded,
        })),
        overwritten: None,
    })))
}
pub(in crate::data) fn apply(db: &Connection, plan: &Plan) -> Result<(), Error> {
    if !current(db, &plan.record)?
        || load(db, &plan.record)?.is_some()
        || header(db)? != (plan.recorded.revision.get() - 1, plan.recorded.sequence - 1)
    {
        return Err(Error::RecoveryRequired);
    }
    let raw = plan.recorded.encode();
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,36,?,1,0,0,?,?,?,?,0,1)",params![plan.recorded.id().as_bytes().as_slice(),plan.recorded.format(),plan.record.id().as_bytes().as_slice(),plan.recorded.revision.get(),raw,digest.as_slice()])?;
    Ok(())
}
