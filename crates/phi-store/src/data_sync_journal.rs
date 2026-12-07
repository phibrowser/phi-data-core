//! Prepared request storage and mount validation. A persisted attempt is evidence
//! of possible dispatch, never a current-mount permission to send it again.
use super::*;
use phi_core::{
    ids::BatchId,
    projection::{self, Kind},
    sync::prepared::{Artifact, Context, EntityKey, EntryRecord, Record, Snapshot},
    wire::commits::Outcome,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub(in crate::data) enum Status {
    Prepared = 0,
    OutcomeUnknown = 1,
    Processed = 2,
    Oversized = 3,
    /// A later pulled version permanently fences this versioned CAS request.
    /// The response field holds a typed proof, never an invented server ACK.
    SupersededByPull = 4,
    /// First-attempt service size rejection and two exact child reservations.
    Rebatched = 5,
    /// A child reservation that was never dispatched and is no longer current.
    AbandonedUnsent = 6,
    /// Whole immutable reservation withdrawn before any possible dispatch.
    /// The response is a local request-bound proof, never a server receipt.
    WithdrawnUnsent = 7,
}
impl Status {
    fn decode(n: i64) -> Result<Self, Error> {
        match n {
            0 => Ok(Self::Prepared),
            1 => Ok(Self::OutcomeUnknown),
            2 => Ok(Self::Processed),
            3 => Ok(Self::Oversized),
            4 => Ok(Self::SupersededByPull),
            5 => Ok(Self::Rebatched),
            6 => Ok(Self::AbandonedUnsent),
            7 => Ok(Self::WithdrawnUnsent),
            _ => Err(Error::UnsupportedState),
        }
    }
}
pub(in crate::data) struct Journal {
    pub artifact: Artifact,
    pub status: Status,
    pub attempt: i64,
    pub response: Option<Vec<u8>>,
    pub processed_attempt: Option<i64>,
    pub entries: Vec<i64>,
}
impl Journal {
    pub fn new(artifact: Artifact) -> Self {
        let entries = vec![0; artifact.record().entries.len()];
        Self {
            artifact,
            status: Status::Prepared,
            attempt: 0,
            response: None,
            processed_attempt: None,
            entries,
        }
    }
    pub fn begin_attempt(&mut self) -> Result<(), Error> {
        if matches!(
            self.status,
            Status::Oversized
                | Status::SupersededByPull
                | Status::Rebatched
                | Status::AbandonedUnsent
                | Status::WithdrawnUnsent
        ) || (self.status == Status::Processed && self.entries.contains(&1))
        {
            return Err(Error::InvalidData);
        }
        self.attempt = self.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        self.status = Status::OutcomeUnknown;
        self.response = None;
        self.entries.fill(0);
        self.validate()
    }
    pub fn process(&mut self, response: Vec<u8>) -> Result<Vec<Outcome>, Error> {
        if self.status != Status::OutcomeUnknown {
            return Err(Error::StaleSession);
        }
        let outcomes = self
            .artifact
            .request()
            .decode_response(&response)
            .map_err(|_| Error::InvalidData)?;
        self.response = Some(response);
        self.entries = outcomes.iter().map(outcome_code).collect();
        self.processed_attempt = Some(self.attempt);
        self.status = Status::Processed;
        self.validate()?;
        Ok(outcomes)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.entries.len() != self.artifact.record().entries.len()
            || self
                .response
                .as_ref()
                .is_some_and(|b| b.len() > wire::MAX_MESSAGE_BYTES)
        {
            return Err(Error::InvalidData);
        }
        match self.status {
            Status::Rebatched => rebatch::proof(self)?,
            Status::WithdrawnUnsent
                if self.attempt == 0
                    && self.processed_attempt.is_none()
                    && self.response.as_deref() == Some(withdrawal_proof(self).as_slice()) => {}
            Status::AbandonedUnsent
                if self.attempt == 0
                    && self.response.is_none()
                    && self.processed_attempt.is_none()
                    && self.artifact.record().context.parent.is_some() => {}
            Status::Prepared
                if self.attempt == 0
                    && self.response.is_none()
                    && self.processed_attempt.is_none() => {}
            Status::OutcomeUnknown
                if self.attempt > 0
                    && self
                        .processed_attempt
                        .is_none_or(|n| n > 0 && n < self.attempt) => {}
            Status::Oversized
                if self.attempt > 0
                    && self.response.is_some()
                    && self
                        .processed_attempt
                        .is_none_or(|n| n > 0 && n < self.attempt) => {}
            Status::SupersededByPull
                if self.attempt > 0
                    && self
                        .processed_attempt
                        .is_none_or(|n| n > 0 && n < self.attempt) =>
            {
                reconcile::proof(self)?;
            }
            Status::Processed
                if self.attempt > 0 && self.processed_attempt == Some(self.attempt) =>
            {
                let response = self.response.as_deref().ok_or(Error::InvalidData)?;
                let outcomes = self
                    .artifact
                    .request()
                    .decode_response(response)
                    .map_err(|_| Error::InvalidData)?;
                if outcomes.iter().map(outcome_code).collect::<Vec<_>>() != self.entries {
                    return Err(Error::InvalidData);
                }
                return Ok(());
            }
            _ => return Err(Error::InvalidData),
        }
        if self.entries.iter().any(|n| *n != 0) {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
}

fn withdrawal_proof(j: &Journal) -> Vec<u8> {
    let record = j.artifact.record();
    let mut out = b"phi-sync-withdrawn-unsent-v1\0".to_vec();
    out.extend_from_slice(record.context.store.as_bytes());
    out.extend_from_slice(record.context.batch.as_bytes());
    out.extend_from_slice(record.context.request.as_bytes());
    out.extend_from_slice(&record.request_digest);
    out
}

/// The serialized owner may revoke an entire never-dispatched reservation in
/// the same transaction as identity adoption or a replacement. Every original
/// entry and dependency stays immutable; this neither consumes local intent nor
/// grants a new dispatch. An attempted request requires actual outcome evidence.
pub(in crate::data) fn withdraw_unsent(
    db: &Connection,
    batch: BatchId,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if db.is_autocommit() {
        return Err(Error::InvalidData);
    }
    let mut j = read(db, batch)?.ok_or(Error::StaleSession)?;
    if j.status != Status::Prepared {
        return Err(Error::StaleSession);
    }
    rebatch::validate(db, &j)?;
    j.status = Status::WithdrawnUnsent;
    j.response = Some(withdrawal_proof(&j));
    save(db, &j, Status::Prepared, 0, after_row)?;
    rebatch::validate(db, &j)
}

fn outcome_code(outcome: &Outcome) -> i64 {
    match outcome {
        Outcome::Accepted(_) => 1,
        Outcome::Conflict { .. } => 2,
        Outcome::Retry => 3,
        Outcome::InvalidMessage => 4,
        Outcome::OverQuota => 5,
        Outcome::TransientError => 6,
    }
}

pub(in crate::data) fn conflict_pair(
    snapshot: &Snapshot,
    outcome: &Outcome,
) -> Option<(String, i64)> {
    let Outcome::Conflict { id, version } = outcome else {
        return None;
    };
    let identity = id.as_ref().or(snapshot.base_server_id.as_ref())?.clone();
    let base = if id
        .as_ref()
        .is_some_and(|id| Some(id) != snapshot.base_server_id.as_ref())
    {
        0
    } else {
        snapshot.base_server_version
    };
    Some((identity, version.unwrap_or(base)))
}

pub(in crate::data) fn has_conflict_evidence(
    db: &Connection,
    key: &EntityKey,
    id: &str,
    version: i64,
) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=? AND c.identity=?")?;
    let mut rows = q.query(params![key.kind as u8, key.identity])?;
    while let Some(row) = rows.next()? {
        let j = read(db, BatchId::from_bytes(fixed(row.get(0)?)?))?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if &entry.snapshot.key == key
                && conflict_pair(&entry.snapshot, &outcome)
                    .is_some_and(|(e, v)| e == id && v == version)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(in crate::data) fn has_accepted_version(
    db: &Connection,
    key: &EntityKey,
    version: i64,
) -> Result<bool, Error> {
    accepted_version(db, key, version, false)
}

/// A live ACK can supersede an older raw envelope without a subsequent pull.
/// Bind the actual request/response to this account, physical claim and server;
/// a matching version number or another local association is insufficient.
pub(in crate::data) fn has_live_claim_receipt(
    db: &Connection,
    key: &EntityKey,
    context: (&str, i64),
    local: &str,
    server: (&str, i64),
) -> Result<bool, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut q = db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=? AND c.identity=? AND c.status=1")?;
    for batch in q.query_map(params![key.kind as u8, key.identity], |r| {
        r.get::<_, Vec<u8>>(0)
    })? {
        let j = read(db, BatchId::from_bytes(fixed(batch?)?))?.ok_or(Error::InvalidData)?;
        let record = j.artifact.record();
        if record.context.store.as_bytes().as_slice() != store
            || record.context.enrollment_epoch != context.1
            || j.artifact.request().birthday() != context.0
        {
            continue;
        }
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if record.entries.iter().zip(outcomes).any(|(entry,outcome)| {
            entry.snapshot.key == *key && !entry.snapshot.deleted
                && entry.snapshot.local_claim.as_deref() == Some(local)
                && entry.snapshot.projection.is_some()
                && matches!(outcome,Outcome::Accepted(accepted) if (accepted.id.as_str(),accepted.version)==server)
        }) { return Ok(true); }
    }
    Ok(false)
}
pub(in crate::data) fn has_accepted_tombstone_version(
    db: &Connection,
    key: &EntityKey,
    version: i64,
) -> Result<bool, Error> {
    accepted_version(db, key, version, true)
}
fn accepted_version(
    db: &Connection,
    key: &EntityKey,
    version: i64,
    deleted: bool,
) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=? AND c.identity=? AND c.status=1")?;
    let mut rows = q.query(params![key.kind as u8, key.identity])?;
    while let Some(row) = rows.next()? {
        let j = read(db, BatchId::from_bytes(fixed(row.get(0)?)?))?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if j.artifact
            .record()
            .entries
            .iter()
            .zip(outcomes)
            .any(|(entry, outcome)| {
                &entry.snapshot.key == key
                    && entry.snapshot.deleted == deleted
                    && matches!(outcome,Outcome::Accepted(server) if server.version==version)
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}
fn kind(n: i64) -> Result<Kind, Error> {
    Kind::from_number(u8::try_from(n).map_err(|_| Error::InvalidData)?)
        .map_err(|_| Error::InvalidData)
}
fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidData)
}

pub(in crate::data) fn read(db: &Connection, batch: BatchId) -> Result<Option<Journal>, Error> {
    let mut q = db.prepare("SELECT request_uuid,birthday,exact_request,request_digest,status,attempt_number,security_generation,enrollment_epoch,response,processed_attempt,parent_batch_uuid FROM prepared_batches WHERE batch_uuid=?")?;
    let mut rows = q.query([batch.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let store = StoreId::from_bytes(fixed(db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?)?);
    let context = Context {
        store,
        batch,
        request: OperationId::from_bytes(fixed(row.get(0)?)?),
        parent: row
            .get::<_, Option<Vec<u8>>>(10)?
            .map(|b| fixed(b).map(BatchId::from_bytes))
            .transpose()?,
        security_generation: row.get(6)?,
        enrollment_epoch: row.get(7)?,
    };
    let birthday: String = row.get(1)?;
    let exact_request: Vec<u8> = row.get(2)?;
    let request_digest = fixed(row.get(3)?)?;
    let status = Status::decode(row.get(4)?)?;
    let attempt = row.get(5)?;
    let response = row.get(8)?;
    let processed_attempt = row.get(9)?;
    let mut q = db.prepare("SELECT kind,identity,ordinal,local_claim,sent_projection,exact_specifics,comparison_fields,local_revision,base_server_id,base_server_version,scope_generation,is_deleted,intent_digest,status FROM prepared_commits WHERE batch_uuid=? ORDER BY ordinal")?;
    let mut rows = q.query([batch.as_bytes().as_slice()])?;
    let mut records = Vec::new();
    let mut entries = Vec::new();
    let mut size = exact_request.len();
    while let Some(row) = rows.next()? {
        if records.len() >= wire::commits::MAX_ENTRIES
            || row.get::<_, i64>(2)? != records.len() as i64
        {
            return Err(Error::InvalidData);
        }
        let key = EntityKey {
            kind: kind(row.get(0)?)?,
            identity: row.get(1)?,
        };
        let mut dependencies = Vec::new();
        let mut q = db.prepare("SELECT dependency_kind,dependency_identity FROM prepared_dependencies WHERE batch_uuid=? AND kind=? AND identity=? ORDER BY dependency_kind,dependency_identity")?;
        let mut deps = q.query(params![
            batch.as_bytes().as_slice(),
            key.kind as u8,
            key.identity
        ])?;
        while let Some(dep) = deps.next()? {
            if dependencies.len() == 200_000 {
                return Err(Error::InvalidData);
            }
            let identity: Vec<u8> = dep.get(1)?;
            bound(&mut size, identity.len())?;
            bound(&mut size, 16)?;
            dependencies.push(EntityKey {
                kind: kind(dep.get(0)?)?,
                identity,
            });
        }
        let snapshot = Snapshot {
            key,
            local_claim: row.get(3)?,
            projection: row.get(4)?,
            local_revision: row.get(7)?,
            base_server_id: row.get(8)?,
            base_server_version: row.get(9)?,
            scope_generation: row.get(10)?,
            deleted: row.get(11)?,
            dependencies,
        };
        let entry = EntryRecord {
            snapshot,
            specifics: row.get(5)?,
            comparison: row.get(6)?,
            intent_digest: fixed(row.get(12)?)?,
        };
        for len in [
            entry.snapshot.key.identity.len(),
            entry.snapshot.projection.as_ref().map_or(0, Vec::len),
            entry.specifics.as_ref().map_or(0, Vec::len),
            entry.comparison.len(),
            entry.snapshot.local_claim.as_ref().map_or(0, String::len),
            entry
                .snapshot
                .base_server_id
                .as_ref()
                .map_or(0, String::len),
        ] {
            bound(&mut size, len)?;
        }
        entries.push(row.get(13)?);
        records.push(entry);
    }
    let artifact = Artifact::restore(Record {
        context,
        exact_request,
        request_digest,
        entries: records,
    })
    .map_err(|_| Error::InvalidData)?;
    if artifact.request().birthday() != birthday {
        return Err(Error::InvalidData);
    }
    let journal = Journal {
        artifact,
        status,
        attempt,
        response,
        processed_attempt,
        entries,
    };
    journal.validate()?;
    if journal.status == Status::SupersededByPull {
        reconcile::validate_evidence(db, &journal)?;
    }
    Ok(Some(journal))
}
fn bound(size: &mut usize, len: usize) -> Result<(), Error> {
    *size = size.checked_add(len).ok_or(Error::InvalidData)?;
    if *size > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_commits c WHERE NOT EXISTS(SELECT 1 FROM prepared_batches b WHERE b.batch_uuid=c.batch_uuid)) OR EXISTS(SELECT 1 FROM prepared_dependencies d WHERE NOT EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=d.batch_uuid AND c.kind=d.kind AND c.identity=d.identity))", [], |r|r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
    let mut q = db.prepare("SELECT batch_uuid FROM prepared_batches ORDER BY batch_uuid")?;
    let mut rows = q.query([])?;
    let state = read_state(db)?;
    let (revision, _) = header(db)?;
    let mut high = 0;
    while let Some(row) = rows.next()? {
        let batch = BatchId::from_bytes(fixed(row.get(0)?)?);
        let j = read(db, batch)?.ok_or(Error::InvalidData)?;
        rebatch::validate(db, &j)?;
        let state = state.as_ref().ok_or(Error::InvalidData)?;
        if state.enrollment_token.is_none()
            || (!state.full_replay_complete && state.replay_generation < 2)
            || j.artifact.record().context.enrollment_epoch != state.enrollment_epoch
            || Some(j.artifact.request().birthday()) != state.birthday.as_deref()
        {
            return Err(Error::InvalidData);
        }
        for entry in &j.artifact.record().entries {
            if entry.snapshot.local_revision > revision {
                return Err(Error::InvalidData);
            }
            if let Some(bytes) = &entry.snapshot.projection {
                let payload = wire::PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
                high = high.max(projection::logical_max(&payload).unwrap_or(0));
            }
        }
    }
    Ok(high)
}

pub(in crate::data) fn validate_security(db: &Connection, current: i64) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE security_generation>?)",
        [current],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}

// Only called inside the Store's lifecycle transaction after typed planning.
pub(in crate::data) fn insert(
    db: &Connection,
    j: &Journal,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    j.validate()?;
    let record = j.artifact.record();
    let c = record.context;
    db.execute("INSERT INTO prepared_batches(batch_uuid,request_uuid,birthday,exact_request,request_digest,status,attempt_number,security_generation,enrollment_epoch,response,processed_attempt,parent_batch_uuid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", params![c.batch.as_bytes().as_slice(),c.request.as_bytes().as_slice(),j.artifact.request().birthday(),record.exact_request,record.request_digest.as_slice(),j.status as i64,j.attempt,c.security_generation,c.enrollment_epoch,j.response,j.processed_attempt,c.parent.map(|p|p.as_bytes().to_vec())])?;
    after_row(0)?;
    for (i, entry) in record.entries.iter().enumerate() {
        let s = &entry.snapshot;
        db.execute("INSERT INTO prepared_commits(batch_uuid,kind,identity,ordinal,local_claim,sent_projection,exact_specifics,comparison_fields,local_revision,base_server_id,base_server_version,scope_generation,is_deleted,intent_digest,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", params![c.batch.as_bytes().as_slice(),s.key.kind as u8,s.key.identity,i as i64,s.local_claim,s.projection,entry.specifics,entry.comparison,s.local_revision,s.base_server_id,s.base_server_version,s.scope_generation,s.deleted,entry.intent_digest.as_slice(),j.entries[i]])?;
        for dependency in &s.dependencies {
            db.execute("INSERT INTO prepared_dependencies(batch_uuid,kind,identity,dependency_kind,dependency_identity) VALUES(?,?,?,?,?)",params![c.batch.as_bytes().as_slice(),s.key.kind as u8,s.key.identity,dependency.kind as u8,dependency.identity])?;
        }
        after_row(i + 1)?;
    }
    let restored = read(db, c.batch)?.ok_or(Error::InvalidData)?;
    if restored.artifact.record() != record {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub(in crate::data) fn retire(db: &Connection) -> Result<(), Error> {
    for table in [
        "prepared_dependencies",
        "prepared_commits",
        "prepared_batches",
    ] {
        db.execute(&format!("DELETE FROM {table}"), [])?;
    }
    Ok(())
}

pub(in crate::data) fn save(
    db: &Connection,
    j: &Journal,
    previous: Status,
    previous_attempt: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    j.validate()?;
    let record = j.artifact.record();
    let batch = record.context.batch;
    if db.execute("UPDATE prepared_batches SET status=?,attempt_number=?,response=?,processed_attempt=? WHERE batch_uuid=? AND status=? AND attempt_number=? AND request_digest=?",params![j.status as i64,j.attempt,j.response,j.processed_attempt,batch.as_bytes().as_slice(),previous as i64,previous_attempt,record.request_digest.as_slice()])?!=1 { return Err(Error::StaleSession); }
    after_row(0)?;
    for (i, entry) in record.entries.iter().enumerate() {
        if db.execute(
            "UPDATE prepared_commits SET status=? WHERE batch_uuid=? AND kind=? AND identity=?",
            params![
                j.entries[i],
                batch.as_bytes().as_slice(),
                entry.snapshot.key.kind as u8,
                entry.snapshot.key.identity
            ],
        )? != 1
        {
            return Err(Error::InvalidData);
        }
        after_row(i + 1)?;
    }
    let retained = read(db, batch)?.ok_or(Error::InvalidData)?;
    if retained.artifact.record() != record {
        return Err(Error::InvalidData);
    }
    Ok(())
}

/// Exact later live receipt can change a Space association without revoking an
/// independently retained deletion decision. A version number alone is not proof.
pub(in crate::data) fn has_live_association_receipt(
    db: &Connection,
    key: &EntityKey,
    id: Option<&str>,
    version: i64,
    body: Option<&[u8]>,
) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=? AND c.identity=? AND c.status IN (1,4)")?;
    for batch in q.query_map(params![key.kind as u8, key.identity], |r| {
        r.get::<_, Vec<u8>>(0)
    })? {
        let j = read(db, BatchId::from_bytes(fixed(batch?)?))?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if entry.snapshot.key != *key || entry.snapshot.deleted {
                continue;
            }
            match outcome {
                Outcome::Accepted(server)
                    if id == Some(server.id.as_str())
                        && version == server.version
                        && body == entry.snapshot.projection.as_deref() =>
                {
                    return Ok(true);
                }
                Outcome::InvalidMessage if id.is_none() && version == 0 && body.is_none() => {
                    return Ok(true);
                }
                _ => {}
            }
        }
    }
    Ok(false)
}
