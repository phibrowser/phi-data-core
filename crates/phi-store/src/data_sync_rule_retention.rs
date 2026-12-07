//! Durable original Rule decisions across strict expiry or parent removal.
use super::*;
use publication::{
    evidence::{field, take, text},
    tombstones::capture::{self, Capture},
};

const MAGIC: &[u8] = b"phi-rule-row-retention-v1\0";
const PARENT_MAGIC: &[u8] = b"phi-rule-parent-removal-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

struct Record {
    row: Capture,
    epoch: i64,
}
enum Removal<'a> {
    Retention(i64),
    Parent(&'a str),
}

fn read_record(db: &Connection, r: &rusqlite::Row<'_>) -> Result<Record, Error> {
    let raw: Vec<u8> = r.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let (format, mut bytes) = if let Some(bytes) = raw.strip_prefix(MAGIC) {
        (1, bytes)
    } else {
        (2, raw.strip_prefix(PARENT_MAGIC).ok_or(Error::InvalidData)?)
    };
    let store = take::<16>(&mut bytes)?;
    let epoch = i64::from_be_bytes(take(&mut bytes)?);
    let revision = i64::from_be_bytes(take(&mut bytes)?);
    let wall = if format == 1 {
        Some(i64::from_be_bytes(take(&mut bytes)?))
    } else {
        None
    };
    let parent = if format == 2 {
        let parent = text(&mut bytes)?;
        LocalSpaceId::new(parent.clone()).map_err(|_| Error::InvalidData)?;
        Some(parent)
    } else {
        None
    };
    let row = capture::decode(&mut bytes)?;
    if let Some(wall) = wall
        && !policy::retention::expired(true, Some(row.date), wall)
            .map_err(|_| Error::InvalidData)?
    {
        return Err(Error::InvalidData);
    }
    if let Some(parent) = &parent
        && epoch == read_state(db)?.map_or(0, |s| s.enrollment_epoch)
        && !space_deletion::removed_rule_from(db, row.id.as_bytes(), parent)?
    {
        return Err(Error::InvalidData);
    }
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if !bytes.is_empty()
        || store.as_slice() != actual
        || epoch < 0
        || revision <= row.revision
        || revision > header(db)?.0
        || read_state(db)?.is_some_and(|s| epoch > s.enrollment_epoch)
        || r.get::<_, Vec<u8>>(0)? != digest[..16]
        || r.get::<_, i64>(1)? != format
        || r.get::<_, i64>(2)? != 1
        || r.get::<_, i64>(3)? != epoch
        || r.get::<_, i64>(4)? != 0
        || r.get::<_, Vec<u8>>(5)? != row.id.as_bytes()
        || r.get::<_, i64>(6)? != revision
        || r.get::<_, Option<String>>(7)?.is_some()
        || r.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || r.get::<_, Option<String>>(9)?.is_some()
        || r.get::<_, Vec<u8>>(11)? != digest
        || r.get::<_, i64>(12)? != 0
        || r.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    Ok(Record { row, epoch })
}

fn record(db: &Connection, row: &Capture, epoch: i64, removal: Removal<'_>) -> Result<(), Error> {
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let (format, mut bytes) = match removal {
        Removal::Retention(_) => (1, MAGIC.to_vec()),
        Removal::Parent(_) => (2, PARENT_MAGIC.to_vec()),
    };
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    bytes.extend_from_slice(&store);
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(&revision.to_be_bytes());
    match removal {
        Removal::Retention(wall) => bytes.extend_from_slice(&wall.to_be_bytes()),
        Removal::Parent(parent) => field(&mut bytes, parent.as_bytes()),
    }
    capture::encode(&mut bytes, row);
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,17,?,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),format,epoch,row.id.as_bytes(),revision,bytes,digest.as_slice()])?;
    Ok(())
}

fn removed(db: &Connection, id: &[u8]) -> Result<Option<Capture>, Error> {
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=17 AND target_identity=? ORDER BY expected_revision DESC"))?;
    let mut rows = q.query([id])?;
    while let Some(row) = rows.next()? {
        let proof = read_record(db, row)?;
        if proof.epoch == epoch {
            return Ok(Some(proof.row));
        }
    }
    Ok(None)
}

/// Called inside the existing complete parent-cascade transaction, before rows
/// disappear. Its parent lifecycle proof must validate after the same commit.
pub(in crate::data) fn record_parent(
    db: &Connection,
    parent: &str,
    kind: i64,
    local: &str,
) -> Result<(), Error> {
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q=db.prepare("SELECT local_id,sync_uuid,revision,delete_decided_at,deleted_at FROM url_rules WHERE target_kind=? AND coalesce(space_id,'')=? AND deleted_at IS NOT NULL AND sync_uuid IS NOT NULL ORDER BY local_id LIMIT 200001")?;
    let rows = q.query_map(params![kind, local], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, TimestampValue>(4)?,
        ))
    })?;
    let mut captures = Vec::new();
    let mut total = 0usize;
    for row in rows {
        let (local, id, revision, decision, date) = row?;
        let capture = Capture {
            local,
            id: RuleUuid::from_utf8(&id).map_err(|_| Error::InvalidData)?,
            revision,
            decision,
            date: date.0,
        };
        let mut bytes = Vec::new();
        capture::encode(&mut bytes, &capture);
        total = total
            .checked_add(bytes.len() + PARENT_MAGIC.len() + 40 + parent.len())
            .ok_or(Error::UnsupportedState)?;
        if total > wire::MAX_MESSAGE_BYTES || captures.len() == 200_000 {
            return Err(Error::UnsupportedState);
        }
        captures.push(capture);
    }
    for row in captures {
        record(db, &row, epoch, Removal::Parent(parent))?;
    }
    Ok(())
}

/// A surviving soft row takes precedence. Historical purge evidence cannot
/// masquerade as a current deletion after that identity has been restored.
pub(super) fn deleted(db: &Connection, id: &[u8]) -> Result<Option<Capture>, Error> {
    type Row = (String, i64, Option<i64>, Option<TimestampValue>);
    let row:Option<Row>=db.query_row("SELECT local_id,revision,delete_decided_at,deleted_at FROM url_rules WHERE sync_uuid=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    if let Some((local, revision, decision, date)) = row {
        return match (decision, date) {
            (Some(decision), Some(date)) => Ok(Some(Capture {
                local,
                id: RuleUuid::from_utf8(id).map_err(|_| Error::InvalidData)?,
                revision,
                decision,
                date: date.0,
            })),
            (None, None) => Ok(None),
            _ => Err(Error::InvalidData),
        };
    }
    let stamp: Option<Option<i64>> = db
        .query_row(
            "SELECT delete_decided_at FROM entity_cursors WHERE kind=5 AND identity=?",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(removed(db, id)?.filter(|r| stamp == Some(Some(r.decision))))
}
pub(in crate::data) fn removed_rule(
    db: &Connection,
    id: &[u8],
    decision: Option<i64>,
) -> Result<bool, Error> {
    Ok(removed(db, id)?.is_some_and(|r| decision == Some(r.decision)))
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=17"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        read_record(db, row)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub purged: usize,
    pub deferred: usize,
    pub more: bool,
    after: Option<String>,
}

impl Store<'_, '_> {
    /// Runs a bounded retention pass after a fully drained authorized pull.
    pub fn sweep_sync_rule_retention(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.sweep_sync_rule_retention_step(token, handle, wall_ms))
    }
    fn sweep_sync_rule_retention_step(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        publish::gate(&self.db, &active)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        if active.recovery_only {
            return Err(Error::RecoveryRequired);
        }
        if active.rule_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let candidates:Vec<Vec<u8>>=self.db.prepare("SELECT sync_uuid FROM url_rules WHERE deleted_at IS NOT NULL AND sync_uuid IS NOT NULL AND local_id>? ORDER BY local_id LIMIT 26")?.query_map([active.rule_retention_after.as_deref().unwrap_or_default()],|r|r.get(0))?.collect::<Result<_,_>>()?;
        let mut progress = Progress {
            more: candidates.len() > 25,
            ..Default::default()
        };
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            for (index,id) in candidates.iter().take(25).enumerate() {
                let row=deleted(db,id)?.ok_or(Error::InvalidData)?;
                progress.examined+=1;
                progress.after=Some(row.local.clone());
                if !policy::retention::expired(true,Some(row.date),wall_ms).map_err(|_|Error::InvalidData)? {continue}
                let k=key(&row.id);
                let pending:bool=db.query_row("SELECT pending_tombstone<>0 OR pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=5 AND identity=?",[id],|r|r.get(0)).optional()?.unwrap_or(false);
                let owner_busy:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM url_rules r JOIN spaces s ON s.local_id=CASE WHEN r.target_kind=0 THEN 'default-space' ELSE r.space_id END JOIN profiles p ON p.local_id=s.profile_id WHERE r.sync_uuid=? AND r.target_kind IN (0,1) AND (p.availability<>0 OR s.visibility<>0))",[id],|r|r.get(0))?;
                let physical:Option<String>=db.query_row("SELECT CASE target_kind WHEN 0 THEN 'default-space' WHEN 1 THEN space_id ELSE NULL END FROM url_rules WHERE sync_uuid=?",[id],|r|r.get(0))?;
                let deletion_busy=match physical {Some(local)=>!space_deletion::writable(db,&local)?,None=>false};
                if pending || owner_busy || deletion_busy || metadata::publication::held(db,&k)? || metadata::publication::unknown(db,&k)? {
                    progress.deferred+=1;
                    continue;
                }
                record(db,&row,active.state.enrollment_epoch,Removal::Retention(wall_ms))?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncRuleRetention(index*2))?;
                db.execute("DELETE FROM url_rules WHERE local_id=? AND sync_uuid=?",params![row.local,id])?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncRuleRetention(index*2+1))?;
                #[cfg(not(test))] let _=index;
                progress.purged+=1;
            }
            Ok(())
        },|db| {super::super::validate(db)?;local_rules::validate(db,header(db)?.0)?;Ok(())})?;
        active.rule_retention_after = progress.after.clone();
        active.rule_retention_done = !progress.more;
        self.sync_session.active = Some(active);
        Ok(progress)
    }
}
