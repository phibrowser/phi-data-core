//! Rule cursor completion-time expiry, independent of physical soft-row expiry.
use super::*;
use phi_core::sync::owned_retention::tombstone_expired;
use publication::{
    evidence::{field, take, text},
    tombstones::capture::{self, Capture},
};

const MAGIC: &[u8] = b"phi-rule-cursor-expiry-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";
struct Proof {
    epoch: i64,
    id: RuleUuid,
    row: Option<Capture>,
}

fn flag(bytes: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(bytes)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
fn read(db: &Connection, r: &rusqlite::Row<'_>) -> Result<Proof, Error> {
    let raw: Vec<u8> = r.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut bytes)?;
    let epoch = i64::from_be_bytes(take(&mut bytes)?);
    let revision = i64::from_be_bytes(take(&mut bytes)?);
    let wall = i64::from_be_bytes(take(&mut bytes)?);
    let deleted = i64::from_be_bytes(take(&mut bytes)?);
    let id = RuleUuid::new(text(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let server = if flag(&mut bytes)? {
        Some(text(&mut bytes)?)
    } else {
        None
    };
    let version = i64::from_be_bytes(take(&mut bytes)?);
    let decision = if flag(&mut bytes)? {
        Some(i64::from_be_bytes(take(&mut bytes)?))
    } else {
        None
    };
    let [rejections] = take::<1>(&mut bytes)?;
    let unpublished = flag(&mut bytes)?;
    let row = if flag(&mut bytes)? {
        Some(capture::decode(&mut bytes)?)
    } else {
        None
    };
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let terminal = if unpublished {
        server.is_none() && version == 0 && decision.is_some() && rejections == 0
    } else {
        server.as_ref().is_some_and(|s| !s.is_empty())
            && version > 0
            && matches!((rejections, decision), (0, None) | (3, Some(_)))
    };
    if !bytes.is_empty()
        || !terminal
        || store.as_slice() != actual
        || epoch < 0
        || revision < 1
        || revision > header(db)?.0
        || read_state(db)?.is_some_and(|s| epoch > s.enrollment_epoch)
        || !phi_core::pin_identity::accepts_owned_id(id.as_str())
        || !tombstone_expired(Some(deleted), wall).map_err(|_| Error::InvalidData)?
        || row
            .as_ref()
            .is_some_and(|c| c.id != id || c.revision >= revision || Some(c.decision) != decision)
        || r.get::<_, Vec<u8>>(0)? != digest[..16]
        || r.get::<_, i64>(1)? != 1
        || r.get::<_, i64>(2)? != 1
        || r.get::<_, i64>(3)? != epoch
        || r.get::<_, i64>(4)? != 0
        || r.get::<_, Vec<u8>>(5)? != id.as_bytes()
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
    Ok(Proof { epoch, id, row })
}

struct Completion {
    deleted: i64,
    unpublished: bool,
    rejections: i64,
}

fn record(
    db: &Connection,
    id: &RuleUuid,
    c: &Cursor,
    epoch: i64,
    wall: i64,
    completion: Completion,
) -> Result<(), Error> {
    let Completion {
        deleted,
        unpublished,
        rejections,
    } = completion;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let mut bytes = MAGIC.to_vec();
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    bytes.extend_from_slice(&store);
    for n in [epoch, revision, wall, deleted] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    field(&mut bytes, id.as_bytes());
    bytes.push(u8::from(c.server_id.is_some()));
    if let Some(s) = &c.server_id {
        field(&mut bytes, s.as_bytes());
    }
    bytes.extend_from_slice(&c.version.to_be_bytes());
    bytes.push(u8::from(c.delete_stamp.is_some()));
    if let Some(n) = c.delete_stamp {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    bytes.push(u8::try_from(rejections).map_err(|_| Error::InvalidData)?);
    bytes.push(u8::from(unpublished));
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM url_rules WHERE sync_uuid=?)",
        [id.as_bytes()],
        |r| r.get(0),
    )?;
    let row = if exists {
        Some(retention::deleted(db, id.as_bytes())?.ok_or(Error::InvalidData)?)
    } else {
        None
    };
    bytes.push(u8::from(row.is_some()));
    if let Some(row) = row {
        capture::encode(&mut bytes, &row);
    }
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,18,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,id.as_bytes(),revision,bytes,digest.as_slice()])?;
    Ok(())
}

/// A surviving soft row can outlive its cursor. A new parked live arrival may
/// already have a fresh cursor, but cannot erase this row before landing.
pub(in crate::data) fn orphan(db: &Connection, id: &[u8]) -> Result<bool, Error> {
    let uuid = RuleUuid::from_utf8(id).map_err(|_| Error::InvalidData)?;
    if let Some(c) = read_cursor(db, &uuid)?
        && (c.local.is_some()
            || c.pending_delete
            || c.tombstone
            || c.delete_stamp.is_some()
            || c.baseline.is_some()
            || c.outbound.is_some()
            || c.pending.is_none())
    {
        return Ok(false);
    }
    let Some(current) = retention::deleted(db, id)? else {
        return Ok(false);
    };
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=18 AND target_identity=? ORDER BY expected_revision DESC"))?;
    let mut rows = q.query([id])?;
    while let Some(row) = rows.next()? {
        let proof = read(db, row)?;
        if proof.epoch == epoch {
            return Ok(proof.row.is_some_and(|r| r == current));
        }
    }
    Ok(false)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=18"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        read(db, row)?;
    }
    Ok(())
}

/// Historical arrivals remain classified after cursor expiry. This proves only
/// their identity in the current enrollment, never a current merge baseline.
pub(in crate::data) fn retired_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=18 AND enrollment_epoch=?"
    ))?;
    let mut rows = q.query([epoch])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(key(&read(db, row)?.id));
    }
    Ok(result)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub expired: usize,
    pub deferred: usize,
    pub more: bool,
    after: Option<RuleUuid>,
}
impl Store<'_, '_> {
    pub fn sweep_sync_rule_cursor_retention(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.sweep_sync_rule_cursor_retention_step(token, handle, wall_ms))
    }
    fn sweep_sync_rule_cursor_retention_step(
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
        if active.rule_cursor_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let ids=self.db.prepare("SELECT identity FROM entity_cursors WHERE kind=5 AND deleted_at_ms IS NOT NULL AND identity>? ORDER BY identity LIMIT 26")?.query_map([active.rule_cursor_retention_after.as_ref().map_or(&[][..],RuleUuid::as_bytes)],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
        let mut p = Progress {
            more: ids.len() > 25,
            ..Default::default()
        };
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            for (index,id) in ids.iter().take(25).enumerate() {
                let id=RuleUuid::from_utf8(id).map_err(|_|Error::InvalidData)?;
                p.examined+=1;p.after=Some(id.clone());
                let (deleted,unpublished,rejections):(i64,bool,i64)=db.query_row("SELECT deleted_at_ms,deleted_before_publish,delete_rejections FROM entity_cursors WHERE kind=5 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                if !tombstone_expired(Some(deleted),wall_ms).map_err(|_|Error::InvalidData)? {continue}
                let c=read_cursor(db,&id)?.ok_or(Error::InvalidData)?;
                let retained:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status IN(0,1,3) AND p.kind=5 AND p.identity=?)",[id.as_bytes()],|r|r.get(0))?;
                if c.local.is_some() || c.pending_delete || c.tombstone || c.pending.is_some() || c.server.is_some() || c.baseline.is_some() || c.outbound.is_some() || retained || metadata::publication::held(db,&key(&id))? {
                    p.deferred+=1;continue;
                }
                record(db,&id,&c,active.state.enrollment_epoch,wall_ms,Completion { deleted, unpublished, rejections })?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncRuleCursorRetention(index*2))?;
                db.execute("DELETE FROM live_rejections WHERE kind=5 AND identity=?",[id.as_bytes()])?;
                db.execute("DELETE FROM entity_cursors WHERE kind=5 AND identity=?",[id.as_bytes()])?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncRuleCursorRetention(index*2+1))?;
                #[cfg(not(test))] let _=index;
                p.expired+=1;
            }
            Ok(())
        },|db| {super::super::validate(db)?;local_rules::validate(db,header(db)?.0)?;Ok(())})?;
        active.rule_cursor_retention_after = p.after.clone();
        active.rule_cursor_retention_done = !p.more;
        self.sync_session.active = Some(active);
        Ok(p)
    }
}
