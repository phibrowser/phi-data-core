//! Actual live inputs discarded for a confirmed dead Space. These records
//! preserve the policy cause; they are neither server deaths nor create grants.
use super::*;
use crate::data::sync::{arrivals as raw_arrivals, read_state};

const MAGIC: &[u8] = b"phi-pin-dead-owner-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

pub(super) fn dead_owners(db: &Connection) -> Result<BTreeSet<String>, Error> {
    let (count, bytes): (i64, i64) = db.query_row(
        "SELECT count(*),coalesce(sum(length(identity)),0) FROM entity_cursors WHERE kind=2",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if count > landing::MAX_ROWS as i64 || bytes > landing::MAX_INPUT_BYTES as i64 {
        return Err(Error::RecoveryRequired);
    }
    db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND (pending_delete<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL)")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|raw| phi_core::ids::SpaceUuid::from_utf8(&raw?).map(|s|s.as_str().to_owned()).map_err(|_|Error::InvalidData)).collect()
}
fn is_dead(db: &Connection, owner: &str) -> Result<bool, Error> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (pending_delete<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL))",[owner.as_bytes()],|r|r.get(0)).map_err(Into::into)
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(out)
}
fn bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let out = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(out)
}
fn text(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(input)?).map_err(|_| Error::InvalidData)
}
struct Proof {
    key: Key,
    server: String,
    version: i64,
    wall: i64,
    epoch: i64,
    revision: i64,
}
fn decode(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Proof, Error> {
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let wall = i64::from_be_bytes(take(&mut input)?);
    let version = i64::from_be_bytes(take(&mut input)?);
    let key = Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let server = text(&mut input)?;
    let payload = bytes(&mut input)?;
    let birthday = text(&mut input)?;
    let transport = bytes(&mut input)?;
    let PinOwner::Space(owner) = key.owner() else {
        return Err(Error::InvalidData);
    };
    cursors::payload(&payload, &key)?;
    let tag = entity_key(&key).tag().map_err(|_| Error::InvalidData)?;
    let entries = raw_arrivals::decode(&transport)?;
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let state = read_state(db)?;
    let input_plan = landing::Input {
        owners: vec![landing::Owner {
            identity: key.owner().clone(),
            eligible: false,
            permanently_deleted: true,
        }],
        arrivals: vec![landing::Arrival {
            payload,
            server_id: server.clone(),
            version,
        }],
        ..Default::default()
    };
    if landing::plan(&input_plan)
        .map_err(|_| Error::InvalidData)?
        .discarded_for_dead_owner
        .get(&key)
        != Some(key.owner())
        || !input.is_empty()
        || actual != store
        || epoch < 1
        || revision < 1
        || revision > header(db)?.0
        || wall < 0
        || version <= 0
        || server.is_empty()
        || birthday.is_empty()
        || state.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
        || entries.len() != 1
        || !entries
            .iter()
            .any(|e| !e.deleted && e.id == server && e.version == version && e.tag == tag)
        || row.get::<_, Vec<u8>>(0)? != digest[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != epoch
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Vec<u8>>(5)? != key.encode()
        || row.get::<_, i64>(6)? != revision
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    if state.as_ref().is_some_and(|s| s.enrollment_epoch == epoch) {
        if state.as_ref().and_then(|s| s.birthday.as_deref()) != Some(birthday.as_str())
            || !is_dead(db, owner)?
        {
            return Err(Error::InvalidData);
        }
        let retained:Option<Vec<u8>>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND ((reason=3 AND inferred_kind=4) OR reason=4)",params![birthday,tag,version],|r|r.get(0)).optional()?;
        // A later same-version contradiction adds evidence without erasing the
        // exact input already disposed of. Keep that historical receipt while
        // the ordinary raw-ledger gates withhold new effect authority.
        if retained
            .as_deref()
            .map(raw_arrivals::decode)
            .transpose()?
            .is_none_or(|retained| {
                !entries
                    .iter()
                    .all(|original| retained.iter().any(|cached| cached.raw == original.raw))
            })
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(Proof {
        key,
        server,
        version,
        wall,
        epoch,
        revision,
    })
}
fn proofs(db: &Connection, key: Option<&Key>) -> Result<BTreeMap<Key, Proof>, Error> {
    let epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    let mut out = BTreeMap::<Key, Proof>::new();
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=27 AND (?1 IS NULL OR target_identity=?1)"))?;
    let mut rows = q.query([key.map(Key::encode)])?;
    let mut total = 0usize;
    while let Some(row) = rows.next()? {
        let p = decode(db, row)?;
        if Some(p.epoch) != epoch {
            continue;
        }
        if let Some(old) = out.get(&p.key) {
            if old.server != p.server || (old.version == p.version && old.revision != p.revision) {
                return Err(Error::InvalidData);
            }
            if (old.version, old.revision) >= (p.version, p.revision) {
                continue;
            }
            total -= old.key.encode().len() + old.server.len();
        }
        total = total
            .checked_add(p.key.encode().len() + p.server.len())
            .ok_or(Error::RecoveryRequired)?;
        if total > landing::MAX_INPUT_BYTES
            || (!out.contains_key(&p.key) && out.len() >= landing::MAX_ROWS)
        {
            return Err(Error::RecoveryRequired);
        }
        out.insert(p.key.clone(), p);
    }
    Ok(out)
}
pub(super) fn current(db: &Connection, key: &Key) -> Result<Option<(String, i64)>, Error> {
    let Some(p) = proofs(db, Some(key))?.remove(key) else {
        return Ok(None);
    };
    let matches:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND server_id=? AND server_version=? AND deleted_at_ms=? AND owner_uuid=? AND local_claim IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_delete=0 AND delete_decided_at IS NULL AND delete_rejections=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0)",params![key.encode(),p.server,p.version,p.wall,key.owner_key().as_bytes()],|r|r.get(0))?;
    Ok(matches.then_some((p.server, p.version)))
}
pub(in crate::data::pins) fn validate(db: &Connection) -> Result<(), Error> {
    proofs(db, None)?;
    Ok(())
}

pub(in crate::data::pins) fn reservations(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<Vec<crate::data::pins::retired_history::Reference>, Error> {
    crate::data::pins::retired_history::read(db, 27, cutoff, |db, row| {
        let p = decode(db, row)?;
        Ok((p.epoch, p.revision, p.key))
    })
}

pub(super) fn finish(
    db: &Connection,
    logical: &landing::Plan,
    physical: &materialization::Plan,
    admitted: &BTreeMap<Key, &Incoming>,
    wall: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let epoch = read_state(db)?.ok_or(Error::InvalidData)?.enrollment_epoch;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    for (key, owner) in &logical.discarded_for_dead_owner {
        if !physical.deleted.contains(key) {
            continue;
        }
        let PinOwner::Space(space) = owner else {
            return Err(Error::InvalidData);
        };
        if !is_dead(db, space)? {
            return Err(Error::InvalidData);
        }
        if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND (local_claim IS NOT NULL OR pending_delete<>0 OR reconciled_payload IS NOT NULL OR server_payload IS NOT NULL OR pending_outbound IS NOT NULL))",[key.encode()],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
        let next = admitted.get(key).ok_or(Error::InvalidData)?;
        let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
        let (birthday,transport):(String,Vec<u8>)=db.query_row("SELECT birthday,envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![tag,next.transport.version],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let mut evidence = MAGIC.to_vec();
        evidence.extend_from_slice(&store);
        for n in [epoch, revision, wall.max(0), next.transport.version] {
            evidence.extend_from_slice(&n.to_be_bytes())
        }
        for value in [
            key.encode().as_slice(),
            next.transport.id.as_bytes(),
            next.plaintext.as_slice(),
            birthday.as_bytes(),
            transport.as_slice(),
        ] {
            field(&mut evidence, value)
        }
        if evidence.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::RecoveryRequired);
        }
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        let op = OperationId::from_bytes(digest[..16].try_into().map_err(|_| Error::InvalidData)?);
        if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?{return Err(Error::OperationIdConflict)}
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,27,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,key.encode(),revision,evidence,digest.as_slice()])?;
        after()?;
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO NOTHING",[key.encode()])?;
        db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,owner_uuid=?,server_payload=NULL,server_provenance=NULL,reconciled_payload=NULL,reconciled_provenance=NULL,pending_outbound=NULL,pending_inbound=NULL,pending_owner_uuid=NULL,local_claim=NULL,pending_partner_lineage=NULL,deleted_at_ms=?,pending_delete=0,pending_tombstone=0,deleted_before_publish=0,delete_decided_at=NULL,delete_rejections=0 WHERE kind=4 AND identity=?",params![next.transport.id,next.transport.version,space.as_bytes(),wall.max(0),key.encode()])?;
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE birthday=? AND tag_hash=? AND server_version<=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![birthday,tag,next.transport.version])?;
        after()?;
    }
    Ok(())
}

/// Lookup the exact earlier policy incarnation, not the newest orphan version.
pub(super) fn historical(
    db: &Connection,
    key: &Key,
    server: &str,
    version: i64,
    wall: i64,
) -> Result<Option<i64>, Error> {
    let Some(state) = read_state(db)? else {
        return Ok(None);
    };
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=27 AND target_identity=? AND enrollment_epoch=?"))?;
    let mut rows = q.query(params![key.encode(), state.enrollment_epoch])?;
    let mut found = None;
    while let Some(row) = rows.next()? {
        let p = decode(db, row)?;
        if p.server == server
            && p.version == version
            && p.wall == wall
            && found.replace(p.revision).is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
