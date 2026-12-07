//! Terminal dead-Space dispositions. Completed records retain the original live
//! input and captured ownership decision; they never grant publication authority.
use super::*;

const MAGIC: &[u8] = b"phi-bookmark-dead-owner-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

pub(super) fn dead_owners(db: &Connection) -> Result<BTreeSet<SpaceUuid>, Error> {
    state::bounded(
        db,
        "SELECT count(*),coalesce(sum(length(identity)),0) FROM entity_cursors WHERE kind=2",
    )?;
    db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND (pending_delete<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL)")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|b| SpaceUuid::from_utf8(&b?).map_err(|_| Error::InvalidData)).collect()
}
fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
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
pub(super) struct Proof {
    owner: SpaceUuid,
    server: String,
    version: i64,
    deleted: i64,
    pub(super) revision: i64,
}
impl Proof {
    pub(super) fn matches(&self, c: &state::Cursor) -> bool {
        c.owner.as_deref() == Some(self.owner.as_bytes())
            && c.server_id.as_deref() == Some(self.server.as_str())
            && c.deleted_at == Some(self.deleted)
            && (if c.pending.is_some() {
                self.version <= c.version
            } else {
                self.version == c.version
            })
            && c.local.is_none()
            && c.outbound.is_none()
    }
}

/// Space retention can remove a terminal child cursor. Retained receipts still
/// fence its old versions and explain descendants; this view is not written
/// back unless a new arrival actually completes a transition.
pub(super) fn restore_history(
    db: &Connection,
    cursors: &mut BTreeMap<BookmarkUuid, state::Cursor>,
    expired: &BTreeSet<BookmarkUuid>,
) -> Result<(), Error> {
    for (id, p) in proofs(db)? {
        if cursors.contains_key(&id) || expired.contains(&id) {
            continue;
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        // A receipt predating a later applied live incarnation cannot establish
        // that incarnation's owner. Its eventual expiry needs its own capture.
        let newer_live:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version>? AND reason=3 AND inferred_kind=3 AND disposition IN(2,4,10))",params![tag,p.version],|r|r.get(0))?;
        let later:Option<(String,i64)>=db.query_row("SELECT server_id,server_version FROM unreadable_arrivals WHERE tag_hash=? AND reason=5 AND disposition=7 AND server_version>? ORDER BY server_version DESC LIMIT 1",params![tag,p.version],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let mut c = state::Cursor {
            server_id: Some(p.server.clone()),
            version: p.version,
            owner: Some(p.owner.as_bytes().to_vec()),
            deleted_at: Some(p.deleted),
            blocked: newer_live,
            ..Default::default()
        };
        if let Some((server, version)) = later {
            if server != p.server {
                return Err(Error::InvalidData);
            }
            c.version = version;
        }
        cursors.insert(id, c);
    }
    Ok(())
}

pub(in crate::data::sync) fn retained_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    Ok(proofs(db)?.keys().map(key).collect())
}

pub(super) fn finish(
    db: &Connection,
    plans: &PagePlan<'_>,
    cursors: &mut BTreeMap<BookmarkUuid, state::Cursor>,
    now: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let epoch = read_state(db)?.ok_or(Error::InvalidData)?.enrollment_epoch;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut entries = Vec::new();
    // Finish all same-page terminal parents before capturing a child's context.
    // No physical claim may be discarded, even if its owner was hidden earlier.
    for (id, owner) in &plans.logical.discarded_for_dead_owner {
        if !plans.physical.deleted.contains(id) {
            continue;
        }
        let c = cursors.get_mut(id).ok_or(Error::InvalidData)?;
        if c.local.is_some()
            || c.baseline.is_some()
            || c.pending_delete
            || c.server_source != Some(3)
        {
            return Err(Error::InvalidData);
        }
        let payload = c.server.take().ok_or(Error::InvalidData)?;
        let server = c.server_id.clone().ok_or(Error::InvalidData)?;
        let deleted = c.deleted_at.unwrap_or(now.max(0));
        entries.push((
            id.clone(),
            owner.clone(),
            server,
            c.version,
            deleted,
            payload,
        ));
        c.owner = Some(owner.as_bytes().to_vec());
        c.deleted_at = Some(deleted);
        c.server_source = None;
        c.baseline_source = None;
        c.pending = None;
        c.pending_owner = None;
        c.outbound = None;
        c.delete_stamp = None;
    }
    for (id, owner, server, version, deleted, payload) in entries {
        let b = decoded(&payload, &id)?;
        let mut evidence = MAGIC.to_vec();
        evidence.extend_from_slice(&store);
        for n in [epoch, revision, deleted, version] {
            evidence.extend_from_slice(&n.to_be_bytes());
        }
        for v in [id.as_bytes(), owner.as_bytes(), server.as_bytes(), &payload] {
            field(&mut evidence, v);
        }
        let parent = value(&b.parent_uuid).str();
        if parent.is_empty() {
            if value(&b.space_uuid).str() != owner.as_str() {
                return Err(Error::InvalidData);
            }
            evidence.push(0);
        } else {
            let p = cursors
                .get(&BookmarkUuid::new(parent.into()).map_err(|_| Error::InvalidData)?)
                .ok_or(Error::InvalidData)?;
            if p.owner.as_deref() != Some(owner.as_bytes()) {
                return Err(Error::InvalidData);
            }
            // This is a captured classification, not a live parent reference:
            // a later valid move/resurrection of the parent cannot undo it.
            if p.pending_delete {
                evidence.push(1);
                evidence
                    .extend_from_slice(&p.delete_stamp.ok_or(Error::InvalidData)?.to_be_bytes());
            } else {
                evidence.push(2);
                evidence.extend_from_slice(&p.deleted_at.ok_or(Error::InvalidData)?.to_be_bytes());
            }
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        let (birthday, raw):(String, Vec<u8>)=db.query_row("SELECT birthday,envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version=? AND reason=3 AND inferred_kind=3",params![tag, version],|r|Ok((r.get(0)?,r.get(1)?)))?;
        field(&mut evidence, birthday.as_bytes());
        field(&mut evidence, &raw);
        if evidence.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::RecoveryRequired);
        }
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        let op = OperationId::from_bytes(digest[..16].try_into().map_err(|_| Error::InvalidData)?);
        if enrollment::contains(db, op)? || read_receipt(db, op)?.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? { return Err(Error::OperationIdConflict); }
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,19,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,id.as_bytes(),revision,evidence,digest.as_slice()])?;
        after()?;
        state::put(db, &id, &cursors[&id])?;
        db.execute(
            "UPDATE entity_cursors SET delete_rejections=0 WHERE kind=3 AND identity=?",
            [id.as_bytes()],
        )?;
        db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=3 AND disposition=0",params![birthday,tag,version])?;
        after()?;
    }
    Ok(())
}

pub(super) fn proofs(db: &Connection) -> Result<BTreeMap<BookmarkUuid, Proof>, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let current = read_state(db)?;
    let revision = header(db)?.0;
    let dead = dead_owners(db)?;
    let mut out = BTreeMap::<BookmarkUuid, Proof>::new();
    let mut held_bytes = 0_usize;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=19"
    ))?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let evidence: Vec<u8> = r.get(10)?;
        if evidence.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let mut input = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        let recorded_store = take::<16>(&mut input)?;
        let epoch = i64::from_be_bytes(take(&mut input)?);
        let rev = i64::from_be_bytes(take(&mut input)?);
        let deleted = i64::from_be_bytes(take(&mut input)?);
        let version = i64::from_be_bytes(take(&mut input)?);
        let id = BookmarkUuid::new(text(&mut input)?).map_err(|_| Error::InvalidData)?;
        let owner = SpaceUuid::new(text(&mut input)?).map_err(|_| Error::InvalidData)?;
        let server = text(&mut input)?;
        let payload = bytes(&mut input)?;
        let b = decoded(&payload, &id)?;
        let parent = value(&b.parent_uuid).str();
        let route = take::<1>(&mut input)?[0];
        let mut check = landing::Input {
            dead_owners: [owner.clone()].into_iter().collect(),
            arrivals: vec![landing::Arrival {
                payload: payload.clone(),
                server_id: server.clone(),
                version,
            }],
            ..Default::default()
        };
        match route {
            0 if parent.is_empty() && value(&b.space_uuid).str() == owner.as_str() => {}
            1 | 2 if !parent.is_empty() && parent != id.as_str() => {
                let stamp = i64::from_be_bytes(take(&mut input)?);
                if stamp < 0 {
                    return Err(Error::InvalidData);
                }
                check.cursors.insert(
                    BookmarkUuid::new(parent.into()).map_err(|_| Error::InvalidData)?,
                    landing::Cursor {
                        owner: Some(owner.clone()),
                        pending_delete: route == 1,
                        delete_decided_at: if route == 1 { stamp } else { 0 },
                        deleted_at: (route == 2).then_some(stamp),
                        ..Default::default()
                    },
                );
            }
            _ => return Err(Error::InvalidData),
        }
        let birthday = text(&mut input)?;
        let raw = bytes(&mut input)?;
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        let entries = arrivals::decode(&raw)?;
        if landing::plan(&check)
            .map_err(|_| Error::InvalidData)?
            .discarded_for_dead_owner
            .get(&id)
            != Some(&owner)
        {
            return Err(Error::InvalidData);
        }
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        if !input.is_empty()
            || recorded_store.as_slice() != store
            || epoch < 0
            || rev < 1
            || rev > revision
            || deleted < 0
            || version <= 0
            || server.is_empty()
            || birthday.is_empty()
            || current.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
            || entries.len() != 1
            || !entries
                .iter()
                .any(|e| !e.deleted && e.tag == tag && e.id == server && e.version == version)
            || r.get::<_, Vec<u8>>(0)? != digest[..16]
            || r.get::<_, i64>(1)? != 1
            || r.get::<_, i64>(2)? != 1
            || r.get::<_, i64>(3)? != epoch
            || r.get::<_, i64>(4)? != 0
            || r.get::<_, Vec<u8>>(5)? != id.as_bytes()
            || r.get::<_, i64>(6)? != rev
            || r.get::<_, Option<String>>(7)?.is_some()
            || r.get::<_, Option<Vec<u8>>>(8)?.is_some()
            || r.get::<_, Option<String>>(9)?.is_some()
            || r.get::<_, Vec<u8>>(11)? != digest
            || r.get::<_, i64>(12)? != 0
            || r.get::<_, Option<i64>>(13)? != Some(1)
        {
            return Err(Error::InvalidData);
        }
        if current
            .as_ref()
            .is_some_and(|s| s.enrollment_epoch == epoch)
        {
            if !dead.contains(&owner) {
                return Err(Error::InvalidData);
            }
            let proof = Proof {
                owner,
                server,
                version,
                deleted,
                revision: rev,
            };
            if out
                .get(&id)
                .is_none_or(|old| (old.version, old.revision) < (version, rev))
            {
                if let Some(old) = out.get(&id) {
                    held_bytes -=
                        id.as_bytes().len() + old.owner.as_bytes().len() + old.server.len();
                }
                held_bytes = held_bytes
                    .checked_add(
                        id.as_bytes().len() + proof.owner.as_bytes().len() + proof.server.len(),
                    )
                    .ok_or(Error::RecoveryRequired)?;
                if held_bytes > landing::MAX_INPUT_BYTES
                    || (!out.contains_key(&id) && out.len() >= landing::MAX_ROWS)
                {
                    return Err(Error::RecoveryRequired);
                }
                out.insert(id, proof);
            }
        }
    }
    Ok(out)
}
