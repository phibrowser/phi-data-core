//! Unknown-kind input recorded while a Pin scope choice is pending (review
//! R-g2-4, 2026-11-04). The raw ledger keeps no arrival order, so the page
//! transaction that first records an unknown-kind arrival (reason 2) during a
//! pending choice also writes this marker (lifecycle kind 39). Only marked
//! input can be a newer client's Pin held by the choice; input recorded before
//! the choice was already stable-scope input and cannot be a conversion source,
//! so it neither gates Apply nor produces a wait, and stays raw for ordinary
//! landing afterwards. The marker grants no landing or conversion authority.
use super::*;
use std::collections::BTreeSet;

const KIND: i64 = 39;
const MAGIC: &[u8] = b"phi-pin-scope-unknown-kind-v1\0";

struct Marker {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: i64,
    tag: String,
    version: i64,
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes);
}
impl Marker {
    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(self.store.as_bytes());
        field(&mut out, self.birthday.as_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        field(&mut out, self.tag.as_bytes());
        out.extend(self.version.to_be_bytes());
        out
    }
    fn id(evidence: &[u8]) -> OperationId {
        let mut h = Sha256::new();
        h.update(b"phi-pin-scope-unknown-kind-id-v1\0");
        h.update(evidence);
        let digest: [u8; 32] = h.finalize().into();
        OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
    }
}
fn decode(raw: &[u8]) -> Result<Marker, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut r = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let mut take = |n: usize| -> Result<&[u8], Error> {
        let (head, rest) = r.split_at_checked(n).ok_or(Error::InvalidData)?;
        r = rest;
        Ok(head)
    };
    let store = StoreId::from_bytes(take(16)?.try_into().map_err(|_| Error::InvalidData)?);
    let len = |b: &[u8]| -> Result<usize, Error> {
        usize::try_from(u64::from_be_bytes(
            b.try_into().map_err(|_| Error::InvalidData)?,
        ))
        .map_err(|_| Error::InvalidData)
    };
    let n = len(take(8)?)?;
    let birthday = String::from_utf8(take(n)?.to_vec()).map_err(|_| Error::InvalidData)?;
    let int = |b: &[u8]| -> Result<i64, Error> {
        Ok(i64::from_be_bytes(
            b.try_into().map_err(|_| Error::InvalidData)?,
        ))
    };
    let epoch = int(take(8)?)?;
    let revision = int(take(8)?)?;
    let n = len(take(8)?)?;
    let tag = String::from_utf8(take(n)?.to_vec()).map_err(|_| Error::InvalidData)?;
    let version = int(take(8)?)?;
    let marker = Marker {
        store,
        birthday,
        epoch,
        revision,
        tag,
        version,
    };
    if !r.is_empty()
        || marker.birthday.is_empty()
        || marker.tag.is_empty()
        || marker.epoch < 1
        || marker.revision < 1
        || marker.version < 1
        || marker.encode() != raw
    {
        return Err(Error::InvalidData);
    }
    Ok(marker)
}
fn store(db: &Connection) -> Result<StoreId, Error> {
    let raw: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    Ok(StoreId::from_bytes(
        raw.try_into().map_err(|_| Error::InvalidData)?,
    ))
}

/// Called by the page transaction right after it first records an
/// unknown-kind arrival. Writes nothing unless a Pin scope choice is pending.
pub(in crate::data) fn record(
    db: &Connection,
    birthday: &str,
    epoch: i64,
    tag: &str,
    version: i64,
) -> Result<(), Error> {
    // The page may itself register the pending choice (a peer's scope
    // decision in the same page writes desired revision = this page's
    // revision), so read the scope in the landing view of this page, as the
    // kind-34 capture does (review R-g2-10).
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    if state_in_view(db, View::landing(db, revision)?)?.is_none_or(|s| s.pending.is_none()) {
        return Ok(());
    }
    let marker = Marker {
        store: store(db)?,
        birthday: birthday.into(),
        epoch,
        revision,
        tag: tag.into(),
        version,
    };
    let evidence = marker.encode();
    decode(&evidence)?;
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,1,?,0,NULL,?,?,?,0,1)",params![Marker::id(&evidence).as_bytes().as_slice(),KIND,marker.epoch,marker.revision,evidence,digest.as_slice()])?;
    Ok(())
}

/// Whether held unknown-kind input (reason 2, disposition 0) was first
/// recorded during the current pending choice. Such input holds Apply as
/// `UnreadableInput`; earlier unknown-kind input does not.
pub(in crate::data) fn held_during_choice(db: &Connection) -> Result<bool, Error> {
    let Some(pending) = state(db)?.and_then(|s| s.pending) else {
        return Ok(false);
    };
    let mut marked = BTreeSet::new();
    let mut q = db
        .prepare("SELECT evidence FROM lifecycle_journals WHERE kind=? AND expected_revision>=?")?;
    let mut rows = q.query(params![KIND, pending.revision.get()])?;
    while let Some(row) = rows.next()? {
        let m = decode(&row.get::<_, Vec<u8>>(0)?)?;
        marked.insert((m.birthday, m.tag, m.version));
    }
    let mut q = db.prepare(
        "SELECT birthday,tag_hash,server_version FROM unreadable_arrivals WHERE reason=2 AND disposition=0",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        if marked.contains(&(row.get(0)?, row.get(1)?, row.get(2)?)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Mount validation: exact format, journal columns and revision bounds. A
/// marker of the current account context (sync birthday and enrollment epoch)
/// must name an existing unknown-kind ledger row; the ledger is never pruned
/// within that context. Sync retirement (cleanup, reset) deletes the raw
/// ledger but keeps journals, so a marker of a retired birthday or epoch is
/// inert history. A ledger row without a marker was recorded before any
/// pending choice that is still current.
pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let view = header(db)?.0;
    let own = store(db)?;
    let current = crate::data::sync::read_state(db)?
        .and_then(|s| s.birthday.map(|b| (b, s.enrollment_epoch)));
    let mut q = db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=?")?;
    let mut rows = q.query([KIND])?;
    while let Some(row) = rows.next()? {
        let evidence: Vec<u8> = row.get(10)?;
        let marker = decode(&evidence)?;
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        if row.get::<_, Vec<u8>>(0)? != Marker::id(&evidence).as_bytes()
            || row.get::<_, i64>(1)? != 1
            || row.get::<_, i64>(2)? != 1
            || row.get::<_, i64>(3)? != marker.epoch
            || row.get::<_, i64>(4)? != 0
            || row.get::<_, Option<Vec<u8>>>(5)?.is_some()
            || row.get::<_, Option<i64>>(6)? != Some(marker.revision)
            || row.get::<_, Option<String>>(7)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
            || row.get::<_, Option<String>>(9)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
            || row.get::<_, i64>(12)? != 0
            || row.get::<_, Option<i64>>(13)? != Some(1)
            || marker.store != own
            || marker.revision > view
        {
            return Err(Error::InvalidData);
        }
        if current.as_ref() == Some(&(marker.birthday.clone(), marker.epoch))
            && !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?)",
                params![marker.birthday, marker.tag, marker.version],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(0)
}
