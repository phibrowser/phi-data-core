//! A never-dispatched local reservation has a row, but no remote association.
use super::*;
use crate::data::sync::{journal, read_state, rebatch};
use phi_core::{ids::BatchId, pin_identity::Seed};
use rusqlite::types::ValueRef;

const PREFIX: &[u8] = b"phi-pin-retained-initial-v1\0";
struct Original {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: i64,
    key: Key,
    cursor: Vec<u8>,
    batch: BatchId,
    digest: [u8; 32],
    status: u8,
    sent_revision: i64,
    sent_scope: i64,
    sent: Vec<u8>,
}
pub(super) fn recognizes(raw: &[u8]) -> bool {
    raw.starts_with(PREFIX)
}
fn field(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u64).to_be_bytes());
    out.extend(raw);
}
fn take<const N: usize>(raw: &mut &[u8]) -> Result<[u8; N], Error> {
    let v = raw
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *raw = &raw[N..];
    Ok(v)
}
fn bytes(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let value = raw.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[len..];
    Ok(value)
}
fn encode(v: &Original) -> Vec<u8> {
    let mut raw = PREFIX.to_vec();
    raw.extend(v.store.as_bytes());
    field(&mut raw, v.birthday.as_bytes());
    for n in [v.epoch, v.revision] {
        raw.extend(n.to_be_bytes());
    }
    field(&mut raw, &v.key.encode());
    field(&mut raw, &v.cursor);
    raw.extend(v.batch.as_bytes());
    raw.extend(v.digest);
    raw.push(v.status);
    for n in [v.sent_revision, v.sent_scope] {
        raw.extend(n.to_be_bytes());
    }
    field(&mut raw, &v.sent);
    raw
}
fn decode(raw: &[u8], bound: Option<(StoreId, StoreRevision)>) -> Result<Original, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(PREFIX).ok_or(Error::InvalidData)?;
    let v = Original {
        store: StoreId::from_bytes(take(&mut input)?),
        birthday: String::from_utf8(bytes(&mut input)?).map_err(|_| Error::InvalidData)?,
        epoch: i64::from_be_bytes(take(&mut input)?),
        revision: i64::from_be_bytes(take(&mut input)?),
        key: Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?,
        cursor: bytes(&mut input)?,
        batch: BatchId::from_bytes(take(&mut input)?),
        digest: take(&mut input)?,
        status: take::<1>(&mut input)?[0],
        sent_revision: i64::from_be_bytes(take(&mut input)?),
        sent_scope: i64::from_be_bytes(take(&mut input)?),
        sent: bytes(&mut input)?,
    };
    if !input.is_empty()
        || v.birthday.is_empty()
        || v.epoch < 1
        || v.revision < 1
        || v.sent_revision < 1
        || v.sent_revision >= v.revision
        || v.sent_scope < 0
        || !matches!(v.status, 6 | 7)
        || bound.is_some_and(|(s, r)| s != v.store || r.get().checked_add(1) != Some(v.revision))
        || encode(&v) != raw
    {
        return Err(Error::InvalidData);
    }
    image(&v)?;
    Ok(v)
}
fn image(v: &Original) -> Result<Image, Error> {
    let cells = decode_row(&v.cursor)?;
    let value = |id| {
        cells
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(Error::InvalidData)
    };
    if value(1)? != ValueRef::Integer(4)
        || value(2)? != ValueRef::Blob(&v.key.encode())
        || value(4)? != ValueRef::Integer(0)
        || value(9)? != ValueRef::Integer(1)
        || value(13)? != ValueRef::Blob(v.key.owner_key().as_bytes())
    {
        return Err(Error::InvalidData);
    }
    for id in [3, 5, 6, 7, 8, 11, 14, 15, 18, 21, 22, 23, 27, 28, 30, 31] {
        if value(id)? != ValueRef::Null {
            return Err(Error::InvalidData);
        }
    }
    for id in [16, 17, 19, 20, 24, 25, 26, 29, 32] {
        if value(id)? != ValueRef::Integer(0) {
            return Err(Error::InvalidData);
        }
    }
    let (ValueRef::Text(local), ValueRef::Blob(payload)) = (value(10)?, value(12)?) else {
        return Err(Error::InvalidData);
    };
    let row = LocalTabId::new(
        std::str::from_utf8(local)
            .map_err(|_| Error::InvalidData)?
            .into(),
    )
    .map_err(|_| Error::InvalidData)?;
    let current = cursors::payload(payload, &v.key)?;
    let sent = cursors::payload(&v.sent, &v.key)?;
    let high = phi_core::projection::logical_max(&current)
        .unwrap_or(0)
        .max(phi_core::projection::logical_max(&sent).unwrap_or(0));
    Ok(Image {
        key: v.key.clone(),
        context: (v.birthday.clone(), v.epoch),
        server: None,
        version: 0,
        high,
        terminal: false,
        physical: Some(Physical {
            row,
            seed: Seed::new(payload.to_vec()).map_err(|_| Error::InvalidData)?,
        }),
    })
}
pub(super) fn metadata(raw: &[u8]) -> Result<Image, Error> {
    image(&decode(raw, None)?)
}
pub(super) fn inspect(raw: &[u8], store: StoreId, view: StoreRevision) -> Result<Image, Error> {
    image(&decode(raw, Some((store, view)))?)
}
pub(super) fn comparison(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = decode(raw, None)?;
    v.revision = 0;
    Ok(encode(&v))
}
pub(super) fn at_view(raw: &[u8], view: StoreRevision) -> Result<Vec<u8>, Error> {
    let mut v = decode(raw, None)?;
    v.revision = view.get().checked_add(1).ok_or(Error::InvalidData)?;
    let result = encode(&v);
    decode(&result, Some((v.store, view)))?;
    Ok(result)
}
fn matches(j: &journal::Journal, v: &Original, row: &LocalTabId) -> bool {
    let r = j.artifact.record();
    r.context.store == v.store
        && r.context.enrollment_epoch == v.epoch
        && j.artifact.request().birthday() == v.birthday
        && r.context.batch == v.batch
        && r.request_digest == v.digest
        && j.status as u8 == v.status
        && r.entries.iter().any(|e| {
            let s = &e.snapshot;
            s.key.kind == phi_core::projection::Kind::Pin
                && s.key.identity == v.key.encode()
                && s.local_claim.as_deref() == Some(row.as_str())
                && !s.deleted
                && s.base_server_id.is_none()
                && s.base_server_version == 0
                && s.local_revision == v.sent_revision
                && s.scope_generation == Some(v.sent_scope)
                && s.projection.as_ref() == Some(&v.sent)
        })
}
pub(super) fn capture(db: &Connection, key: &Key) -> Result<Option<Vec<u8>>, Error> {
    let local: Option<String> = db.query_row("SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=? AND server_id IS NULL AND server_version=0 AND pending_outbound IS NOT NULL AND pending_delete=0",[key.encode()],|r|r.get(0)).optional()?.flatten();
    let Some(local) = local else {
        return Ok(None);
    };
    // An earlier unsent artifact cannot reclassify a later attempted, rejected
    // or conflicted incarnation. Size-rejected parents are admitted only via
    // their canonical child chain below; active requests remain driver-owned.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM live_rejections WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND c.identity=?1 AND b.status NOT IN (5,6,7))",[key.encode()],|r|r.get::<_,bool>(0))? {
        return Ok(None);
    }
    let state = read_state(db)?.ok_or(Error::UnsupportedState)?;
    let store = StoreId::from_bytes(
        db.query_row("SELECT store_uuid FROM store_meta", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })?
        .try_into()
        .map_err(|_| Error::InvalidData)?,
    );
    let (revision, _) = header(db)?;
    let view = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
    let mut q = db.prepare("SELECT c.batch_uuid FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND c.identity=? AND c.local_claim=? AND b.status IN (6,7) ORDER BY c.batch_uuid")?;
    for batch in q.query_map(params![key.encode(), local], |r| r.get::<_, Vec<u8>>(0))? {
        let batch = BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        rebatch::validate(db, &j)?;
        let Some(sent) = j
            .artifact
            .record()
            .entries
            .iter()
            .map(|e| &e.snapshot)
            .find(|s| {
                s.key.kind == phi_core::projection::Kind::Pin
                    && s.key.identity == key.encode()
                    && s.local_claim.as_deref() == Some(&local)
                    && !s.deleted
                    && s.base_server_id.is_none()
                    && s.base_server_version == 0
            })
        else {
            continue;
        };
        let v = Original {
            store,
            birthday: state.birthday.clone().ok_or(Error::UnsupportedState)?,
            epoch: state.enrollment_epoch,
            revision: revision.checked_add(1).ok_or(Error::InvalidData)?,
            key: key.clone(),
            cursor: capture_row(db, key)?,
            batch,
            digest: j.artifact.record().request_digest,
            status: j.status as u8,
            sent_revision: sent.local_revision,
            sent_scope: sent.scope_generation.ok_or(Error::InvalidData)?,
            sent: sent.projection.clone().ok_or(Error::InvalidData)?,
        };
        let raw = encode(&v);
        if raw.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::UnsupportedState);
        }
        if decode(&raw, Some((store, view))).is_err() {
            return Ok(None);
        }
        verify(db, &raw, store, view)?;
        return Ok(Some(raw));
    }
    Ok(None)
}
pub(super) fn verify(
    db: &Connection,
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<(), Error> {
    let v = decode(raw, Some((store, view)))?;
    let state = read_state(db)?;
    if state.as_ref().is_some_and(|s| v.epoch > s.enrollment_epoch) {
        return Err(Error::InvalidData);
    }
    if let Some(state) = state.filter(|s| s.enrollment_epoch == v.epoch) {
        if state.birthday.as_ref() != Some(&v.birthday) {
            return Err(Error::InvalidData);
        }
        let j = journal::read(db, v.batch)?.ok_or(Error::InvalidData)?;
        rebatch::validate(db, &j)?;
        if !matches(&j, &v, &image(&v)?.physical.ok_or(Error::InvalidData)?.row) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
