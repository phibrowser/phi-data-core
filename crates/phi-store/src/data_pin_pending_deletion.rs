//! Queued authored deletion, preserved exactly without issuing or settling it.
use super::*;
use crate::data::sync::read_state;
use publication::tombstones::unassociated;
use rusqlite::types::ValueRef;

const PREFIX: &[u8] = b"phi-pin-retained-pending-deletion-v1\0";
struct Original {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: i64,
    decision: local_deletion::Decision,
    row: Vec<u8>,
    association_loss: Option<Vec<u8>>,
    rejection: Option<Vec<u8>>,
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
    let v = raw.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[len..];
    Ok(v)
}
fn text(raw: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(raw)?).map_err(|_| Error::InvalidData)
}
fn encode(v: &Original) -> Vec<u8> {
    let mut raw = PREFIX.to_vec();
    raw.extend(v.store.as_bytes());
    field(&mut raw, v.birthday.as_bytes());
    for n in [v.epoch, v.revision, v.decision.revision, v.decision.stamp] {
        raw.extend(n.to_be_bytes());
    }
    field(&mut raw, v.decision.local.as_str().as_bytes());
    field(&mut raw, &v.decision.identity.encode());
    field(&mut raw, &v.decision.date.encode());
    field(&mut raw, &v.row);
    raw.push(u8::from(v.association_loss.is_some()));
    if let Some(source) = &v.association_loss {
        field(&mut raw, source);
    }
    raw.push(u8::from(v.rejection.is_some()));
    if let Some(r) = &v.rejection {
        field(&mut raw, r);
    }
    raw
}
fn decode(raw: &[u8], bound: Option<(StoreId, StoreRevision)>) -> Result<Original, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(PREFIX).ok_or(Error::InvalidData)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    let birthday = text(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let original_revision = i64::from_be_bytes(take(&mut input)?);
    let stamp = i64::from_be_bytes(take(&mut input)?);
    let local = LocalTabId::new(text(&mut input)?).map_err(|_| Error::InvalidData)?;
    let identity = Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let date = LocalTimestamp::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let row = bytes(&mut input)?;
    let association_loss = match take(&mut input)? {
        [0] => None,
        [1] => {
            let source = bytes(&mut input)?;
            unassociated::retained_source_shape(&source)?;
            Some(source)
        }
        _ => return Err(Error::InvalidData),
    };
    let rejection = match take(&mut input)? {
        [0] => None,
        [1] => {
            let r = bytes(&mut input)?;
            crate::data::sync::validate_rejection_image(&r)?;
            Some(r)
        }
        _ => return Err(Error::InvalidData),
    };
    if !input.is_empty()
        || birthday.is_empty()
        || epoch < 1
        || revision < 1
        || original_revision < 1
        || original_revision >= revision
        || stamp < 0
        || !phi_core::pin_identity::accepts_lineage(identity.lineage())
        || bound.is_some_and(|(s, view)| s != store || view.get().checked_add(1) != Some(revision))
    {
        return Err(Error::InvalidData);
    }
    let value = Original {
        store,
        birthday,
        epoch,
        revision,
        decision: local_deletion::Decision {
            identity,
            local,
            revision: original_revision,
            stamp,
            date,
        },
        row,
        association_loss,
        rejection,
    };
    image(&value)?;
    if encode(&value) != raw {
        return Err(Error::InvalidData);
    }
    Ok(value)
}
fn image(v: &Original) -> Result<(Image, u8), Error> {
    let cells = decode_row(&v.row)?;
    let value = |id| {
        cells
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(Error::InvalidData)
    };
    let key = &v.decision.identity;
    let (ValueRef::Integer(version), ValueRef::Integer(count)) = (value(4)?, value(19)?) else {
        return Err(Error::InvalidData);
    };
    let server = match (value(3)?, v.association_loss.as_ref()) {
        (ValueRef::Text(s), None) if !s.is_empty() && version > 0 => Some(
            std::str::from_utf8(s)
                .map_err(|_| Error::InvalidData)?
                .to_owned(),
        ),
        (ValueRef::Null, Some(_)) if version == 0 && count == 0 && value(5)? == ValueRef::Null => {
            None
        }
        _ => return Err(Error::InvalidData),
    };
    if !(0..3).contains(&count)
        || value(1)? != ValueRef::Integer(4)
        || value(2)? != ValueRef::Blob(&key.encode())
        || value(9)? != ValueRef::Integer(1)
        || value(13)? != ValueRef::Blob(key.owner_key().as_bytes())
        || value(17)? != ValueRef::Integer(1)
        || value(18)? != ValueRef::Integer(v.decision.stamp)
    {
        return Err(Error::InvalidData);
    }
    for id in [10, 11, 12, 14, 15, 21, 22, 23, 27, 28, 30, 31] {
        if value(id)? != ValueRef::Null {
            return Err(Error::InvalidData);
        }
    }
    for id in [16, 20, 24, 25, 26, 29, 32] {
        if value(id)? != ValueRef::Integer(0) {
            return Err(Error::InvalidData);
        }
    }
    let mut high = v.decision.stamp;
    for (payload, source) in [(5, 7), (6, 8)] {
        match (value(payload)?, value(source)?) {
            (ValueRef::Null, ValueRef::Null) => (),
            (ValueRef::Blob(raw), ValueRef::Integer(1..=3)) => {
                let entity = cursors::payload(raw, key)?;
                high = high.max(phi_core::projection::logical_max(&entity).unwrap_or(0));
            }
            _ => return Err(Error::InvalidData),
        }
    }
    Ok((
        Image {
            key: key.clone(),
            context: (v.birthday.clone(), v.epoch),
            server,
            version,
            high,
            terminal: false,
            physical: None,
        },
        count as u8,
    ))
}
pub(super) fn metadata(raw: &[u8]) -> Result<Image, Error> {
    image(&decode(raw, None)?).map(|v| v.0)
}
pub(super) fn supersession_bound(raw: &[u8]) -> Result<(String, i64), Error> {
    let v = decode(raw, None)?;
    if let Some(raw) = &v.association_loss {
        return unassociated::retained_source_bound(raw);
    }
    let image = image(&v)?.0;
    Ok((image.server.ok_or(Error::InvalidData)?, image.version))
}
pub(super) fn historical_claim(db: &Connection, raw: &[u8]) -> Result<LocalTabId, Error> {
    let v = decode(raw, None)?;
    if local_deletion::at(db, &v.decision.identity, v.decision.revision)?.as_ref()
        != Some(&v.decision)
    {
        return Err(Error::InvalidData);
    }
    Ok(v.decision.local)
}
pub(super) fn inspect(raw: &[u8], store: StoreId, view: StoreRevision) -> Result<Image, Error> {
    image(&decode(raw, Some((store, view)))?).map(|v| v.0)
}
pub(super) fn comparison(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = decode(raw, None)?;
    v.revision = 0;
    Ok(encode(&v))
}
pub(super) fn at_view(raw: &[u8], view: StoreRevision) -> Result<Vec<u8>, Error> {
    let mut v = decode(raw, None)?;
    v.revision = view.get().checked_add(1).ok_or(Error::InvalidData)?;
    let out = encode(&v);
    decode(&out, Some((v.store, view)))?;
    Ok(out)
}
pub(super) fn capture(db: &Connection, key: &Key) -> Result<Option<Vec<u8>>, Error> {
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND pending_delete=1 AND local_claim IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_outbound IS NULL AND hidden=0 AND refused=0 AND purged=0 AND deleted_at_ms IS NULL AND deleted_before_publish=0)", [key.encode()], |r| r.get::<_,bool>(0))? { return Ok(None); }
    let Some(decision) = local_deletion::latest(db, key)? else {
        return Ok(None);
    };
    let state = read_state(db)?.ok_or(Error::InvalidData)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let view = StoreRevision::new(header(db)?.0).map_err(|_| Error::InvalidData)?;
    let unassociated: bool = db.query_row(
        "SELECT server_id IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",
        [key.encode()],
        |r| r.get(0),
    )?;
    let association_loss = if unassociated {
        let Some(source) = unassociated::retained_source(db, &decision)? else {
            return Ok(None);
        };
        Some(source)
    } else {
        None
    };
    let v = Original {
        store,
        birthday: state.birthday.ok_or(Error::UnsupportedState)?,
        epoch: state.enrollment_epoch,
        revision: view.get().checked_add(1).ok_or(Error::InvalidData)?,
        decision,
        row: capture_row(db, key)?,
        association_loss,
        rejection: crate::data::sync::capture_rejection(
            db,
            &phi_core::sync::prepared::EntityKey {
                kind: phi_core::projection::Kind::Pin,
                identity: key.encode(),
            },
        )?,
    };
    let raw = encode(&v);
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    if decode(&raw, Some((store, view))).is_err() {
        return Ok(None);
    }
    verify(db, &raw, store, view)?;
    Ok(Some(raw))
}
pub(super) fn verify(
    db: &Connection,
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<(), Error> {
    let v = decode(raw, Some((store, view)))?;
    let (image, count) = image(&v)?;
    if local_deletion::at(db, &v.decision.identity, v.decision.revision)?.as_ref()
        != Some(&v.decision)
    {
        return Err(Error::InvalidData);
    }
    let state = read_state(db)?;
    if state.as_ref().is_some_and(|s| v.epoch > s.enrollment_epoch) {
        return Err(Error::InvalidData);
    }
    if let Some(state) = state.filter(|s| s.enrollment_epoch == v.epoch) {
        if state.birthday.as_ref() != Some(&v.birthday) {
            return Err(Error::InvalidData);
        }
        if let Some(source) = &v.association_loss {
            unassociated::verify_retained_source(db, &v.decision, source)?;
        }
        if count != 0
            && !publication::tombstones::historical_rejections(
                db,
                &image.key,
                v.decision.revision,
                v.decision.stamp,
                image.server.as_deref().ok_or(Error::InvalidData)?,
                image.version,
                count,
            )?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
