//! Original terminal obligations, without expiring their cursors. The same
//! lifecycle classification serves retention and whole-scope preservation.
use super::*;
use phi_core::ids::{StoreId, StoreRevision};
use rusqlite::types::ValueRef;

const PREFIX: &[u8] = b"phi-pin-retained-terminal-v1\0";

pub(in crate::data) struct Image {
    pub key: Key,
    pub context: (String, i64),
    pub server: Option<String>,
    pub version: i64,
    pub high: i64,
}
struct Original {
    store: StoreId,
    birthday: String,
    proof: Proof,
    row: Vec<u8>,
    rejection: Option<Vec<u8>>,
}
fn encode(original: &Original) -> Vec<u8> {
    let p = &original.proof;
    let mut raw = PREFIX.to_vec();
    raw.extend(original.store.as_bytes());
    field(&mut raw, original.birthday.as_bytes());
    for n in [p.epoch, p.revision, p.deleted, p.version] {
        raw.extend(n.to_be_bytes());
    }
    field(&mut raw, &p.key.encode());
    raw.push(u8::from(p.server.is_some()));
    if let Some(server) = &p.server {
        field(&mut raw, server.as_bytes());
    }
    raw.push(u8::from(p.decision.is_some()));
    if let Some((revision, stamp)) = p.decision {
        raw.extend(revision.to_be_bytes());
        raw.extend(stamp.to_be_bytes());
    }
    raw.push(p.rejections);
    raw.push(match p.cause {
        Cause::NeverPublished => 0,
        Cause::MissingAssociation => 1,
        Cause::DeadOwner => 2,
        Cause::DeathOrRequest => 3,
    });
    raw.push(u8::from(p.origin.is_some()));
    if let Some((server, version)) = &p.origin {
        field(&mut raw, server.as_bytes());
        raw.extend(version.to_be_bytes());
    }
    field(&mut raw, &original.row);
    raw.push(u8::from(original.rejection.is_some()));
    if let Some(rejection) = &original.rejection {
        field(&mut raw, rejection);
    }
    raw
}
fn decode(raw: &[u8], expected: Option<(StoreId, StoreRevision)>) -> Result<Original, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(PREFIX).ok_or(Error::InvalidData)?;
    let original_store = StoreId::from_bytes(take(&mut input)?);
    let birthday = text(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let deleted = i64::from_be_bytes(take(&mut input)?);
    let version = i64::from_be_bytes(take(&mut input)?);
    let key = Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let server = if flag(&mut input)? {
        Some(text(&mut input)?)
    } else {
        None
    };
    let decision = if flag(&mut input)? {
        Some((
            i64::from_be_bytes(take(&mut input)?),
            i64::from_be_bytes(take(&mut input)?),
        ))
    } else {
        None
    };
    let [rejections] = take(&mut input)?;
    let cause = match take(&mut input)? {
        [0] => Cause::NeverPublished,
        [1] => Cause::MissingAssociation,
        [2] => Cause::DeadOwner,
        [3] => Cause::DeathOrRequest,
        _ => return Err(Error::InvalidData),
    };
    let origin = if flag(&mut input)? {
        Some((text(&mut input)?, i64::from_be_bytes(take(&mut input)?)))
    } else {
        None
    };
    let row = bytes(&mut input)?;
    let rejection = if flag(&mut input)? {
        let raw = bytes(&mut input)?;
        crate::data::sync::validate_rejection_image(&raw)?;
        Some(raw)
    } else {
        None
    };
    let p = Proof {
        key,
        epoch,
        revision,
        deleted,
        version,
        server,
        decision,
        rejections,
        cause,
        origin,
    };
    if !input.is_empty()
        || birthday.is_empty()
        || epoch < 1
        || revision < 1
        || expected.is_some_and(|(store, view)| {
            original_store != store || revision != view.get().saturating_add(1)
        })
        || deleted < 0
        || !shape(&p)
        || p.decision
            .is_some_and(|(r, s)| r < 1 || r >= revision || s < 0)
        || p.server.as_ref().is_some_and(|s| s.is_empty())
        || (p.server.is_some() != (version > 0))
        || version < 0
    {
        return Err(Error::InvalidData);
    }
    let cells = crate::data::pins::retained::decode_row(&row)?;
    let value = |id| {
        cells
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(Error::InvalidData)
    };
    let key_bytes = p.key.encode();
    if value(1)? != ValueRef::Integer(4)
        || value(2)? != ValueRef::Blob(&key_bytes)
        || value(3)?
            != p.server
                .as_ref()
                .map_or(ValueRef::Null, |s| ValueRef::Text(s.as_bytes()))
        || value(4)? != ValueRef::Integer(p.version)
        || value(9)? != ValueRef::Integer(1)
        || value(13)? != ValueRef::Blob(p.key.owner_key().as_bytes())
        || value(18)?
            != p.decision
                .map_or(ValueRef::Null, |(_, s)| ValueRef::Integer(s))
        || value(19)? != ValueRef::Integer(i64::from(p.rejections))
        || value(21)? != ValueRef::Integer(p.deleted)
        || value(32)? != ValueRef::Integer(i64::from(matches!(p.cause, Cause::NeverPublished)))
    {
        return Err(Error::InvalidData);
    }
    for id in [5, 6, 7, 8, 10, 11, 12, 14, 15, 22, 23, 27, 28, 30, 31] {
        if value(id)? != ValueRef::Null {
            return Err(Error::InvalidData);
        }
    }
    for id in [16, 17, 20, 24, 25, 26, 29] {
        if value(id)? != ValueRef::Integer(0) {
            return Err(Error::InvalidData);
        }
    }
    let original = Original {
        store: original_store,
        birthday,
        proof: p,
        row,
        rejection,
    };
    if encode(&original) != raw {
        return Err(Error::InvalidData);
    }
    Ok(original)
}
fn image(original: Original) -> Image {
    let p = original.proof;
    Image {
        key: p.key,
        context: (original.birthday, p.epoch),
        server: p.server,
        version: p.version,
        high: p.decision.map_or(0, |(_, s)| s),
    }
}
pub(in crate::data) fn metadata(raw: &[u8]) -> Result<Image, Error> {
    decode(raw, None).map(image)
}
/// Bound for checking an old supersession receipt only, never a current CAS
/// association. Missing-association policy retains its exact prior request base.
pub(in crate::data) fn supersession_bound(raw: &[u8]) -> Result<Option<(String, i64)>, Error> {
    let p = decode(raw, None)?.proof;
    Ok(if matches!(p.cause, Cause::MissingAssociation) {
        p.origin
    } else {
        p.server.map(|s| (s, p.version))
    })
}
/// Historical requester only. This does not establish a current physical claim.
pub(in crate::data) fn historical_claim(
    db: &Connection,
    raw: &[u8],
) -> Result<Option<phi_core::ids::LocalTabId>, Error> {
    let p = decode(raw, None)?.proof;
    let Some((revision, stamp)) = p.decision else {
        return Ok(None);
    };
    let decision = local_deletion::at(db, &p.key, revision)?.ok_or(Error::InvalidData)?;
    if decision.stamp != stamp {
        return Err(Error::InvalidData);
    }
    Ok(Some(decision.local))
}
/// Capture bounds are not a physical change. Only repair-context comparison
/// uses this deliberately non-persistable encoding; original proofs stay exact.
pub(in crate::data) fn comparison(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut original = decode(raw, None)?;
    original.proof.revision = 0;
    Ok(encode(&original))
}
/// Reconstruct the source capture bound used by a compact completion. The
/// caller must still match the immutable source ID/digest and original record;
/// this operation alone grants no earlier authority.
pub(in crate::data) fn at_view(raw: &[u8], view: StoreRevision) -> Result<Vec<u8>, Error> {
    let mut original = decode(raw, None)?;
    original.proof.revision = view.get().checked_add(1).ok_or(Error::InvalidData)?;
    let raw = encode(&original);
    decode(&raw, Some((original.store, view)))?;
    Ok(raw)
}
pub(in crate::data) fn inspect(
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<Image, Error> {
    decode(raw, Some((store, view))).map(image)
}
pub(in crate::data) fn capture(db: &Connection, key: &Key) -> Result<Option<Vec<u8>>, Error> {
    let Some(proof) = classify_terminal(db, key, None)? else {
        return Ok(None);
    };
    let state = read_state(db)?.ok_or(Error::InvalidData)?;
    let birthday = state.birthday.ok_or(Error::UnsupportedState)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let image = crate::data::pins::retained::capture_row(db, key)?;
    let raw = encode(&Original {
        store,
        birthday,
        proof,
        row: image,
        rejection: crate::data::sync::capture_rejection(db, &entity_key(key))?,
    });
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    // The terminal snapshot's exact shape is narrower than generic expiry.
    // Other lifecycle states retain their existing admission fence.
    if decode(
        &raw,
        Some((
            store,
            StoreRevision::new(header(db)?.0).map_err(|_| Error::InvalidData)?,
        )),
    )
    .is_err()
    {
        return Ok(None);
    }
    Ok(Some(raw))
}
pub(in crate::data) fn verify(
    db: &Connection,
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<(), Error> {
    let original = decode(raw, Some((store, view)))?;
    let p = &original.proof;
    let state = read_state(db)?;
    if state.as_ref().is_some_and(|s| p.epoch > s.enrollment_epoch) {
        return Err(Error::InvalidData);
    }
    if let Some((revision, stamp)) = p.decision
        && local_deletion::at(db, &p.key, revision)?.is_none_or(|d| d.stamp != stamp)
    {
        return Err(Error::InvalidData);
    }
    if let Some(state) = state.filter(|s| s.enrollment_epoch == p.epoch)
        && (state.birthday.as_ref() != Some(&original.birthday) || !source_valid(db, p)?)
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
