//! Retained live policy and physical ownership, distinct from merge authority.
use super::*;
use crate::data::sync::read_state;
use phi_core::pin_identity::Seed;
use rusqlite::types::ValueRef;
#[path = "data_pin_retained_request.rs"]
mod request;

const PREFIX: &[u8] = b"phi-pin-retained-live-v1\0";
struct Original {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: i64,
    key: Key,
    cursor: Vec<u8>,
    rejection: Option<Vec<u8>>,
    request: Option<request::Source>,
    death: Option<(String, i64)>,
}
fn field(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u64).to_be_bytes());
    out.extend(raw);
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let v = self
            .0
            .get(..N)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(|_| Error::InvalidData)?;
        self.0 = &self.0[N..];
        Ok(v)
    }
    fn number(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(self.take()?))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let n =
            usize::try_from(u64::from_be_bytes(self.take()?)).map_err(|_| Error::InvalidData)?;
        let v = self.0.get(..n).ok_or(Error::InvalidData)?.to_vec();
        self.0 = &self.0[n..];
        Ok(v)
    }
    fn text(&mut self) -> Result<String, Error> {
        String::from_utf8(self.bytes()?).map_err(|_| Error::InvalidData)
    }
    fn flag(&mut self) -> Result<bool, Error> {
        match self.take()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Error::InvalidData),
        }
    }
}
pub(super) fn recognizes(raw: &[u8]) -> bool {
    raw.starts_with(PREFIX)
}
fn encode(v: &Original) -> Vec<u8> {
    let mut raw = PREFIX.to_vec();
    raw.extend(v.store.as_bytes());
    field(&mut raw, v.birthday.as_bytes());
    raw.extend(v.epoch.to_be_bytes());
    raw.extend(v.revision.to_be_bytes());
    field(&mut raw, &v.key.encode());
    field(&mut raw, &v.cursor);
    raw.push(u8::from(v.rejection.is_some()));
    if let Some(r) = &v.rejection {
        field(&mut raw, r);
    }
    raw.push(u8::from(v.request.is_some()));
    if let Some(r) = &v.request {
        r.encode(&mut raw);
    }
    raw.push(u8::from(v.death.is_some()));
    if let Some((server, version)) = &v.death {
        field(&mut raw, server.as_bytes());
        raw.extend(version.to_be_bytes());
    }
    raw
}
fn decode(raw: &[u8], bound: Option<(StoreId, StoreRevision)>) -> Result<Original, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut r = Reader(raw.strip_prefix(PREFIX).ok_or(Error::InvalidData)?);
    let store = StoreId::from_bytes(r.take()?);
    let birthday = r.text()?;
    let epoch = r.number()?;
    let revision = r.number()?;
    let key = Key::decode(&r.bytes()?).map_err(|_| Error::InvalidData)?;
    let cursor = r.bytes()?;
    let rejection = if r.flag()? {
        let raw = r.bytes()?;
        crate::data::sync::validate_rejection_image(&raw)?;
        Some(raw)
    } else {
        None
    };
    let request = if r.flag()? {
        Some(request::Source::decode(&mut r, revision)?)
    } else {
        None
    };
    let death = if r.flag()? {
        let server = r.text()?;
        let version = r.number()?;
        if server.is_empty() || version < 1 {
            return Err(Error::InvalidData);
        }
        Some((server, version))
    } else {
        None
    };
    let v = Original {
        store,
        birthday,
        epoch,
        revision,
        key,
        cursor,
        rejection,
        request,
        death,
    };
    if !r.0.is_empty()
        || v.birthday.is_empty()
        || epoch < 1
        || revision < 1
        || bound.is_some_and(|(s, r)| s != store || r.get().checked_add(1) != Some(revision))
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
        || value(9)? != ValueRef::Integer(1)
        || value(13)? != ValueRef::Blob(v.key.owner_key().as_bytes())
    {
        return Err(Error::InvalidData);
    }
    for id in [11, 14, 18, 22, 23, 27, 28, 30, 31] {
        if value(id)? != ValueRef::Null {
            return Err(Error::InvalidData);
        }
    }
    // A survivor of its own consumed death may keep the native-parity wait for
    // its split partner (review R-g2-1); any other retained claim may not.
    let wait = match value(15)? {
        ValueRef::Null => None,
        ValueRef::Blob(partner) if v.death.is_some() && !partner.is_empty() => Some(partner),
        _ => return Err(Error::InvalidData),
    };
    for id in [16, 17, 19, 20, 24, 25, 26, 29, 32] {
        if value(id)? != ValueRef::Integer(0) {
            return Err(Error::InvalidData);
        }
    }
    let ValueRef::Text(local) = value(10)? else {
        return Err(Error::InvalidData);
    };
    let row = LocalTabId::new(
        std::str::from_utf8(local)
            .map_err(|_| Error::InvalidData)?
            .into(),
    )
    .map_err(|_| Error::InvalidData)?;
    let ValueRef::Integer(version) = value(4)? else {
        return Err(Error::InvalidData);
    };
    let server = match value(3)? {
        ValueRef::Null if version == 0 => None,
        ValueRef::Text(s) if !s.is_empty() && version > 0 => Some(
            std::str::from_utf8(s)
                .map_err(|_| Error::InvalidData)?
                .to_owned(),
        ),
        _ => return Err(Error::InvalidData),
    };
    let mut high = v.request.as_ref().map_or(0, |r| r.high);
    let mut payloads = Vec::new();
    for (payload, source) in [(5, Some(7)), (6, Some(8)), (12, None)] {
        match value(payload)? {
            ValueRef::Null
                if source.is_none_or(|s| value(s).is_ok_and(|v| v == ValueRef::Null)) =>
            {
                payloads.push(None)
            }
            ValueRef::Blob(raw)
                if source.is_none_or(|s| matches!(value(s), Ok(ValueRef::Integer(1..=3)))) =>
            {
                let entity = cursors::payload(raw, &v.key)?;
                high = high.max(phi_core::projection::logical_max(&entity).unwrap_or(0));
                payloads.push(Some(entity));
            }
            _ => return Err(Error::InvalidData),
        }
    }
    if let Some(death) = &v.death {
        if !matches!(value(21)?,ValueRef::Integer(n) if n>=0)
            || payloads[0].is_some()
            || payloads[1].is_some()
            || payloads[2].is_none()
            || match &server {
                Some(id) if &(id.clone(), version) == death => false,
                Some(id) => {
                    v.request.as_ref().and_then(|r| r.observed.as_ref())
                        != Some(&(id.clone(), version))
                }
                None => !v.request.as_ref().is_some_and(|r| r.invalid),
            }
        {
            return Err(Error::InvalidData);
        }
    } else {
        if value(21)? != ValueRef::Null || v.request.is_none() {
            return Err(Error::InvalidData);
        }
        if payloads[0].is_some() {
            if server.is_none() || payloads[1].is_none() || v.rejection.is_none() {
                return Err(Error::InvalidData);
            }
        } else if payloads.iter().all(Option::is_none)
            || server.as_ref().is_some_and(|id| {
                v.request.as_ref().and_then(|r| r.observed.as_ref()) != Some(&(id.clone(), version))
            })
        {
            return Err(Error::InvalidData);
        }
    }
    let carrier = payloads
        .iter()
        .find_map(Option::as_ref)
        .ok_or(Error::InvalidData)?;
    let effective = payloads
        .iter()
        .rev()
        .find_map(Option::as_ref)
        .ok_or(Error::InvalidData)?;
    let seed = phi_core::projection::carry_unknown(effective, Some(carrier), None)
        .map_err(|_| Error::InvalidData)?;
    let mut seed = Seed::new(seed.encode()).map_err(|_| Error::InvalidData)?;
    if let Some(partner) = wait {
        let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        if partner
            != phi_core::pin_identity::local_lineage_key(wire::value(&pin.split_partner_uuid).str())
                .as_bytes()
        {
            return Err(Error::InvalidData);
        }
        seed = seed
            .with_awaiting_partner()
            .map_err(|_| Error::InvalidData)?;
    }
    Ok(Image {
        key: v.key.clone(),
        context: (v.birthday.clone(), v.epoch),
        server,
        version,
        high,
        terminal: false,
        physical: Some(Physical { row, seed }),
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
    let raw = encode(&v);
    decode(&raw, Some((v.store, view)))?;
    Ok(raw)
}
pub(super) fn supersession_bound(raw: &[u8]) -> Result<Option<(String, i64)>, Error> {
    let v = decode(raw, None)?;
    let image = image(&v)?;
    Ok(image
        .server
        .map(|s| (s, image.version))
        .or_else(|| v.request.and_then(|r| r.base)))
}
pub(super) fn death_bound(raw: &[u8]) -> Result<Option<(String, i64)>, Error> {
    Ok(decode(raw, None)?.death)
}
pub(super) fn capture(db: &Connection, key: &Key) -> Result<Option<Vec<u8>>, Error> {
    let local: Option<String> = db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let Some(local) = local else {
        return Ok(None);
    };
    let local = LocalTabId::new(local).map_err(|_| Error::InvalidData)?;
    let state = read_state(db)?.ok_or(Error::UnsupportedState)?;
    let birthday = state.birthday.ok_or(Error::UnsupportedState)?;
    let store = StoreId::from_bytes(
        db.query_row("SELECT store_uuid FROM store_meta", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })?
        .try_into()
        .map_err(|_| Error::InvalidData)?,
    );
    let view = StoreRevision::new(header(db)?.0).map_err(|_| Error::InvalidData)?;
    let request = request::capture(db, key, &local, store, &birthday, state.enrollment_epoch)?;
    let death = page::deletions::origin(db, key)?.map(|d| (d.server, d.version));
    if request.is_none() && death.is_none() {
        return Ok(None);
    }
    let v = Original {
        store,
        birthday,
        epoch: state.enrollment_epoch,
        revision: view.get().checked_add(1).ok_or(Error::InvalidData)?,
        key: key.clone(),
        cursor: capture_row(db, key)?,
        rejection: crate::data::sync::capture_rejection(
            db,
            &phi_core::sync::prepared::EntityKey {
                kind: phi_core::projection::Kind::Pin,
                identity: key.encode(),
            },
        )?,
        request,
        death,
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
    let state = read_state(db)?;
    if state.as_ref().is_some_and(|s| v.epoch > s.enrollment_epoch) {
        return Err(Error::InvalidData);
    }
    if let Some(state) = state.filter(|s| s.enrollment_epoch == v.epoch) {
        if state.birthday.as_ref() != Some(&v.birthday) {
            return Err(Error::InvalidData);
        }
        if let Some(source) = &v.request {
            request::verify(
                db,
                source,
                &v.key,
                &image(&v)?.physical.ok_or(Error::InvalidData)?.row,
                store,
                &v.birthday,
                v.epoch,
            )?;
        }
        if let Some((server, version)) = &v.death
            && !page::deletions::proven_at(db, &v.key, server, *version)?
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
