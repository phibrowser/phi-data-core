//! Scope preserves lifecycle obligations; each original owner validates its tag.
use super::*;
use phi_core::pin_identity::Key;
#[path = "data_pin_initial_reservation.rs"]
mod initial;
#[path = "data_pin_retained_live.rs"]
mod live;
#[path = "data_pin_pending_deletion.rs"]
mod pending;

pub(in crate::data) struct Physical {
    pub row: LocalTabId,
    pub seed: phi_core::pin_identity::Seed,
}

pub(in crate::data) struct Image {
    pub key: Key,
    pub context: (String, i64),
    pub server: Option<String>,
    pub version: i64,
    pub high: i64,
    pub terminal: bool,
    /// Local identity ownership only; this grants no server association.
    pub physical: Option<Physical>,
}
impl From<expiry::terminal::Image> for Image {
    fn from(v: expiry::terminal::Image) -> Self {
        Self {
            key: v.key,
            context: v.context,
            server: v.server,
            version: v.version,
            high: v.high,
            terminal: true,
            physical: None,
        }
    }
}
pub(in crate::data) fn metadata(raw: &[u8]) -> Result<Image, Error> {
    if initial::recognizes(raw) {
        initial::metadata(raw)
    } else if pending::recognizes(raw) {
        pending::metadata(raw)
    } else if live::recognizes(raw) {
        live::metadata(raw)
    } else {
        expiry::terminal::metadata(raw).map(Into::into)
    }
}
pub(in crate::data) fn supersession_bound(raw: &[u8]) -> Result<Option<(String, i64)>, Error> {
    if initial::recognizes(raw) {
        initial::metadata(raw)?;
        Ok(None)
    } else if pending::recognizes(raw) {
        pending::supersession_bound(raw).map(Some)
    } else if live::recognizes(raw) {
        live::supersession_bound(raw)
    } else {
        expiry::terminal::supersession_bound(raw)
    }
}
pub(in crate::data) fn historical_claim(
    db: &Connection,
    raw: &[u8],
) -> Result<Option<LocalTabId>, Error> {
    if initial::recognizes(raw) {
        initial::metadata(raw)?;
        Ok(None)
    } else if pending::recognizes(raw) {
        pending::historical_claim(db, raw).map(Some)
    } else if live::recognizes(raw) {
        Ok(live::metadata(raw)?.physical.map(|p| p.row))
    } else {
        expiry::terminal::historical_claim(db, raw)
    }
}
/// A consumed death can retain a live survivor. It does not make that survivor
/// terminal or grant its current cursor an accepted live association.
pub(in crate::data) fn death_bound(raw: &[u8]) -> Result<Option<(String, i64)>, Error> {
    if live::recognizes(raw) {
        live::death_bound(raw)
    } else {
        let image = metadata(raw)?;
        Ok(if image.terminal {
            image.server.map(|s| (s, image.version))
        } else {
            None
        })
    }
}
pub(in crate::data) fn inspect(
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<Image, Error> {
    if initial::recognizes(raw) {
        initial::inspect(raw, store, view)
    } else if pending::recognizes(raw) {
        pending::inspect(raw, store, view)
    } else if live::recognizes(raw) {
        live::inspect(raw, store, view)
    } else {
        expiry::terminal::inspect(raw, store, view).map(Into::into)
    }
}
pub(in crate::data) fn comparison(raw: &[u8]) -> Result<Vec<u8>, Error> {
    if initial::recognizes(raw) {
        initial::comparison(raw)
    } else if pending::recognizes(raw) {
        pending::comparison(raw)
    } else if live::recognizes(raw) {
        live::comparison(raw)
    } else {
        expiry::terminal::comparison(raw)
    }
}
pub(in crate::data) fn at_view(raw: &[u8], view: StoreRevision) -> Result<Vec<u8>, Error> {
    if initial::recognizes(raw) {
        initial::at_view(raw, view)
    } else if pending::recognizes(raw) {
        pending::at_view(raw, view)
    } else if live::recognizes(raw) {
        live::at_view(raw, view)
    } else {
        expiry::terminal::at_view(raw, view)
    }
}
pub(in crate::data) fn capture(db: &Connection, key: &Key) -> Result<Option<Vec<u8>>, Error> {
    if let Some(raw) = initial::capture(db, key)? {
        return Ok(Some(raw));
    }
    if let Some(raw) = pending::capture(db, key)? {
        return Ok(Some(raw));
    }
    if let Some(raw) = live::capture(db, key)? {
        return Ok(Some(raw));
    }
    expiry::terminal::capture(db, key)
}
pub(in crate::data) fn verify(
    db: &Connection,
    raw: &[u8],
    store: StoreId,
    view: StoreRevision,
) -> Result<(), Error> {
    if initial::recognizes(raw) {
        initial::verify(db, raw, store, view)
    } else if pending::recognizes(raw) {
        pending::verify(db, raw, store, view)
    } else if live::recognizes(raw) {
        live::verify(db, raw, store, view)
    } else {
        expiry::terminal::verify(db, raw, store, view)
    }
}

/// Complete registry image, shared by each retained class. Interpretation and
/// authority belong to the tagged lifecycle decoder, not this byte transport.
pub(in crate::data) fn capture_row(db: &Connection, key: &Key) -> Result<Vec<u8>, Error> {
    let definition = definition();
    let mut q = db.prepare("SELECT * FROM entity_cursors WHERE kind=4 AND identity=?")?;
    if q.column_names()
        != definition
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
    {
        return Err(Error::InvalidData);
    }
    let mut rows = q.query([key.encode()])?;
    let row = rows.next()?.ok_or(Error::InvalidData)?;
    let mut raw = crate::schema::ROW_IMAGE_VERSION.to_be_bytes().to_vec();
    raw.extend((definition.columns.len() as u32).to_be_bytes());
    for (i, c) in definition.columns.iter().enumerate() {
        raw.extend(c.id.to_be_bytes());
        crate::pin_evidence::cell(&mut raw, row.get_ref(i)?, c.kind, c.nullable)
            .map_err(|_| Error::InvalidData)?;
    }
    Ok(raw)
}
fn definition() -> crate::snapshot::Table {
    crate::schema::data_tables()
        .into_iter()
        .find(|t| t.id == 15)
        .expect("cursor registry")
}
pub(in crate::data) fn decode_row(raw: &[u8]) -> Result<Vec<crate::pin_evidence::Cell<'_>>, Error> {
    let definition = definition();
    if raw.get(..4) != Some(crate::schema::ROW_IMAGE_VERSION.to_be_bytes().as_slice())
        || raw.get(4..8) != Some((definition.columns.len() as u32).to_be_bytes().as_slice())
    {
        return Err(Error::InvalidData);
    }
    crate::pin_evidence::decode_cells(&raw[8..], &definition).map_err(|_| Error::InvalidData)
}
