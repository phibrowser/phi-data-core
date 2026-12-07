//! Complete live-cursor dependencies; unknown formats keep their writer fence.
use super::*;
use phi_core::wire::Message;
use rusqlite::{OptionalExtension, types::ValueRef};

const PREFIX: &[u8] = b"phi-pin-repair-cursor-v1\0";

pub(crate) fn recognized(bytes: &[u8]) -> bool {
    bytes.starts_with(PREFIX)
}

pub(crate) struct Image {
    pub key: Key,
    pub claim: LocalTabId,
    pub server: ServerEntityId,
    pub version: ServerVersion,
    pub high_water: i64,
    pub has_partner_wait: bool,
    pub seed: pin_identity::Seed,
    /// Exact server and reconciled baselines, distinct from pending local intent.
    pub server_payload: Vec<u8>,
    pub baseline: pin_identity::Seed,
    pub context: (String, i64),
    /// Whether the cursor holds a pending outbound payload (column 12): a
    /// local change that is not yet published.
    pub owes: bool,
}

fn take<const N: usize>(raw: &mut &[u8]) -> Result<[u8; N], RecordError> {
    let value = raw
        .get(..N)
        .ok_or(RecordError::Truncated)?
        .try_into()
        .map_err(|_| RecordError::Truncated)?;
    *raw = &raw[N..];
    Ok(value)
}
fn field<'a>(raw: &mut &'a [u8]) -> Result<&'a [u8], RecordError> {
    let count =
        usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| RecordError::Truncated)?;
    let value = raw.get(..count).ok_or(RecordError::Truncated)?;
    *raw = &raw[count..];
    Ok(value)
}
fn table() -> crate::snapshot::Table {
    schema::data_tables()
        .into_iter()
        .find(|t| t.id == 15)
        .expect("cursor registry")
}
fn value<'a>(cells: &[pin_evidence::Cell<'a>], id: u32) -> Result<ValueRef<'a>, RecordError> {
    cells
        .iter()
        .find(|c| c.id() == id)
        .map(|c| c.value())
        .ok_or(RecordError::InvalidImage)
}
fn blob<'a>(cells: &[pin_evidence::Cell<'a>], id: u32) -> Result<&'a [u8], RecordError> {
    match value(cells, id)? {
        ValueRef::Blob(v) => Ok(v),
        _ => Err(RecordError::InvalidImage),
    }
}
fn text<'a>(cells: &[pin_evidence::Cell<'a>], id: u32) -> Result<&'a str, RecordError> {
    match value(cells, id)? {
        ValueRef::Text(v) => std::str::from_utf8(v).map_err(|_| RecordError::Encoding),
        _ => Err(RecordError::InvalidImage),
    }
}

pub(crate) fn decode(raw: &[u8]) -> Result<Image, RecordError> {
    let mut raw = raw.strip_prefix(PREFIX).ok_or(RecordError::Format)?;
    if u32::from_be_bytes(take(&mut raw)?) != schema::ROW_IMAGE_VERSION {
        return Err(RecordError::Format);
    }
    let birthday = std::str::from_utf8(field(&mut raw)?).map_err(|_| RecordError::Encoding)?;
    let epoch = i64::from_be_bytes(take(&mut raw)?);
    let definition = table();
    if birthday.is_empty()
        || epoch < 0
        || u32::from_be_bytes(take(&mut raw)?) as usize != definition.columns.len()
    {
        return Err(RecordError::InvalidImage);
    }
    let cells =
        pin_evidence::decode_cells(raw, &definition).map_err(|_| RecordError::InvalidImage)?;
    let key = Key::decode(blob(&cells, 2)?).map_err(|_| RecordError::InvalidImage)?;
    let claim =
        LocalTabId::new(text(&cells, 10)?.to_owned()).map_err(|_| RecordError::InvalidImage)?;
    let server =
        ServerEntityId::new(text(&cells, 3)?.to_owned()).map_err(|_| RecordError::InvalidImage)?;
    let ValueRef::Integer(version) = value(&cells, 4)? else {
        return Err(RecordError::InvalidImage);
    };
    let version = ServerVersion::new(version).map_err(|_| RecordError::InvalidImage)?;
    if !pin_identity::accepts_lineage(key.lineage())
        || value(&cells, 1)? != ValueRef::Integer(4)
        || !matches!(value(&cells, 4)?, ValueRef::Integer(v) if v > 0)
        || value(&cells, 9)? != ValueRef::Integer(1)
        || blob(&cells, 13)? != key.owner_key().as_bytes()
    {
        return Err(RecordError::InvalidImage);
    }
    // This version describes a live claim with no unrepresented lifecycle state.
    for id in [11, 14, 18, 21, 22, 23, 27, 28, 30, 31] {
        if value(&cells, id)? != ValueRef::Null {
            return Err(RecordError::InvalidImage);
        }
    }
    for id in [16, 17, 19, 20, 24, 25, 26, 29, 32] {
        if value(&cells, id)? != ValueRef::Integer(0) {
            return Err(RecordError::InvalidImage);
        }
    }
    for id in [7, 8] {
        if !matches!(value(&cells, id)?, ValueRef::Integer(1..=3)) {
            return Err(RecordError::InvalidImage);
        }
    }
    let mut high_water = 0;
    let mut effective = None;
    let mut carrier = None;
    for id in [5, 6, 12] {
        if id == 12 && value(&cells, id)? == ValueRef::Null {
            continue;
        }
        let seed = pin_identity::Seed::new(blob(&cells, id)?.to_vec())
            .map_err(|_| RecordError::InvalidImage)?;
        phi_core::projection::validate_known_scalars(seed.entity())
            .map_err(|_| RecordError::InvalidImage)?;
        let Some(phi_core::wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(RecordError::InvalidImage);
        };
        if seed.key() != &key
            || !phi_core::rank::is_legal(phi_core::wire::value(&pin.rank).str())
            || !phi_core::url_input::is_serialized(phi_core::wire::value(&pin.url).str())
        {
            return Err(RecordError::InvalidImage);
        }
        high_water = high_water.max(phi_core::projection::logical_max(seed.entity()).unwrap_or(0));
        if carrier.is_none() {
            carrier = Some(seed.entity().clone());
        }
        effective = Some(seed);
    }
    if let ValueRef::Blob(partner) = value(&cells, 15)? {
        let seed = effective.as_ref().ok_or(RecordError::InvalidImage)?;
        let Some(phi_core::wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(RecordError::InvalidImage);
        };
        if partner.is_empty()
            || partner
                != pin_identity::local_lineage_key(
                    phi_core::wire::value(&pin.split_partner_uuid).str(),
                )
                .as_bytes()
        {
            return Err(RecordError::InvalidImage);
        }
    }
    let effective = effective.ok_or(RecordError::InvalidImage)?;
    let seed = phi_core::projection::carry_unknown(effective.entity(), carrier.as_ref(), None)
        .map_err(|_| RecordError::InvalidImage)?;
    let mut seed = pin_identity::Seed::new(seed.encode()).map_err(|_| RecordError::InvalidImage)?;
    if value(&cells, 15)? != ValueRef::Null {
        seed = seed
            .with_awaiting_partner()
            .map_err(|_| RecordError::InvalidImage)?;
    }
    Ok(Image {
        key,
        claim,
        server,
        version,
        high_water,
        has_partner_wait: value(&cells, 15)? != ValueRef::Null,
        seed,
        server_payload: blob(&cells, 5)?.to_vec(),
        baseline: pin_identity::Seed::new(blob(&cells, 6)?.to_vec())
            .map_err(|_| RecordError::InvalidImage)?,
        context: (birthday.into(), epoch),
        owes: value(&cells, 12)? != ValueRef::Null,
    })
}

pub(crate) fn decode_bound(record: &Record, evidence: &Evidence) -> Result<Image, RecordError> {
    let image = decode(&evidence.bytes)?;
    if evidence.kind != EvidenceKind::Cursor
        || evidence.key != image.key.encode()
        || !record
            .component()
            .sources
            .iter()
            .any(|s| s.row == image.claim && s.identity == image.key)
    {
        return Err(RecordError::InvalidImage);
    }
    Ok(image)
}

/// Reconstruct the complete expected closed cursor after an admitted ordinary
/// merge. Every unrelated column and the original account context stay exact.
pub(crate) fn merged_image(
    original: &[u8],
    server: &str,
    version: i64,
    plaintext: &[u8],
    reconciled: &[u8],
    owes_publication: bool,
) -> Result<Vec<u8>, RecordError> {
    decode(original)?;
    let mut raw = &original[PREFIX.len()..];
    take::<4>(&mut raw)?;
    field(&mut raw)?;
    take::<8>(&mut raw)?;
    take::<4>(&mut raw)?;
    let definition = table();
    let cells =
        pin_evidence::decode_cells(raw, &definition).map_err(|_| RecordError::InvalidImage)?;
    let mut out = original[..original.len() - raw.len()].to_vec();
    for column in &definition.columns {
        let next = match column.id {
            3 => ValueRef::Text(server.as_bytes()),
            4 => ValueRef::Integer(version),
            5 => ValueRef::Blob(plaintext),
            6 => ValueRef::Blob(reconciled),
            7 | 8 => ValueRef::Integer(3),
            12 => {
                if owes_publication {
                    ValueRef::Blob(reconciled)
                } else {
                    ValueRef::Null
                }
            }
            id => value(&cells, id)?,
        };
        out.extend_from_slice(&column.id.to_be_bytes());
        pin_evidence::cell(&mut out, next, column.kind, column.nullable)
            .map_err(|_| RecordError::InvalidImage)?;
    }
    let next = decode(&out)?;
    if next.key != decode(original)?.key {
        return Err(RecordError::InvalidImage);
    }
    Ok(out)
}

/// Request envelopes remain owned by the existing journal. No active request or
/// its identity dependency may be excluded from a closed live-cursor case.
fn busy(db: &Connection, key: &Key) -> Result<bool, Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM live_rejections WHERE kind=4 AND identity=?)",
        [key.encode()],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(true);
    }
    let mut q = db.prepare("SELECT c.identity FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND b.status IN(0,1,3) UNION SELECT d.dependency_identity FROM prepared_dependencies d JOIN prepared_batches b ON b.batch_uuid=d.batch_uuid WHERE d.dependency_kind=4 AND b.status IN(0,1,3)")?;
    for raw in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let other = Key::decode(&raw?).map_err(|_| Error::Record(RecordError::InvalidImage))?;
        if pin_identity::conflicts(key, &other) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn snapshot(db: &Connection, key: &Key) -> Result<Option<Evidence>, Error> {
    let binding: Option<(Option<String>, i64)> = db
        .query_row(
            "SELECT birthday,enrollment_epoch FROM sync_state WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(birthday), epoch)) = binding else {
        return Ok(None);
    };
    let mut query = db.prepare("SELECT * FROM entity_cursors WHERE kind=4 AND identity=?")?;
    let definition = table();
    if query.column_names()
        != definition
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
    {
        return Err(Error::Schema);
    }
    let mut rows = query.query([key.encode()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut bytes = PREFIX.to_vec();
    bytes.extend_from_slice(&schema::ROW_IMAGE_VERSION.to_be_bytes());
    bytes.extend_from_slice(&(birthday.len() as u64).to_be_bytes());
    bytes.extend_from_slice(birthday.as_bytes());
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(&(definition.columns.len() as u32).to_be_bytes());
    for (index, column) in definition.columns.iter().enumerate() {
        bytes.extend_from_slice(&column.id.to_be_bytes());
        pin_evidence::cell(
            &mut bytes,
            row.get_ref(index)?,
            column.kind,
            column.nullable,
        )
        .map_err(|_| Error::Record(RecordError::InvalidImage))?;
    }
    Ok(Some(Evidence {
        kind: EvidenceKind::Cursor,
        key: key.encode(),
        bytes,
    }))
}

pub(crate) fn capture(db: &Connection, key: &Key) -> Result<Option<Evidence>, Error> {
    if busy(db, key)? {
        return Ok(None);
    }
    Ok(snapshot(db, key)?.filter(|e| decode(&e.bytes).is_ok()))
}
/// Existing association only, without granting repair/conversion admission.
/// An active exact request does not erase its established physical claimant.
/// Returning no Evidence prevents use as a busy-state admission bypass.
pub(crate) fn established_claim(db: &Connection, key: &Key) -> Result<Option<LocalTabId>, Error> {
    Ok(snapshot(db, key)?
        .and_then(|e| decode(&e.bytes).ok())
        .map(|image| image.claim))
}

pub(crate) fn current_matches(
    db: &Connection,
    record: &Record,
    evidence: &Evidence,
) -> Result<bool, Error> {
    let image = decode_bound(record, evidence).map_err(Error::Record)?;
    Ok(!busy(db, &image.key)? && snapshot(db, &image.key)?.as_ref() == Some(evidence))
}
