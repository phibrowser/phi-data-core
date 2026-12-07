//! Complete, read-only pin images for component planning and later repair records.
//! Capture within the account worker's already admitted, coherent transaction.
//! These images neither admit a writer nor implement a durable repair workflow.
use crate::{digest::ValueType, schema, snapshot::Table};
use phi_core::ids::{LocalTabId, StoreId, StoreRevision};
use rusqlite::{Transaction, types::ValueRef};
use std::{collections::BTreeSet, fmt};

#[path = "pin_evidence_decode.rs"]
mod decode;
#[path = "pin_evidence_remote.rs"]
mod remote;
pub(crate) use decode::decode_cells;
pub use decode::{Cell, DecodeError, DecodedImage, decode_original};
pub(crate) use remote::new_remote_pin;

const PREFIX: &[u8] = b"phi-pin-row-image-v1\0";
const MECHANICAL: &[&str] = &[
    "local_id",
    "local_index",
    "profile_id",
    "space_ref_kind",
    "space_id",
    "split_partner",
    "split_anchor",
    "pin_lineage",
    "pin_dormant",
    "pin_owner_kind",
    "pin_owner_id",
    "revision",
];
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Image {
    pub row: LocalTabId,
    pub revision: StoreRevision,
    pub original: Vec<u8>,
    pub comparable: Vec<u8>,
}
impl Image {
    /// Bind the convenience metadata and comparison bytes to the full original.
    pub fn validate(&self) -> Result<DecodedImage<'_>, DecodeError> {
        let decoded = decode_original(&self.original)?;
        if decoded.row() != self.row.as_str()
            || decoded.revision() != self.revision
            || decoded.comparable() != self.comparable
        {
            return Err(DecodeError::ImageMismatch);
        }
        Ok(decoded)
    }
}
#[derive(Debug)]
pub enum Error {
    Schema(schema::Error),
    Sqlite(rusqlite::Error),
    WrongStore,
    StaleRevision,
    DuplicateRow,
    MissingPin,
    InvalidData,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pin evidence capture failed: {}",
            match self {
                Self::Schema(_) => "schema",
                Self::Sqlite(_) => "storage",
                Self::WrongStore => "store",
                Self::StaleRevision => "revision",
                Self::DuplicateRow => "duplicate row",
                Self::MissingPin => "missing pin",
                Self::InvalidData => "invalid data",
            }
        )
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

fn bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
}
pub(crate) fn cell(
    out: &mut Vec<u8>,
    value: ValueRef<'_>,
    kind: ValueType,
    nullable: bool,
) -> Result<(), Error> {
    match (value, kind) {
        (ValueRef::Null, _) if nullable => out.push(0),
        (ValueRef::Integer(v), ValueType::Integer) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        (ValueRef::Real(v), ValueType::Real) if v.is_finite() => {
            out.push(2);
            out.extend_from_slice(&v.to_bits().to_be_bytes());
        }
        (ValueRef::Text(v), ValueType::Text) => {
            std::str::from_utf8(v).map_err(|_| Error::InvalidData)?;
            out.push(3);
            bytes(out, v);
        }
        (ValueRef::Blob(v), ValueType::Blob) => {
            out.push(4);
            bytes(out, v);
        }
        _ => return Err(Error::InvalidData),
    }
    Ok(())
}
fn image_header(comparable: bool) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(&schema::ROW_IMAGE_VERSION.to_be_bytes());
    out.push(u8::from(comparable));
    out
}

/// Whether two complete images of one row differ at most in the row's local
/// place (`local_index`) and the bookkeeping of the write that moved it (the
/// revision counter and the local write time `updated_at`), M5 slice S6i:
/// every other Pin cell (content and its stamps, rank, partner, unit and
/// slot, layout, owner, lineage, dormancy, seed, intents) and every asset cell
/// is equal. A Pin's place is data of
/// the device, not content (the owner's decision of 2026-11-19; that a held
/// row may therefore move is the implementer's reading of it).
pub(crate) fn same_but_place(a: &[u8], b: &[u8]) -> bool {
    let (Ok(a), Ok(b)) = (decode_original(a), decode_original(b)) else {
        return false;
    };
    let Some(table) = schema::data_tables().into_iter().find(|t| t.id == 6) else {
        return false;
    };
    let free: Vec<u32> = table
        .columns
        .iter()
        .filter(|c| matches!(c.name.as_str(), "local_index" | "revision" | "updated_at"))
        .map(|c| c.id)
        .collect();
    a.row() == b.row()
        && a.pin().len() == b.pin().len()
        && a.pin()
            .iter()
            .zip(b.pin())
            .all(|(x, y)| x.id() == y.id() && (free.contains(&x.id()) || x.value() == y.value()))
        && a.assets().len() == b.assets().len()
        && a.assets().iter().zip(b.assets()).all(|(r, s)| {
            r.len() == s.len() && r.iter().zip(s).all(|(x, y)| x.value() == y.value())
        })
}

/// Reframe only the registered mechanical columns of a complete captured image.
/// Both asset panes follow the physical row ID; every other cell stays exact.
pub(crate) fn rewrite_mechanical(
    original: &[u8],
    changes: &std::collections::BTreeMap<u32, rusqlite::types::Value>,
) -> Result<Vec<u8>, Error> {
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let tables: Vec<_> = schema::data_tables()
        .into_iter()
        .filter(|t| matches!(t.id, 6 | 7))
        .collect();
    if changes.keys().any(|id| {
        !tables[0]
            .columns
            .iter()
            .any(|c| c.id == *id && MECHANICAL.contains(&c.name.as_str()))
    }) {
        return Err(Error::InvalidData);
    }
    let out = rewrite_cells(original, changes)?;
    let next = decode_original(&out).map_err(|_| Error::InvalidData)?;
    if next.comparable() != image.comparable() {
        return Err(Error::InvalidData);
    }
    Ok(out)
}

/// Initialize a changed split reference on a new, unclaimed scope clone. The
/// scope transaction proves that whole-component origin and reserves the stamp;
/// this helper can change only SplitPartner intent, through its monotonic API.
pub(crate) fn rewrite_scope_split_reference(
    original: &[u8],
    partner: &str,
    stamp: i64,
) -> Result<Vec<u8>, Error> {
    use phi_core::local_intent::{Field, Intents};
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let value = image
        .pin()
        .iter()
        .find(|c| c.id() == 35)
        .ok_or(Error::InvalidData)?
        .value();
    let mut intent = match value {
        ValueRef::Null => Intents::default(),
        ValueRef::Blob(raw) => Intents::decode(raw).map_err(|_| Error::InvalidData)?,
        _ => return Err(Error::InvalidData),
    };
    if !phi_core::pin_identity::accepts_lineage(partner) {
        return Err(Error::InvalidData);
    }
    intent
        .edit(Field::SplitPartner, partner.into(), stamp, None)
        .map_err(|_| Error::InvalidData)?;
    rewrite_cells(
        original,
        &std::collections::BTreeMap::from([(
            35,
            rusqlite::types::Value::Blob(intent.encode().map_err(|_| Error::InvalidData)?),
        )]),
    )
}

/// Initialize the member list of a unit whose members' lineages a scope
/// conversion changed (wider splits slice 6 part 2), on a new, unclaimed scope
/// clone, with the conversion's reserved stamp: only the `SplitPanes` intent
/// changes, through its monotonic API.
pub(crate) fn rewrite_scope_split_members(
    original: &[u8],
    list: &str,
    stamp: i64,
) -> Result<Vec<u8>, Error> {
    use phi_core::local_intent::{Field, Intents};
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let value = image
        .pin()
        .iter()
        .find(|c| c.id() == 35)
        .ok_or(Error::InvalidData)?
        .value();
    let mut intent = match value {
        ValueRef::Null => Intents::default(),
        ValueRef::Blob(raw) => Intents::decode(raw).map_err(|_| Error::InvalidData)?,
        _ => return Err(Error::InvalidData),
    };
    let members =
        phi_core::split_wire::pane_lineages(&Some(phi_core::wire::SettingValue::string(list, 0)));
    if !(3..=4).contains(&members.len())
        || !members
            .iter()
            .all(|m| phi_core::pin_identity::accepts_lineage(m))
    {
        return Err(Error::InvalidData);
    }
    intent
        .edit(Field::SplitPanes, list.into(), stamp, None)
        .map_err(|_| Error::InvalidData)?;
    rewrite_cells(
        original,
        &std::collections::BTreeMap::from([(
            35,
            rusqlite::types::Value::Blob(intent.encode().map_err(|_| Error::InvalidData)?),
        )]),
    )
}

/// The cells a kind-31 v23 merge (slice 4b) writes over its representative's
/// image: title and URL (the per-field winners), layout, split anchor and slot (cleared
/// on a copy left alone), last seen, the content stamp and edit date, and the
/// field intents. Every other cell stays the representative's.
pub(crate) const SCOPE_MERGE_CELLS: [u32; 9] = [4, 5, 20, 22, 26, 28, 35, 38, 39];
/// Rewrite only [`SCOPE_MERGE_CELLS`] of a converted image. The caller (the
/// v23 materializer) derives every value from the conversion's own evidence.
pub(crate) fn rewrite_scope_merge(
    original: &[u8],
    changes: &std::collections::BTreeMap<u32, rusqlite::types::Value>,
) -> Result<Vec<u8>, Error> {
    if changes.keys().any(|id| !SCOPE_MERGE_CELLS.contains(id)) {
        return Err(Error::InvalidData);
    }
    rewrite_cells(original, changes)
}

/// Preserve the admitted source projection on a new scope clone. This grants
/// neither a server association nor permission to change its logical lineage.
pub(crate) fn retain_scope_projection(
    original: &[u8],
    seed: &phi_core::pin_identity::Seed,
) -> Result<Vec<u8>, Error> {
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let lineage = image
        .pin()
        .iter()
        .find(|c| c.id() == 23)
        .ok_or(Error::InvalidData)?
        .value();
    let ValueRef::Blob(lineage) = lineage else {
        return Err(Error::InvalidData);
    };
    let lineage = std::str::from_utf8(lineage).map_err(|_| Error::InvalidData)?;
    // An awaiting projection (a death-matched partner wait) is retained only
    // on a target without a physical partner; it stays awaiting, never unlinked.
    let partner = image
        .pin()
        .iter()
        .find(|c| c.id() == 21)
        .ok_or(Error::InvalidData)?
        .value();
    if (seed.awaiting_partner() && partner != ValueRef::Null)
        || !phi_core::pin_identity::local_lineages_equal(lineage, seed.key().lineage())
    {
        return Err(Error::InvalidData);
    }
    rewrite_cells(
        original,
        &std::collections::BTreeMap::from([(36, rusqlite::types::Value::Blob(seed.encode()))]),
    )
}

/// Reorder an already staged target after its ordinary incoming rank merge.
pub(crate) fn rewrite_scope_order(
    original: &[u8],
    index: i64,
    wall: i64,
) -> Result<Vec<u8>, Error> {
    use rusqlite::types::Value;
    rewrite_cells(
        original,
        &std::collections::BTreeMap::from([
            (7, Value::Integer(index)),
            (
                9,
                Value::Blob(
                    phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(wall)
                        .encode()
                        .to_vec(),
                ),
            ),
        ]),
    )
}

/// Shared ordinary row-field semantics. Neither caller allocates an edit stamp.
pub(crate) struct ContentProjection<'a> {
    pub title: &'a str,
    pub url: &'a str,
    pub stamp: i64,
    pub rank: phi_core::rank::StoredRank,
    pub visible_changed: bool,
}
pub(crate) fn content_projection<'a>(
    pin: &'a phi_core::wire::PinTabEntity,
    previous: Option<(&str, &str)>,
) -> Result<ContentProjection<'a>, Error> {
    use phi_core::wire::value;
    let title = value(&pin.title).str();
    let url = value(&pin.url).str();
    Ok(ContentProjection {
        title,
        url,
        stamp: value(&pin.title)
            .updated_at_ms
            .max(value(&pin.url).updated_at_ms),
        rank: phi_core::rank::StoredRank::from_wire(pin.rank.clone().ok_or(Error::InvalidData)?),
        visible_changed: previous.is_some_and(|old| old != (title, url)),
    })
}

/// Ordinary merged content on a new scope clone after complete P4 admission.
/// Assets, split/layout and original retained backups are never changed here.
pub(crate) fn merge_scope_projection(
    original: &[u8],
    seed: &phi_core::pin_identity::Seed,
    wall: i64,
) -> Result<Vec<u8>, Error> {
    use phi_core::{timestamp::LocalTimestamp, wire::EntityKind};
    use rusqlite::types::Value;
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let cell = |id| {
        image
            .pin()
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(Error::InvalidData)
    };
    let Some(EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return Err(Error::InvalidData);
    };
    let (ValueRef::Text(title), ValueRef::Text(url)) = (cell(4)?, cell(5)?) else {
        return Err(Error::InvalidData);
    };
    let content = content_projection(
        pin,
        Some((
            std::str::from_utf8(title).map_err(|_| Error::InvalidData)?,
            std::str::from_utf8(url).map_err(|_| Error::InvalidData)?,
        )),
    )?;
    let mut changes = std::collections::BTreeMap::from([
        (4, Value::Text(content.title.into())),
        (5, Value::Text(content.url.into())),
        (
            9,
            Value::Blob(
                LocalTimestamp::from_unix_milliseconds(wall)
                    .encode()
                    .to_vec(),
            ),
        ),
        (14, Value::Integer(1)),
        (28, Value::Integer(content.stamp)),
        (31, Value::Blob(content.rank.encode())),
        (35, Value::Null),
    ]);
    if content.visible_changed {
        changes.insert(
            26,
            Value::Blob(
                LocalTimestamp::from_unix_milliseconds(content.stamp)
                    .encode()
                    .to_vec(),
            ),
        );
    }
    rewrite_cells(original, &changes)
}

/// Exact ordinary placement delta; identity, content and assets stay captured.
pub(crate) fn rewrite_existing_scope_placement(
    original: &[u8],
    row: &phi_core::pins::Row,
    clear_layout: bool,
    revision: StoreRevision,
    wall: i64,
) -> Result<Vec<u8>, Error> {
    use rusqlite::types::Value;
    let mut changes = std::collections::BTreeMap::from([
        (7, Value::Integer(row.index)),
        (
            9,
            Value::Blob(
                phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(wall)
                    .encode()
                    .to_vec(),
            ),
        ),
        (
            21,
            row.split_partner
                .as_ref()
                .map_or(Value::Null, |id| Value::Text(id.as_str().into())),
        ),
        (34, Value::Integer(revision.get())),
    ]);
    if clear_layout {
        changes.insert(20, Value::Null);
    }
    rewrite_cells(original, &changes)
}

/// Ordinary content projection for an already claimed scope target. A cursor
/// version-only update does not manufacture metadata work or a wall-clock edit.
pub(crate) fn merge_existing_scope_projection(
    original: &[u8],
    seed: &phi_core::pin_identity::Seed,
    revision: StoreRevision,
    wall: i64,
    patched: bool,
) -> Result<Vec<u8>, Error> {
    use rusqlite::types::Value;
    let raw = merge_scope_projection(original, seed, wall)?;
    let mut changes = std::collections::BTreeMap::from([(34, Value::Integer(revision.get()))]);
    if !patched {
        let image = decode_original(original).map_err(|_| Error::InvalidData)?;
        for id in [9, 14] {
            let value = image
                .pin()
                .iter()
                .find(|c| c.id() == id)
                .ok_or(Error::InvalidData)?
                .value();
            changes.insert(id, Value::try_from(value).map_err(|_| Error::InvalidData)?);
        }
    }
    rewrite_cells(&raw, &changes)
}

fn rewrite_cells(
    original: &[u8],
    changes: &std::collections::BTreeMap<u32, rusqlite::types::Value>,
) -> Result<Vec<u8>, Error> {
    use rusqlite::types::{Value, ValueRef};
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let tables: Vec<_> = schema::data_tables()
        .into_iter()
        .filter(|t| matches!(t.id, 6 | 7))
        .collect();
    let id = changes
        .get(&1)
        .cloned()
        .unwrap_or_else(|| Value::Text(image.row().into()));
    let mut out = image_header(false);
    for table in &tables {
        let rows = if table.id == 6 {
            vec![image.pin()]
        } else {
            image.assets().iter().map(Vec::as_slice).collect()
        };
        out.extend(table.id.to_be_bytes());
        out.extend((table.columns.len() as u32).to_be_bytes());
        out.extend((rows.len() as u64).to_be_bytes());
        for row in rows {
            for (column, old) in table.columns.iter().zip(row) {
                let replacement = if table.id == 6 {
                    changes.get(&column.id)
                } else {
                    (column.id == 1).then_some(&id)
                };
                out.extend(column.id.to_be_bytes());
                cell(
                    &mut out,
                    replacement.map_or_else(|| old.value(), ValueRef::from),
                    column.kind,
                    column.nullable,
                )?;
            }
        }
    }
    decode_original(&out).map_err(|_| Error::InvalidData)?;
    Ok(out)
}
fn table_rows(
    db: &rusqlite::Connection,
    table: &Table,
    id: &LocalTabId,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut query = db.prepare(if table.id == 6 {
        "SELECT * FROM tab_rows WHERE row_kind=3 AND local_id=?"
    } else {
        "SELECT * FROM tab_assets WHERE tab_id=? ORDER BY pane"
    })?;
    if query.column_names()
        != table
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
    {
        return Err(Error::InvalidData);
    }
    out.extend_from_slice(&table.id.to_be_bytes());
    out.extend_from_slice(&(table.columns.len() as u32).to_be_bytes());
    let count_at = out.len();
    out.extend_from_slice(&0u64.to_be_bytes());
    let mut rows = query.query([id.as_str()])?;
    let mut count = 0u64;
    while let Some(row) = rows.next()? {
        for (index, column) in table.columns.iter().enumerate() {
            out.extend_from_slice(&column.id.to_be_bytes());
            cell(out, row.get_ref(index)?, column.kind, column.nullable)?;
        }
        count += 1;
    }
    if table.id == 6 && count != 1 {
        return Err(Error::MissingPin);
    }
    out[count_at..count_at + 8].copy_from_slice(&count.to_be_bytes());
    Ok(())
}

/// Read exactly the requested rows and both asset panes from the same account
/// snapshot. The caller must close the entire reference component first; this
/// selector is not itself evidence that all inbound references were supplied.
pub fn capture(
    db: &Transaction<'_>,
    store: StoreId,
    revision: StoreRevision,
    rows: &[LocalTabId],
) -> Result<Vec<Image>, Error> {
    capture_in_view(db, store, revision, rows)
}

/// Internal account worker only: caller holds a coherent transaction or the
/// serialized account ownership fence throughout all reads and subsequent use.
pub(crate) fn capture_in_view(
    db: &rusqlite::Connection,
    store: StoreId,
    revision: StoreRevision,
    rows: &[LocalTabId],
) -> Result<Vec<Image>, Error> {
    schema::verify_data(db).map_err(Error::Schema)?;
    let (stored, current): (Vec<u8>, i64) = db.query_row(
        "SELECT store_uuid,view_revision FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if stored.as_slice() != store.as_bytes() {
        return Err(Error::WrongStore);
    }
    if current != revision.get() {
        return Err(Error::StaleRevision);
    }
    let ids: BTreeSet<_> = rows.iter().collect();
    if ids.len() != rows.len() {
        return Err(Error::DuplicateRow);
    }
    let tables: Vec<_> = schema::data_tables()
        .into_iter()
        .filter(|t| matches!(t.id, 6 | 7))
        .collect();
    if tables.len() != 2
        || MECHANICAL
            .iter()
            .any(|name| !tables[0].columns.iter().any(|c| &c.name == name))
    {
        return Err(Error::InvalidData);
    }
    let mut result = Vec::new();
    for id in ids {
        let current: i64 = db
            .query_row(
                "SELECT revision FROM tab_rows WHERE row_kind=3 AND local_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Error::MissingPin,
                _ => Error::Sqlite(e),
            })?;
        let row_revision = StoreRevision::new(current).map_err(|_| Error::InvalidData)?;
        if row_revision > revision {
            return Err(Error::StaleRevision);
        }
        let mut original = image_header(false);
        for table in &tables {
            table_rows(db, table, id, &mut original)?;
        }
        let decoded = decode_original(&original).map_err(|_| Error::InvalidData)?;
        if decoded.row() != id.as_str() || decoded.revision() != row_revision {
            return Err(Error::InvalidData);
        }
        let comparable = decoded.comparable();
        result.push(Image {
            row: id.clone(),
            revision: row_revision,
            original,
            comparable,
        });
    }
    Ok(result)
}

/// Initialize a user-selected new scope clone without changing its source.
/// The caller proves the recorded choice, new physical identity and complete
/// target graph, then supplies a durably reserved stamp. Local intent unknowns
/// survive even when this offline source has no wire projection seed.
pub(crate) fn initialize_scope_repair(
    original: &[u8],
    rank: &phi_core::rank::StoredRank,
    partner: &str,
    stamp: i64,
    wall: i64,
) -> Result<Vec<u8>, Error> {
    use phi_core::wire::Message as _;
    use phi_core::{
        local_intent::{Field, Intents},
        pin_identity::Seed,
    };
    use rusqlite::types::Value;
    let image = decode_original(original).map_err(|_| Error::InvalidData)?;
    let cell = |id| {
        image
            .pin()
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(Error::InvalidData)
    };
    let string = |id| -> Result<&str, Error> {
        match cell(id)? {
            ValueRef::Text(raw) => std::str::from_utf8(raw).map_err(|_| Error::InvalidData),
            _ => Err(Error::InvalidData),
        }
    };
    let lineage = match cell(23)? {
        ValueRef::Blob(raw) => std::str::from_utf8(raw).map_err(|_| Error::InvalidData)?,
        _ => return Err(Error::InvalidData),
    };
    if stamp <= 0
        || rank.stamp() != 0
        || rank.legal_value().is_none()
        || !phi_core::pin_identity::accepts_lineage(lineage)
        || (!partner.is_empty() && !phi_core::pin_identity::accepts_lineage(partner))
    {
        return Err(Error::InvalidData);
    }
    let mut intent = match cell(35)? {
        ValueRef::Null => Intents::default(),
        ValueRef::Blob(raw) => Intents::decode(raw).map_err(|_| Error::InvalidData)?,
        _ => return Err(Error::InvalidData),
    };
    let seed = match cell(36)? {
        ValueRef::Null => None,
        ValueRef::Blob(raw) => {
            let old = Seed::decode(raw).map_err(|_| Error::InvalidData)?;
            let mut entity = old.entity().clone();
            let Some(phi_core::wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
                return Err(Error::InvalidData);
            };
            pin.pin_uuid = lineage.into();
            Some(Seed::new(entity.encode()).map_err(|_| Error::InvalidData)?)
        }
        _ => return Err(Error::InvalidData),
    };
    let carrier = seed.as_ref().and_then(|s| match &s.entity().kind {
        Some(phi_core::wire::EntityKind::PinTab(p)) => Some(p),
        _ => None,
    });
    for (field, value, previous) in [
        (
            Field::Title,
            string(4)?,
            carrier.and_then(|p| p.title.as_ref()),
        ),
        (Field::Url, string(5)?, carrier.and_then(|p| p.url.as_ref())),
        (
            Field::SplitPartner,
            partner,
            carrier.and_then(|p| p.split_partner_uuid.as_ref()),
        ),
    ] {
        intent
            .edit(field, value.into(), stamp, previous)
            .map_err(|_| Error::InvalidData)?;
    }
    rewrite_cells(
        original,
        &std::collections::BTreeMap::from([
            (
                26,
                Value::Blob(
                    phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(wall)
                        .encode()
                        .to_vec(),
                ),
            ),
            (28, Value::Integer(stamp)),
            (31, Value::Blob(rank.encode())),
            (
                35,
                Value::Blob(intent.encode().map_err(|_| Error::InvalidData)?),
            ),
            (36, seed.map_or(Value::Null, |s| Value::Blob(s.encode()))),
        ]),
    )
}
