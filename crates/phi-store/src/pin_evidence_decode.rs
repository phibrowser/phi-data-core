//! Strict, borrowed decoding of complete original pin evidence, not row admission.
use super::{MECHANICAL, PREFIX, image_header};
use crate::{
    digest::ValueType,
    schema,
    snapshot::{Column, Table},
};
use phi_core::ids::StoreRevision;
use rusqlite::types::ValueRef;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Format,
    SchemaVersion,
    Mode,
    Truncated,
    Structure,
    CellType,
    InvalidText,
    InvalidRow,
    InvalidAssets,
    TrailingBytes,
    ImageMismatch,
}
impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid pin evidence: {self:?}")
    }
}
impl std::error::Error for DecodeError {}

/// A validated cell borrows the exact original value and its encoded span.
/// Blob contents remain opaque evidence; their domain codecs validate separately.
#[derive(Clone, Copy, Debug)]
pub struct Cell<'a> {
    id: u32,
    value: ValueRef<'a>,
    encoded: &'a [u8],
    mechanical: bool,
}
impl<'a> Cell<'a> {
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn value(&self) -> ValueRef<'a> {
        self.value
    }
}

/// Complete, structurally checked evidence. This is not a writer/restore token:
/// references, ownership, payload semantics and transaction context are separate.
#[derive(Debug)]
pub struct DecodedImage<'a> {
    original: &'a [u8],
    row: &'a str,
    revision: StoreRevision,
    pin: Vec<Cell<'a>>,
    assets: Vec<Vec<Cell<'a>>>,
    asset_comparison_columns: usize,
}
impl<'a> DecodedImage<'a> {
    pub fn original(&self) -> &'a [u8] {
        self.original
    }
    pub fn row(&self) -> &'a str {
        self.row
    }
    pub fn revision(&self) -> StoreRevision {
        self.revision
    }
    /// All pin columns, in authoritative numeric registry order.
    pub fn pin(&self) -> &[Cell<'a>] {
        &self.pin
    }
    /// Zero to two complete asset rows, in strictly increasing pane order.
    pub fn assets(&self) -> &[Vec<Cell<'a>>] {
        &self.assets
    }

    /// Derive comparison bytes only from a complete original. Copy encoded
    /// non-mechanical cells verbatim, including NULL/empty and opaque BLOBs.
    pub fn comparable(&self) -> Vec<u8> {
        fn table(out: &mut Vec<u8>, id: u32, columns: usize, rows: &[Vec<Cell<'_>>]) {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&(columns as u32).to_be_bytes());
            out.extend_from_slice(&(rows.len() as u64).to_be_bytes());
            for row in rows {
                for cell in row.iter().filter(|c| !c.mechanical) {
                    out.extend_from_slice(cell.encoded);
                }
            }
        }
        let mut out = image_header(true);
        table(
            &mut out,
            6,
            self.pin.iter().filter(|c| !c.mechanical).count(),
            std::slice::from_ref(&self.pin),
        );
        // The registry fixes the asset columns even when there are no assets.
        table(&mut out, 7, self.asset_comparison_columns, &self.assets);
        out
    }
}

struct Reader<'a>(&'a [u8]);

/// Shared registry-ordered cell framing for complete retained row evidence.
pub(crate) fn decode_cells<'a>(
    bytes: &'a [u8],
    table: &Table,
) -> Result<Vec<Cell<'a>>, DecodeError> {
    let mut reader = Reader(bytes);
    let cells = table
        .columns
        .iter()
        .map(|column| reader.cell(column, false))
        .collect::<Result<Vec<_>, _>>()?;
    if !reader.0.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(cells)
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.0.len() {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut result = [0; N];
        result.copy_from_slice(self.take(N)?);
        Ok(result)
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let count = usize::try_from(self.u64()?).map_err(|_| DecodeError::Truncated)?;
        self.take(count)
    }
    fn cell(&mut self, column: &Column, mechanical: bool) -> Result<Cell<'a>, DecodeError> {
        let start = self.0;
        if self.u32()? != column.id {
            return Err(DecodeError::Structure);
        }
        let tag = self.take(1)?[0];
        let value = match (tag, column.kind) {
            (0, _) if column.nullable => ValueRef::Null,
            (1, ValueType::Integer) => ValueRef::Integer(i64::from_be_bytes(self.array()?)),
            (2, ValueType::Real) => {
                let v = f64::from_bits(self.u64()?);
                if !v.is_finite() {
                    return Err(DecodeError::CellType);
                }
                ValueRef::Real(v)
            }
            (3, ValueType::Text) => {
                let bytes = self.bytes()?;
                std::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidText)?;
                ValueRef::Text(bytes)
            }
            (4, ValueType::Blob) => ValueRef::Blob(self.bytes()?),
            _ => return Err(DecodeError::CellType),
        };
        Ok(Cell {
            id: column.id,
            value,
            encoded: &start[..start.len() - self.0.len()],
            mechanical,
        })
    }
    fn table(&mut self, definition: &Table) -> Result<Vec<Vec<Cell<'a>>>, DecodeError> {
        if self.u32()? != definition.id || self.u32()? as usize != definition.columns.len() {
            return Err(DecodeError::Structure);
        }
        let count = self.u64()?;
        if (definition.id == 6 && count != 1) || (definition.id == 7 && count > 2) {
            return Err(DecodeError::Structure);
        }
        let mut rows = Vec::new();
        for _ in 0..count {
            let mut row = Vec::with_capacity(definition.columns.len());
            for column in &definition.columns {
                let mechanical = if definition.id == 6 {
                    MECHANICAL.contains(&column.name.as_str())
                } else {
                    column.name == "tab_id"
                };
                row.push(self.cell(column, mechanical)?);
            }
            rows.push(row);
        }
        Ok(rows)
    }
}

fn value<'a>(row: &[Cell<'a>], id: u32) -> Result<ValueRef<'a>, DecodeError> {
    row.iter()
        .find(|c| c.id == id)
        .map(|c| c.value)
        .ok_or(DecodeError::Structure)
}

/// Decode an original v1 image with exactly the current common schema. Unknown
/// versions, comparison-only images and trailing bytes are never interpreted as
/// partial originals. At most one pin and two asset rows are allocated; payloads
/// borrow checked slices, without allocations based on untrusted lengths/counts.
pub fn decode_original(original: &[u8]) -> Result<DecodedImage<'_>, DecodeError> {
    let mut reader = Reader(original);
    if reader.take(PREFIX.len())? != PREFIX {
        return Err(DecodeError::Format);
    }
    if reader.u32()? != schema::ROW_IMAGE_VERSION {
        return Err(DecodeError::SchemaVersion);
    }
    if reader.take(1)? != [0] {
        return Err(DecodeError::Mode);
    }
    let tables: Vec<_> = schema::data_tables()
        .into_iter()
        .filter(|t| matches!(t.id, 6 | 7))
        .collect();
    if tables.len() != 2 || tables[0].id != 6 || tables[1].id != 7 {
        return Err(DecodeError::Structure);
    }
    let mut pins = reader.table(&tables[0])?;
    let assets = reader.table(&tables[1])?;
    if !reader.0.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    let pin = pins.pop().ok_or(DecodeError::Structure)?;
    let ValueRef::Text(id) = value(&pin, 1)? else {
        return Err(DecodeError::InvalidRow);
    };
    let row = std::str::from_utf8(id).map_err(|_| DecodeError::InvalidText)?;
    let ValueRef::Integer(revision) = value(&pin, 34)? else {
        return Err(DecodeError::InvalidRow);
    };
    let revision = StoreRevision::new(revision).map_err(|_| DecodeError::InvalidRow)?;
    if row.is_empty()
        || value(&pin, 2)? != ValueRef::Integer(3)
        || !matches!(value(&pin, 23)?, ValueRef::Blob(b) if !b.is_empty())
        || matches!(value(&pin, 25)?, ValueRef::Blob([]))
        || value(&pin, 37)? != ValueRef::Null
    {
        return Err(DecodeError::InvalidRow);
    }
    for id in [12, 13, 14, 24] {
        if !matches!(value(&pin, id)?, ValueRef::Integer(0 | 1)) {
            return Err(DecodeError::InvalidRow);
        }
    }
    // Schema 11: split anchor and slot together, slot 0–3, no partner link on
    // a member, the anchor itself in slot 0; the bookmark-only panes 3 and 4
    // are absent on a Pin (their CHECK requires a bookmark row).
    match (value(&pin, 38)?, value(&pin, 39)?) {
        (ValueRef::Null, ValueRef::Null) => {}
        (ValueRef::Text(anchor), ValueRef::Integer(slot @ 0..=3))
            if value(&pin, 21)? == ValueRef::Null && (slot == 0) == (anchor == id) => {}
        _ => return Err(DecodeError::InvalidRow),
    }
    for id in [40, 41, 42, 43] {
        if value(&pin, id)? != ValueRef::Null {
            return Err(DecodeError::InvalidRow);
        }
    }
    if !matches!(
        (value(&pin, 16)?, value(&pin, 17)?),
        (ValueRef::Null, ValueRef::Null)
            | (ValueRef::Integer(0), ValueRef::Null)
            | (ValueRef::Integer(1), ValueRef::Text(_))
    ) || !matches!(
        (value(&pin, 32)?, value(&pin, 33)?),
        (ValueRef::Integer(0), ValueRef::Text([])) | (ValueRef::Integer(1 | 2), ValueRef::Text(_))
    ) {
        return Err(DecodeError::InvalidRow);
    }
    let mut previous = None;
    for asset in &assets {
        let ValueRef::Integer(pane @ (0 | 1)) = value(asset, 2)? else {
            return Err(DecodeError::InvalidAssets);
        };
        if value(asset, 1)? != ValueRef::Text(id) || previous.is_some_and(|p| p >= pane) {
            return Err(DecodeError::InvalidAssets);
        }
        previous = Some(pane);
        match (value(asset, 3)?, value(asset, 5)?, value(asset, 6)?) {
            (ValueRef::Integer(0), ValueRef::Null, ValueRef::Null) => {}
            (ValueRef::Integer(1), ValueRef::Integer(w), ValueRef::Integer(h))
                if w >= 0 && h >= 0 => {}
            _ => return Err(DecodeError::InvalidAssets),
        }
    }
    let asset_comparison_columns = tables[1]
        .columns
        .iter()
        .filter(|c| c.name != "tab_id")
        .count();
    Ok(DecodedImage {
        original,
        row,
        revision,
        pin,
        assets,
        asset_comparison_columns,
    })
}
