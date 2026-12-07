//! Streaming `phi-data-state-v1` encoding (design.md section 3.4).
//!
//! This codec checks completeness relative to a supplied registry, not relative
//! to a database. The `snapshot` adapter verifies a supplied manifest's coverage,
//! STRICT flags, logical read classes and one coherent SQLite transaction. The
//! authoritative data schema/registry is defined in `schema`. Registry changes
//! require a schema version change. A digest alone is not a verified mount or
//! checkpoint.
//!
//! Tables and cells arrive in numeric ID order. Rows arrive in strictly increasing
//! encoded primary-key order, which is NOT SQLite's numeric/text ordering. The
//! adapter must arrange that order; this codec refuses unsorted/duplicate input
//! instead of buffering or silently sorting the entire database.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    io::{self, Write},
};

pub const HASH_FORMAT_VERSION: u32 = 1;
const PREFIX: &[u8] = b"phi-data-state-v1\0";
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueType {
    Integer,
    Real,
    Text,
    Blob,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Column {
    pub id: u32,
    pub kind: ValueType,
    pub nullable: bool,
}

/// An input definition, not a live mutable schema or host SQL interface.
#[derive(Clone, Debug)]
pub struct Table {
    pub id: u32,
    pub columns: Vec<Column>,
    /// Column IDs in declared primary-key order, not numeric column order.
    pub primary_key: Vec<u32>,
}

#[derive(Clone, Copy, Debug)]
pub enum Cell<'a> {
    Null,
    Integer(i64),
    Real(f64),
    Text(&'a str),
    Blob(&'a [u8]),
}

impl Cell<'_> {
    fn kind(self) -> Option<ValueType> {
        match self {
            Self::Null => None,
            Self::Integer(_) => Some(ValueType::Integer),
            Self::Real(_) => Some(ValueType::Real),
            Self::Text(_) => Some(ValueType::Text),
            Self::Blob(_) => Some(ValueType::Blob),
        }
    }
}

/// Errors contain schema coordinates, never row values or retained payloads.
#[derive(Debug)]
pub enum Error {
    DuplicateTable(u32),
    EmptyColumns(u32),
    DuplicateColumn {
        table: u32,
        column: u32,
    },
    MissingPrimaryKey(u32),
    UnknownKeyColumn {
        table: u32,
        column: u32,
    },
    DuplicateKeyColumn {
        table: u32,
        column: u32,
    },
    NullableKeyColumn {
        table: u32,
        column: u32,
    },
    CountOverflow,
    UnknownTable(u32),
    UnexpectedTable {
        expected: Option<u32>,
        actual: u32,
    },
    MissingTable(u32),
    NoActiveTable,
    RowCount {
        table: u32,
        expected: u64,
        actual: u64,
    },
    TooManyRows(u32),
    ColumnCount {
        table: u32,
        expected: usize,
        actual: usize,
    },
    NullNotAllowed {
        table: u32,
        column: u32,
    },
    CellType {
        table: u32,
        column: u32,
        expected: ValueType,
        actual: ValueType,
    },
    NonFiniteReal {
        table: u32,
        column: u32,
    },
    KeyOrder(u32),
    /// Any prior failed operation or explicit abort invalidates the whole stream.
    Failed,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "logical digest encoding error: {self:?}")
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Io(error) = self {
            Some(error)
        } else {
            None
        }
    }
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug)]
struct CheckedTable {
    definition: Table,
    key_indices: Vec<usize>,
}

impl CheckedTable {
    fn validate_row(&self, cells: &[Cell<'_>]) -> Result<(), Error> {
        let table = self.definition.id;
        if cells.len() != self.definition.columns.len() {
            return Err(Error::ColumnCount {
                table,
                expected: self.definition.columns.len(),
                actual: cells.len(),
            });
        }
        for (column, cell) in self.definition.columns.iter().zip(cells) {
            match cell.kind() {
                None if !column.nullable => {
                    return Err(Error::NullNotAllowed {
                        table,
                        column: column.id,
                    });
                }
                Some(actual) if actual != column.kind => {
                    return Err(Error::CellType {
                        table,
                        column: column.id,
                        expected: column.kind,
                        actual,
                    });
                }
                _ => {}
            }
            if let Cell::Real(value) = cell
                && !value.is_finite()
            {
                return Err(Error::NonFiniteReal {
                    table,
                    column: column.id,
                });
            }
        }
        Ok(())
    }

    fn key(&self, cells: &[Cell<'_>]) -> Result<Vec<u8>, Error> {
        self.validate_row(cells)?;
        let mut key = Vec::new();
        for index in &self.key_indices {
            write_cell(&mut key, cells[*index])?;
        }
        Ok(key)
    }
}

/// Validated immutable definitions. This does not select/approve a supported
/// production schema version; `schema` owns that authoritative registry.
#[derive(Debug)]
pub struct Registry {
    schema_version: u32,
    tables: Vec<CheckedTable>,
}

impl Registry {
    pub fn new(schema_version: u32, mut tables: Vec<Table>) -> Result<Self, Error> {
        u32::try_from(tables.len()).map_err(|_| Error::CountOverflow)?;
        tables.sort_by_key(|table| table.id);
        let mut checked = Vec::with_capacity(tables.len());
        let mut previous = None;
        for mut table in tables {
            if previous == Some(table.id) {
                return Err(Error::DuplicateTable(table.id));
            }
            previous = Some(table.id);
            if table.columns.is_empty() {
                return Err(Error::EmptyColumns(table.id));
            }
            u32::try_from(table.columns.len()).map_err(|_| Error::CountOverflow)?;
            table.columns.sort_by_key(|column| column.id);
            for pair in table.columns.windows(2) {
                if pair[0].id == pair[1].id {
                    return Err(Error::DuplicateColumn {
                        table: table.id,
                        column: pair[0].id,
                    });
                }
            }
            if table.primary_key.is_empty() {
                return Err(Error::MissingPrimaryKey(table.id));
            }
            let mut seen = BTreeSet::new();
            let mut key_indices = Vec::with_capacity(table.primary_key.len());
            for column in &table.primary_key {
                if !seen.insert(*column) {
                    return Err(Error::DuplicateKeyColumn {
                        table: table.id,
                        column: *column,
                    });
                }
                let index = table
                    .columns
                    .binary_search_by_key(column, |column| column.id)
                    .map_err(|_| Error::UnknownKeyColumn {
                        table: table.id,
                        column: *column,
                    })?;
                if table.columns[index].nullable {
                    return Err(Error::NullableKeyColumn {
                        table: table.id,
                        column: *column,
                    });
                }
                key_indices.push(index);
            }
            checked.push(CheckedTable {
                definition: table,
                key_indices,
            });
        }
        Ok(Self {
            schema_version,
            tables: checked,
        })
    }

    /// Produce the canonical key for sorting, after validating every row cell.
    /// This allocates only the key bytes, not non-key text/assets.
    pub fn key(&self, table: u32, cells: &[Cell<'_>]) -> Result<Vec<u8>, Error> {
        let index = self
            .tables
            .binary_search_by_key(&table, |item| item.definition.id)
            .map_err(|_| Error::UnknownTable(table))?;
        self.tables[index].key(cells)
    }
}

struct HashingWriter<W> {
    output: W,
    sha256: Sha256,
    byte_count: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let chunk = &bytes[..bytes.len().min(CHUNK_SIZE)];
        let maximum = self
            .byte_count
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| io::Error::other("encoded byte count overflow"))?;
        let count = self.output.write(chunk)?;
        if count > chunk.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid writer byte count",
            ));
        }
        self.sha256.update(&chunk[..count]);
        self.byte_count = maximum - (chunk.len() - count) as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

struct ActiveTable {
    index: usize,
    expected: u64,
    written: u64,
    previous_key: Option<Vec<u8>>,
}

/// A complete encoded stream, not proof of database completeness or durability.
#[derive(Debug)]
pub struct Encoded<W> {
    pub output: W,
    pub sha256: [u8; 32],
    pub byte_count: u64,
}

/// Use `io::sink()` to hash without retaining the output, or a writer to inspect
/// canonical bytes. Memory is O(registry + two largest encoded keys); asset bytes
/// are borrowed and emitted in at most 64 KiB chunks. The caller owns the row.
/// Any validation/output failure poisons this instance; it cannot yield a digest.
pub struct Encoder<'a, W> {
    registry: &'a Registry,
    writer: HashingWriter<W>,
    next_table: usize,
    active: Option<ActiveTable>,
    failed: bool,
}

impl<'a, W: Write> Encoder<'a, W> {
    pub fn new(registry: &'a Registry, output: W) -> Result<Self, Error> {
        let mut writer = HashingWriter {
            output,
            sha256: Sha256::new(),
            byte_count: 0,
        };
        writer.write_all(PREFIX)?;
        writer.write_all(&HASH_FORMAT_VERSION.to_be_bytes())?;
        writer.write_all(&registry.schema_version.to_be_bytes())?;
        writer.write_all(&(registry.tables.len() as u32).to_be_bytes())?;
        Ok(Self {
            registry,
            writer,
            next_table: 0,
            active: None,
            failed: false,
        })
    }

    /// Include every table once, including empty tables, in ascending ID order.
    pub fn begin_table(&mut self, id: u32, row_count: u64) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let result = self.begin_table_inner(id, row_count);
        self.failed = result.is_err();
        result
    }

    fn begin_table_inner(&mut self, id: u32, row_count: u64) -> Result<(), Error> {
        self.check_row_count()?;
        let next = self.registry.tables.get(self.next_table);
        if next.map(|table| table.definition.id) != Some(id) {
            return Err(Error::UnexpectedTable {
                expected: next.map(|table| table.definition.id),
                actual: id,
            });
        }
        // Checked above: the next table exists and matches the supplied ID.
        let table = &self.registry.tables[self.next_table].definition;
        self.writer.write_all(&table.id.to_be_bytes())?;
        self.writer
            .write_all(&(table.columns.len() as u32).to_be_bytes())?;
        for column in &table.columns {
            self.writer.write_all(&column.id.to_be_bytes())?;
        }
        self.writer.write_all(&row_count.to_be_bytes())?;
        self.active = Some(ActiveTable {
            index: self.next_table,
            expected: row_count,
            written: 0,
            previous_key: None,
        });
        self.next_table += 1;
        Ok(())
    }

    /// Cells are in ascending column-ID order; keys must strictly increase.
    pub fn row(&mut self, cells: &[Cell<'_>]) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let result = self.row_inner(cells);
        self.failed = result.is_err();
        result
    }

    fn row_inner(&mut self, cells: &[Cell<'_>]) -> Result<(), Error> {
        let active = self.active.as_mut().ok_or(Error::NoActiveTable)?;
        let table = &self.registry.tables[active.index];
        if active.written == active.expected {
            return Err(Error::TooManyRows(table.definition.id));
        }
        let key = table.key(cells)?;
        if active
            .previous_key
            .as_ref()
            .is_some_and(|previous| key <= *previous)
        {
            return Err(Error::KeyOrder(table.definition.id));
        }
        for cell in cells {
            write_cell(&mut self.writer, *cell)?;
        }
        active.written += 1; // Strictly below expected, so this cannot overflow.
        active.previous_key = Some(key);
        Ok(())
    }

    fn check_row_count(&self) -> Result<(), Error> {
        if let Some(active) = &self.active
            && active.written != active.expected
        {
            return Err(Error::RowCount {
                table: self.registry.tables[active.index].definition.id,
                expected: active.expected,
                actual: active.written,
            });
        }
        Ok(())
    }

    /// Abort on cancellation or any upstream read/snapshot failure. Omitting a
    /// failed row/table and continuing is never a valid recovery strategy.
    pub fn abort(&mut self) {
        self.failed = true;
    }

    /// Require all declared rows/tables, then flush the output before returning.
    /// Flush is not fsync or a checkpoint commit. Runtime deadlines and database
    /// fences remain the caller's responsibility; drop/abort returns no digest.
    pub fn finish(mut self) -> Result<Encoded<W>, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        self.check_row_count()?;
        if let Some(table) = self.registry.tables.get(self.next_table) {
            return Err(Error::MissingTable(table.definition.id));
        }
        self.writer.flush()?;
        Ok(Encoded {
            output: self.writer.output,
            sha256: self.writer.sha256.finalize().into(),
            byte_count: self.writer.byte_count,
        })
    }
}

/// Only called after row validation, so REAL is finite and its type is known.
fn write_cell(writer: &mut impl Write, cell: Cell<'_>) -> Result<(), Error> {
    match cell {
        Cell::Null => writer.write_all(&[0])?,
        Cell::Integer(value) => {
            writer.write_all(&[1])?;
            writer.write_all(&value.to_be_bytes())?;
        }
        Cell::Real(value) => {
            writer.write_all(&[2])?;
            let bits = if value == 0.0 { 0 } else { value.to_bits() };
            writer.write_all(&bits.to_be_bytes())?;
        }
        Cell::Text(value) => write_bytes(writer, 3, value.as_bytes())?,
        Cell::Blob(value) => write_bytes(writer, 4, value)?,
    }
    Ok(())
}

fn write_bytes(writer: &mut impl Write, tag: u8, value: &[u8]) -> Result<(), Error> {
    let length = u64::try_from(value.len()).map_err(|_| Error::CountOverflow)?;
    writer.write_all(&[tag])?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(value)?;
    Ok(())
}
