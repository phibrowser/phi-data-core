//! Complete typed domain commitment for a Profile's Space cascade. This is not
//! a store checkpoint. Only primary keys enter sorting; assets stream per row.
use super::*;
use crate::{
    digest::{self, Cell, Encoder, Registry},
    schema,
    snapshot::Table,
};
use rusqlite::{
    params_from_iter,
    types::{Value, ValueRef},
};

fn cell(value: ValueRef<'_>) -> Result<Cell<'_>, Error> {
    Ok(match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(v) => Cell::Integer(v),
        ValueRef::Real(v) => Cell::Real(v),
        ValueRef::Text(v) => Cell::Text(std::str::from_utf8(v).map_err(|_| Error::InvalidData)?),
        ValueRef::Blob(v) => Cell::Blob(v),
    })
}
fn definition(table: &Table, keys: bool) -> digest::Table {
    digest::Table {
        id: table.id,
        columns: table
            .columns
            .iter()
            .filter(|c| !keys || table.primary_key.contains(&c.id))
            .map(|c| digest::Column {
                id: c.id,
                kind: c.kind,
                nullable: c.nullable,
            })
            .collect(),
        primary_key: table.primary_key.clone(),
    }
}
fn predicate(table: u32) -> Result<&'static str, Error> {
    Ok(match table {
        5 | 6 | 8 => "profile_id=?",
        7 => "tab_id IN(SELECT local_id FROM tab_rows WHERE profile_id=?)",
        9 => "target_kind=1 AND space_id IN(SELECT local_id FROM spaces WHERE profile_id=?)",
        12 => "space_id IN(SELECT local_id FROM spaces WHERE profile_id=?)",
        14 => {
            "local_ref_kind=1 AND local_ref_id IN(SELECT local_id FROM spaces WHERE profile_id=?)"
        }
        34 => "local_id IN(SELECT local_id FROM spaces WHERE profile_id=?)",
        _ => return Err(Error::InvalidData),
    })
}
pub(super) fn capture(db: &Connection, profile: &str) -> Result<[u8; 32], Error> {
    schema::verify_data(db).map_err(|_| Error::InvalidData)?;
    // Preserve the exact old evidence domain for pre-content commands. New
    // populated state participates under a distinct domain separator; a writer
    // cannot edit the Profile's Spaces after its deletion reservation.
    let content: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM space_local_state WHERE local_id IN(SELECT local_id FROM spaces WHERE profile_id=?))",[profile],|r|r.get(0))?;
    let tables = schema::data_tables()
        .into_iter()
        .filter(|t| [5, 6, 7, 8, 9, 12, 14].contains(&t.id) || (content && t.id == 34))
        .collect::<Vec<_>>();
    let registry = Registry::new(
        schema::ROW_IMAGE_VERSION,
        tables.iter().map(|t| definition(t, false)).collect(),
    )
    .map_err(|_| Error::InvalidData)?;
    let mut encoder = Encoder::new(&registry, std::io::sink()).map_err(|_| Error::InvalidData)?;
    for table in &tables {
        let keys = table
            .columns
            .iter()
            .filter(|c| table.primary_key.contains(&c.id))
            .collect::<Vec<_>>();
        let key_names = keys
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let key_registry = Registry::new(schema::ROW_IMAGE_VERSION, vec![definition(table, true)])
            .map_err(|_| Error::InvalidData)?;
        let mut q = db.prepare(&format!(
            "SELECT {key_names} FROM {} WHERE {}",
            table.name,
            predicate(table.id)?
        ))?;
        let mut rows = q.query([profile])?;
        let mut ordered = std::collections::BTreeMap::new();
        while let Some(row) = rows.next()? {
            let cells = (0..keys.len())
                .map(|i| cell(row.get_ref(i)?))
                .collect::<Result<Vec<_>, Error>>()?;
            let encoded = key_registry
                .key(table.id, &cells)
                .map_err(|_| Error::InvalidData)?;
            let values = (0..keys.len())
                .map(|i| row.get::<_, Value>(i))
                .collect::<Result<Vec<_>, _>>()?;
            if ordered.insert(encoded, values).is_some() {
                return Err(Error::InvalidData);
            }
        }
        encoder
            .begin_table(table.id, ordered.len() as u64)
            .map_err(|_| Error::InvalidData)?;
        let condition = keys
            .iter()
            .map(|c| format!("{}=?", c.name))
            .collect::<Vec<_>>()
            .join(" AND ");
        let mut lookup = db.prepare(&format!("SELECT * FROM {} WHERE {condition}", table.name))?;
        if lookup.column_names()
            != table
                .columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
        {
            return Err(Error::InvalidData);
        }
        for values in ordered.values() {
            let mut rows = lookup.query(params_from_iter(values))?;
            let row = rows.next()?.ok_or(Error::InvalidData)?;
            for (key, value) in keys.iter().zip(values) {
                let index = table
                    .columns
                    .iter()
                    .position(|c| c.id == key.id)
                    .ok_or(Error::InvalidData)?;
                if row.get::<_, Value>(index)? != *value {
                    return Err(Error::InvalidData);
                }
            }
            let cells = (0..table.columns.len())
                .map(|i| cell(row.get_ref(i)?))
                .collect::<Result<Vec<_>, Error>>()?;
            encoder.row(&cells).map_err(|_| Error::InvalidData)?;
            if rows.next()?.is_some() {
                return Err(Error::InvalidData);
            }
        }
    }
    let encoded = encoder.finish().map_err(|_| Error::InvalidData)?;
    let mut h = Sha256::new();
    h.update(if content {
        b"phi-profile-space-domain-v7\0"
    } else {
        b"phi-profile-space-domain-v6\0"
    });
    h.update((profile.len() as u64).to_be_bytes());
    h.update(profile.as_bytes());
    h.update(encoded.sha256);
    Ok(h.finalize().into())
}
