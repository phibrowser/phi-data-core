//! Pure initial remote Pin image shared by the page and whole-scope writers.
//! The caller must independently prove identity, owner and complete references.
use super::*;
use phi_core::{
    commands::SpaceRef,
    pin_identity::Seed,
    pins::{Owner, Row},
    timestamp::LocalTimestamp,
    wire::{EntityKind, value},
};
use rusqlite::types::Value;

pub(crate) fn new_remote_pin(
    row: &Row,
    seed: &Seed,
    revision: StoreRevision,
    wall: i64,
) -> Result<Vec<u8>, Error> {
    let Some(EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return Err(Error::InvalidData);
    };
    if row.lineage.as_str() != seed.key().lineage() || row.dormant {
        return Err(Error::InvalidData);
    }
    let mut cells = std::collections::BTreeMap::new();
    let (kind, owner) = row.owner.canonical_key();
    let stamp = value(&pin.title)
        .updated_at_ms
        .max(value(&pin.url).updated_at_ms);
    for (id, v) in [
        (2, 3),
        (3, 1),
        (7, row.index),
        (10, i64::from(pin.source)),
        (12, 0),
        (13, 0),
        (14, 0),
        (24, 0),
        (28, stamp),
        (32, i64::from(kind)),
        (34, revision.get()),
    ] {
        cells.insert(id, Value::Integer(v));
    }
    for (id, v) in [
        (1, row.id.as_str()),
        (4, value(&pin.title).str()),
        (5, value(&pin.url).str()),
        (11, "default"),
        (33, owner),
    ] {
        cells.insert(id, Value::Text(v.into()));
    }
    for (id, ms) in [(8, pin.created_at_ms), (9, wall), (26, stamp)] {
        cells.insert(
            id,
            Value::Blob(LocalTimestamp::from_unix_milliseconds(ms).encode()),
        );
    }
    cells.insert(23, Value::Blob(seed.key().lineage().as_bytes().to_vec()));
    cells.insert(
        31,
        Value::Blob(
            phi_core::rank::StoredRank::from_wire(pin.rank.clone().ok_or(Error::InvalidData)?)
                .encode(),
        ),
    );
    if let Some(partner) = &row.split_partner {
        cells.insert(21, Value::Text(partner.as_str().into()));
    }
    match &row.owner {
        Owner::App => (),
        Owner::Profile(p) => {
            cells.insert(15, Value::Text(p.as_str().into()));
        }
        Owner::Space { profile, space } => {
            cells.insert(15, Value::Text(profile.as_str().into()));
            cells.insert(
                16,
                Value::Integer(i64::from(matches!(space, SpaceRef::Space(_)))),
            );
            if let SpaceRef::Space(id) = space {
                cells.insert(17, Value::Text(id.as_str().into()));
            }
        }
    }
    let mut out = image_header(false);
    for table in schema::data_tables()
        .into_iter()
        .filter(|t| matches!(t.id, 6 | 7))
    {
        out.extend(table.id.to_be_bytes());
        out.extend((table.columns.len() as u32).to_be_bytes());
        out.extend(u64::from(table.id == 6).to_be_bytes());
        if table.id == 6 {
            for column in table.columns {
                out.extend(column.id.to_be_bytes());
                cell(
                    &mut out,
                    cells.get(&column.id).map_or(ValueRef::Null, ValueRef::from),
                    column.kind,
                    column.nullable,
                )?;
            }
        }
    }
    decode_original(&out).map_err(|_| Error::InvalidData)?;
    Ok(out)
}
