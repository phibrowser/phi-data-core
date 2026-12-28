//! Reopen a private Windows target and independently check its domain rows.
//! No planner/writer is called here, and no authority is granted.
use crate::{control::Identity, windows_legacy::Source};
use std::path::Path;
#[derive(Debug)]
pub enum Error {
    Source,
    Target,
    Identity,
    Mismatch(Vec<phi_core::legacy_verify::Mismatch>),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_records(
    source: &Source,
    records: &[phi_core::legacy_export::Record],
    digest: [u8; 32],
    target: &Path,
    identity: &Identity,
    attempt: [u8; 16],
    uuid: [u8; 16],
    security: i64,
) -> Result<(), Error> {
    crate::locking::validate_path(target, false).map_err(|_| Error::Target)?;
    if crate::activation::any_sidecar(target).map_err(|_| Error::Target)? {
        return Err(Error::Target);
    }
    let mut db = crate::migration_activate::read_only(target).map_err(|_| Error::Target)?;
    let tx = db.transaction().map_err(|_| Error::Target)?;
    crate::schema::verify_data(&tx).map_err(|_| Error::Target)?;
    let integrity: String = tx
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| Error::Target)?;
    if integrity != "ok" {
        return Err(Error::Target);
    }
    let header:(Vec<u8>,String,String,Vec<u8>,Vec<u8>,i64) = tx.query_row(
        "SELECT store_uuid,backend_identity,account_storage_id,migration_uuid,imported_manifest_digest,state FROM store_meta WHERE singleton=1",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(|_|Error::Target)?;
    if header
        != (
            uuid.to_vec(),
            identity.backend().into(),
            identity.storage().into(),
            attempt.to_vec(),
            digest.to_vec(),
            0,
        )
    {
        return Err(Error::Identity);
    }
    let mut dump = crate::migration_activate::dump(&tx).map_err(|_| Error::Target)?;
    // Independently compare raw Windows image cells. Do not call the planner's
    // asset builder (or treat BGRA bytes as Mac encoded images).
    use phi_core::legacy_verify::{Cell, Row};
    use rusqlite::types::Value;
    let table = source.tables.get("tab").ok_or(Error::Source)?;
    let mut kept: std::collections::BTreeSet<_> = records
        .iter()
        .filter_map(|record| match &record.body {
            phi_core::legacy_export::Body::MacTab(t) => Some(t.guid.as_str()),
            _ => None,
        })
        .collect();
    let mut expected = Vec::new();
    for values in &table.rows {
        let cell = |name: &str| {
            table
                .columns
                .iter()
                .position(|c| c == name)
                .and_then(|i| values.get(i))
                .ok_or(Error::Source)
        };
        let Value::Text(id) = cell("guid")? else {
            return Err(Error::Source);
        };
        if !kept.remove(id.as_str()) {
            continue;
        }
        for (pane, bytes, width, height) in [
            (0, "favicon", "faviconWidth", "faviconHeight"),
            (
                1,
                "secondaryFavicon",
                "secondaryFaviconWidth",
                "secondaryFaviconHeight",
            ),
        ] {
            let (Value::Integer(w), Value::Integer(h)) = (
                cell(width).unwrap_or(&Value::Null),
                cell(height).unwrap_or(&Value::Null),
            ) else {
                continue;
            };
            match cell(bytes).unwrap_or(&Value::Null) {
                Value::Blob(data)
                    if *w > 0
                        && *h > 0
                        && *w <= 256
                        && *h <= 256
                        && data.len() == (*w as usize) * (*h as usize) * 4 =>
                {
                    let row: Row = [
                        ("tab_id".into(), Cell::Text(id.clone())),
                        ("pane".into(), Cell::Integer(pane)),
                        ("format".into(), Cell::Integer(1)),
                        ("bytes".into(), Cell::Blob(data.clone())),
                        ("width".into(), Cell::Integer(*w)),
                        ("height".into(), Cell::Integer(*h)),
                    ]
                    .into();
                    expected.push(row);
                }
                Value::Null if *w == 0 && *h == 0 => {}
                _ => continue,
            }
        }
    }
    expected.sort();
    let mut actual = dump.remove("tab_assets").ok_or(Error::Target)?;
    actual.sort();
    if actual != expected {
        return Err(Error::Target);
    }
    dump.insert("tab_assets".into(), vec![]);
    // Account staging uses Windows provenance. Compare the raw encoding first;
    // the shared domain verifier's expected rows use the legacy Mac label.
    // Local-only targets have no source payload and need no translation.
    if let Some(cursors) = dump.get_mut("entity_cursors") {
        for row in cursors {
            for (payload, provenance) in [
                ("server_payload", "server_provenance"),
                ("reconciled_payload", "reconciled_provenance"),
            ] {
                if let Some(Cell::Blob(bytes)) = row.get(payload) {
                    if row.get(provenance) != Some(&Cell::Integer(2)) {
                        return Err(Error::Target);
                    }
                    let Some(Cell::Integer(kind)) = row.get("kind") else {
                        return Err(Error::Target);
                    };
                    use phi_core::projection::{self, Encoding, Kind, Source};
                    projection::comparison(
                        bytes,
                        Kind::from_number(u8::try_from(*kind).map_err(|_| Error::Target)?)
                            .map_err(|_| Error::Target)?,
                        Encoding {
                            source: Source::Windows,
                            version: 1,
                        },
                    )
                    .map_err(|_| Error::Target)?;
                    row.insert(provenance.into(), Cell::Integer(1));
                }
            }
        }
    }
    let mismatches = phi_core::legacy_verify::verify_windows(records, &dump, attempt, digest);
    if !mismatches.is_empty() {
        return Err(Error::Mismatch(mismatches));
    }
    crate::data::validate_domain(&tx, security).map_err(|_| Error::Target)?;
    Ok(())
}
