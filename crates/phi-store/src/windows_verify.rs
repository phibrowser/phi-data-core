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

/// Caller holds the account writer lease and a quiescent source capture.
/// Check schema/integrity, exact account/attempt/target identities, every mapped
/// property, surplus rows and domain mountability before reporting success.
/// The target stays PREPARED and is not a production migration checkpoint.
pub fn verify_local(
    source: &Source,
    export: &Path,
    target: &Path,
    identity: &Identity,
    attempt: [u8; 16],
    uuid: [u8; 16],
) -> Result<(), Error> {
    crate::locking::validate_path(target, false).map_err(|_| Error::Target)?;
    if crate::activation::any_sidecar(target).map_err(|_| Error::Target)? {
        return Err(Error::Target);
    }
    let digest: [u8; 32] =
        crate::windows_export::verify(source, export, identity.storage(), &attempt)
            .map_err(|_| Error::Source)?
            .try_into()
            .map_err(|_| Error::Source)?;
    let records = crate::windows_plan::local_records(source).map_err(|_| Error::Source)?;
    verify_records(source, &records, digest, target, identity, attempt, uuid)
}
pub(crate) fn verify_records(
    source: &Source,
    records: &[phi_core::legacy_export::Record],
    digest: [u8; 32],
    target: &Path,
    identity: &Identity,
    attempt: [u8; 16],
    uuid: [u8; 16],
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
        for (pane, bytes, width, height) in [
            (0, "favicon", "faviconWidth", "faviconHeight"),
            (
                1,
                "secondaryFavicon",
                "secondaryFaviconWidth",
                "secondaryFaviconHeight",
            ),
        ] {
            let (Value::Integer(w), Value::Integer(h)) = (cell(width)?, cell(height)?) else {
                return Err(Error::Source);
            };
            match cell(bytes)? {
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
                _ => return Err(Error::Source),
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
    let mismatches = phi_core::legacy_verify::verify_windows(&records, &dump, attempt, digest);
    if !mismatches.is_empty() {
        return Err(Error::Mismatch(mismatches));
    }
    crate::data::validate_domain(&tx, 0).map_err(|_| Error::Target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_target_corruption_in_identity_content_dates_and_extra_rows() {
        let dir = std::env::temp_dir().join(format!(
            "phi-win-verify-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let src = crate::windows_plan::tests::fixture(4);
        let export = dir.join("export.sqlite");
        crate::windows_export::seal(&src, &export, "default-account-id", &[3; 16]).unwrap();
        let identity = Identity::new("guest".into(), "default-account-id".into()).unwrap();
        for (i,sql) in [
            "UPDATE profiles SET display_name='lost' WHERE local_id='Default'",
            "UPDATE spaces SET created_at=x'01010000000000000001' WHERE local_id='work'",
            "UPDATE store_meta SET account_storage_id='wrong'",
            "UPDATE store_meta SET state=1",
            "DELETE FROM bookmark_roots",
            "INSERT INTO profiles SELECT 'extra','extra-guid',display_name,sync_uuid,created_at,availability,revision,scope FROM profiles LIMIT 1",
        ].iter().enumerate() {
            let target=dir.join(format!("target-{i}.sqlite"));
            crate::windows_plan::build_local_target(&src,&export,&target,&identity,[3;16],[4;16]).unwrap();
            let db=rusqlite::Connection::open(&target).unwrap();db.execute_batch(sql).unwrap();drop(db);
            assert!(verify_local(&src,&export,&target,&identity,[3;16],[4;16]).is_err(),"{sql}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
