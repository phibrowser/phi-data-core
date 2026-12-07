//! Shared native rebind footprint for local commands and remote materialization.
use super::*;
use phi_core::ids::LocalTabId;

pub(super) fn repair_case(
    db: &Connection,
    local: &str,
    gates: &repairs::Gates,
) -> Result<Option<OperationId>, Error> {
    let mut q = db.prepare("SELECT local_id FROM tab_rows WHERE space_ref_kind=1 AND space_id=? AND (row_kind IN(1,2) OR (row_kind=3 AND EXISTS(SELECT 1 FROM data_settings WHERE singleton=1 AND actual_pin_scope=2)))")?;
    let rows = q
        .query_map([local], |r| r.get::<_, String>(0))?
        .map(|r| LocalTabId::new(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    let global: Option<Vec<u8>> = db
        .query_row(
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [local],
            |r| r.get(0),
        )
        .optional()?;
    let owner = global
        .map(|b| String::from_utf8(b).map_err(|_| Error::InvalidData))
        .transpose()?;
    Ok(gates
        .footprint(&rows, &[])
        .into_iter()
        .chain(gates.local_space_owner(local))
        .chain(owner.as_deref().and_then(|id| gates.space_owner(id)))
        .min())
}

/// Raw rows and inactive pin backups keep their independent Profile tags.
/// Dates, stamps, split links, assets and pin identities remain exact.
pub(super) fn retag(
    db: &Connection,
    local: &str,
    profile: &str,
    revision: i64,
) -> Result<(), Error> {
    db.execute(
        "UPDATE tab_rows SET profile_id=?,revision=? WHERE space_ref_kind=1 AND space_id=? AND (row_kind IN(1,2) OR (row_kind=3 AND EXISTS(SELECT 1 FROM data_settings WHERE singleton=1 AND actual_pin_scope=2)))",
        params![profile, revision, local],
    )?;
    db.execute(
        "UPDATE bookmark_roots SET profile_id=? WHERE space_ref_kind=1 AND space_ref_id=?",
        params![profile, local],
    )?;
    Ok(())
}
