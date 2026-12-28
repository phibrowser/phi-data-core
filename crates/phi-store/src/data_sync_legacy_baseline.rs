//! Imported Mac baselines of the Settings, Space and Profile cursors (M6-4).
//!
//! An import of a legacy Mac store keeps the Mac's bare entity bytes inside
//! the core's `PhiEntity` envelope (`phi_core::legacy_sync::envelope`) and
//! records provenance 1 (Mac) for that carrier; every carrier that the core
//! writes itself is provenance 3. These cursors admit those legacy
//! origins plus Windows (2); unknown origins remain refused.
//! See `docs/sync-design.md`, "Imported Settings, Space and Profile baselines".
use super::*;
use phi_core::{
    projection::{self, Kind},
    wire::{EntityKind, PhiEntity, SettingValue},
};

/// Whether a carrier's recorded provenance is one these cursors admit: Mac
/// (1), Windows (2) or Core (3) with a carrier, none without one.
pub(in crate::data) fn admitted(carrier: bool, provenance: Option<i64>) -> bool {
    if carrier {
        matches!(provenance, Some(1..=3))
    } else {
        provenance.is_none()
    }
}

/// The versioned comparison encoding of an admitted carrier's origin.
pub(in crate::data) fn encoding(provenance: Option<i64>) -> Result<projection::Encoding, Error> {
    let source = match provenance {
        Some(1) => projection::Source::Mac,
        Some(2) => projection::Source::Windows,
        Some(3) => projection::Source::Core,
        _ => return Err(Error::UnsupportedState),
    };
    Ok(projection::Encoding { source, version: 1 })
}

/// Whether an arrival at the SAME server ID and version as an imported Mac
/// server carrier holds the same content (the equal-version rule of
/// provenance 1). One server version is one server payload, so the two can
/// differ only by what the legacy client did not keep: the envelope's own
/// fields (the Mac stores the bare entity) and other fields unknown to it.
/// Unknown fields are therefore left out on both sides, and the known content
/// is compared through the versioned comparison of each side's origin. Any
/// difference in known content is not equivalent.
pub(in crate::data) fn replay_equivalent(
    provenance: Option<i64>,
    kind: Kind,
    imported: &[u8],
    arriving: &[u8],
) -> Result<bool, Error> {
    let known = |bytes: &[u8], source| -> Result<projection::Comparison, Error> {
        let mut entity = PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
        strip_unknown(&mut entity)?;
        projection::comparison(
            &entity.encode(),
            kind,
            projection::Encoding { source, version: 1 },
        )
        .map_err(|_| Error::InvalidData)
    };
    Ok(
        known(imported, encoding(provenance)?.source)?
            == known(arriving, projection::Source::Core)?,
    )
}

fn strip_unknown(entity: &mut PhiEntity) -> Result<(), Error> {
    fn value(v: &mut Option<SettingValue>) {
        if let Some(v) = v {
            v.unknown.clear();
        }
    }
    entity.unknown.clear();
    match entity.kind.as_mut() {
        Some(EntityKind::Setting(s)) => {
            s.unknown.clear();
            for v in s.values.values_mut() {
                v.unknown.clear();
            }
        }
        Some(EntityKind::Space(s)) => {
            s.unknown.clear();
            for v in [
                &mut s.name,
                &mut s.icon_name,
                &mut s.color_hex,
                &mut s.rank,
                &mut s.profile_uuid,
                &mut s.theme_id,
                &mut s.overlay_opacity_light,
                &mut s.overlay_opacity_dark,
            ] {
                value(v);
            }
        }
        Some(EntityKind::Profile(p)) => {
            p.unknown.clear();
            value(&mut p.name);
        }
        _ => return Err(Error::InvalidData),
    }
    Ok(())
}

/// An imported server association that the account contradicts is given up for
/// the account's: the arriving live row has another server ID, or a version
/// before the imported one. The legacy client took both from every arrival
/// (`harvestTriple`), so it went on syncing. The core never lowers a version,
/// and would hold the row for good or refuse the page. Only the imported server
/// carrier goes; the reconciled baseline, the local claim and every pending
/// edit or deletion stay, and the arrival lands against them. A carrier that
/// the core wrote itself (provenance 3) is never touched.
pub(in crate::data) fn yield_to<'a>(
    db: &Connection,
    arriving: impl Iterator<Item = &'a updates::Entity>,
) -> Result<(), Error> {
    let mut q = db.prepare("SELECT kind,identity,server_id,server_version FROM entity_cursors WHERE server_provenance IN (1,2) AND server_payload IS NOT NULL")?;
    let mut imported = std::collections::BTreeMap::new();
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = phi_core::sync::prepared::EntityKey {
            kind: Kind::from_number(row.get(0)?).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        let (id, version): (Option<String>, i64) = (row.get(2)?, row.get(3)?);
        imported.insert(tag, (key, id, version));
    }
    if imported.is_empty() {
        return Ok(());
    }
    let mut newest = std::collections::BTreeMap::<&str, &updates::Entity>::new();
    for entity in arriving.filter(|e| !e.deleted) {
        let known = newest.entry(&entity.tag).or_insert(entity);
        if known.version < entity.version {
            *known = entity;
        }
    }
    for (tag, entity) in newest {
        if let Some((key, id, version)) = imported.get(tag)
            && (id.as_ref() != Some(&entity.id) || *version > entity.version)
        {
            db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL WHERE kind=? AND identity=?",params![entity.id,entity.version,key.kind as u8,key.identity])?;
        }
    }
    Ok(())
}
