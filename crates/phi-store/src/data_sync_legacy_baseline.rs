//! Imported Mac baselines of the Settings, Space and Profile cursors (M6-4).
//!
//! An import of a legacy Mac store keeps the Mac's bare entity bytes inside
//! the core's `PhiEntity` envelope (`phi_core::legacy_sync::envelope`) and
//! records provenance 1 (Mac) for that carrier; every carrier that the core
//! writes itself is provenance 3. These cursors admit exactly those two
//! origins; a Windows (2) or unknown origin is refused at the mount, as before.
//! See `docs/sync-design.md`, "Imported Settings, Space and Profile baselines".
use super::*;
use phi_core::{
    projection::{self, Kind},
    wire::{EntityKind, PhiEntity, SettingValue},
};

/// Whether a carrier's recorded provenance is one these cursors admit: Mac
/// (1) or Core (3) with a carrier, none without one.
pub(in crate::data) fn admitted(carrier: bool, provenance: Option<i64>) -> bool {
    if carrier {
        matches!(provenance, Some(1 | 3))
    } else {
        provenance.is_none()
    }
}

/// The versioned comparison encoding of an admitted carrier's origin.
pub(in crate::data) fn encoding(provenance: Option<i64>) -> Result<projection::Encoding, Error> {
    let source = match provenance {
        Some(1) => projection::Source::Mac,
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
    Ok(known(imported, projection::Source::Mac)? == known(arriving, projection::Source::Core)?)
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
