//! Per-appearance raw opacity and its independent wire-milli intent.
use super::*;
use crate::values::RawNumberValue;
use phi_core::{
    bookmarks::editing::Patch,
    commands::EditSpaceOpacity,
    legacy_metadata::{opacity_milli, raw_opacity_milli},
    metadata_intent::Field,
    numeric::RawNumber,
    wire::Scalar,
};

fn key(field: Field) -> Result<&'static str, Error> {
    match field {
        Field::OpacityLight => Ok("opacity.light"),
        Field::OpacityDark => Ok("opacity.dark"),
        _ => Err(Error::InvalidData),
    }
}
pub(super) fn read(db: &Connection, local: &str, field: Field) -> Result<Option<RawNumber>, Error> {
    let row: Option<(Option<String>, Option<RawNumberValue>)> = db
        .query_row(
            "SELECT text_value,raw_number FROM space_preferences WHERE space_id=? AND key=?",
            params![local, key(field)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((None, Some(raw))) => Ok(Some(raw.0)),
        None => Ok(None),
        _ => Err(Error::UnsupportedState),
    }
}

pub(super) struct Plan {
    local: String,
    edits: Vec<(Field, Option<RawNumber>)>,
    fields: Option<space_content::Plan>,
}
pub(super) fn plan(
    db: &Connection,
    command: &EditSpaceOpacity,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let local = command.id.as_str();
    let profile: Option<String> = db
        .query_row(
            "SELECT profile_id FROM spaces WHERE local_id=?",
            [local],
            |r| r.get(0),
        )
        .optional()?;
    let Some(profile) = profile else {
        return Ok(Err(Rejection::NotFound));
    };
    let profile = LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?;
    if local == "incognito-space"
        || local.starts_with("space.incognito")
        || !writable_owner(db, &profile, &SpaceRef::Space(command.id.clone()))?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let mut edits = Vec::new();
    let mut fields = Vec::new();
    for (field, patch) in [
        (Field::OpacityLight, &command.light),
        (Field::OpacityDark, &command.dark),
    ] {
        let desired = match patch {
            Patch::Keep => continue,
            Patch::Clear => None,
            Patch::Set(v) => Some(v.get()),
        };
        let Ok(milli) = opacity_milli(desired) else {
            return Ok(Err(Rejection::InvalidState));
        };
        let old = read(db, local, field)?;
        let old_number = old.map(|n| match n {
            RawNumber::Integer(v) => v as f64,
            RawNumber::Binary64(b) => f64::from_bits(b),
            RawNumber::Binary32(b) => f32::from_bits(b) as f64,
        });
        // Preserve equal source representations, including negative zero and
        // integer/float32 encodings. NaN never compares equal to an explicit set.
        if old_number == desired {
            continue;
        }
        edits.push((field, desired.map(|v| RawNumber::Binary64(v.to_bits()))));
        if raw_opacity_milli(old).ok() != Some(milli)
            || space_content::reviewed_field_pending(db, local, field)?
        {
            fields.push((field, Scalar::Int(milli)));
        }
    }
    if edits.is_empty() {
        return Ok(Ok(None));
    }
    let (fields, floor) = if fields.is_empty() {
        (None, None)
    } else {
        let (plan, floor) = match space_content::scalar_plan(db, local, fields)? {
            Ok(plan) => plan,
            Err(e) => return Ok(Err(e)),
        };
        (Some(plan), Some(floor))
    };
    Ok(Ok(Some(Planned {
        mutation: Mutation::EditSpaceOpacity(Box::new(Plan {
            local: local.into(),
            edits,
            fields,
        })),
        overwritten: floor,
    })))
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    revision: i64,
    after_rows: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    for (field, raw) in &plan.edits {
        let key = key(*field)?;
        db.execute(
            "DELETE FROM space_preferences WHERE space_id=? AND key=?",
            params![plan.local, key],
        )?;
        if let Some(raw) = raw {
            db.execute(
                "INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?)",
                params![plan.local, key, RawNumberValue(*raw)],
            )?;
        }
    }
    db.execute(
        "UPDATE spaces SET revision=? WHERE local_id=?",
        params![revision, plan.local],
    )?;
    after_rows()?;
    if let Some(fields) = &plan.fields {
        space_content::apply_intent(db, fields, stamp.ok_or(Error::InvalidData)?, revision)?;
    }
    Ok(())
}
