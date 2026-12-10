//! Theme preference and its host-resolved color form one local transaction.
//! Choosing any theme also removes the Space's local linked palette, as native
//! `setTheme` does; that removal alone is local-only and has no wire effect.
//! A theme that the host sets by itself (`keep_palette`, ABI 1.66) keeps the
//! palette, so such a command changes only the theme and the colour.
use super::*;
use phi_core::{
    commands::{SetSpaceTheme, SpaceTheme},
    metadata_intent::Field,
};

pub(super) fn read(db: &Connection, local: &str) -> Result<Option<String>, Error> {
    let row: Option<(String, Option<Vec<u8>>)> = db
        .query_row(
            "SELECT text_value,raw_number FROM space_preferences WHERE space_id=? AND key='theme'",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((_, Some(_))) => Err(Error::UnsupportedState),
        Some((value, None)) => Ok(Some(value)),
        None => Ok(None),
    }
}
pub(super) struct Plan {
    local: String,
    theme: Option<Option<String>>,
    color: Option<String>,
    clear_palette: bool,
    fields: Option<space_content::Plan>,
}
pub(super) fn plan(
    db: &Connection,
    command: &SetSpaceTheme,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let local = command.id.as_str();
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT profile_id,color_hex FROM spaces WHERE local_id=?",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((profile, color)) = row else {
        return Ok(Err(Rejection::NotFound));
    };
    let profile = LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?;
    if local == "incognito-space"
        || local.starts_with("space.incognito")
        || !writable_owner(db, &profile, &SpaceRef::Space(command.id.clone()))?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let old = read(db, local)?;
    let (desired, color) = match &command.theme {
        SpaceTheme::FollowGlobal => (None, None),
        SpaceTheme::Pinned {
            theme,
            resolved_color_hex,
        } => {
            if theme.len() > wire::MAX_MESSAGE_BYTES
                || resolved_color_hex.len() > wire::MAX_MESSAGE_BYTES
            {
                return Ok(Err(Rejection::InvalidState));
            }
            (
                Some(theme.clone()),
                (!phi_core::text::content_equal(&color, resolved_color_hex))
                    .then(|| resolved_color_hex.clone()),
            )
        }
    };
    let theme_changed = match (&old, &desired) {
        (Some(a), Some(b)) => !phi_core::text::content_equal(a, b),
        (None, None) => false,
        _ => true,
    };
    // A theme that the host sets by itself (`keep_palette`) leaves the palette
    // as it is; the rows are still read so that a partial palette fails alike.
    let clear_palette = space_presentation::has_palette(db, local)? && !command.keep_palette;
    if !theme_changed && color.is_none() && !clear_palette {
        return Ok(Ok(None));
    }
    let mut edits = Vec::new();
    if theme_changed
        && local != "default-space"
        && (old.as_deref().unwrap_or("") != desired.as_deref().unwrap_or("")
            || space_content::reviewed_field_pending(db, local, Field::Theme)?)
    {
        edits.push((Field::Theme, desired.clone().unwrap_or_default()));
    }
    if let Some(color) = &color {
        edits.push((Field::Color, color.clone()));
    }
    let (fields, floor) = if edits.is_empty() {
        (None, None)
    } else {
        let (fields, floor) = match space_content::field_plan(db, local, edits)? {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        (Some(fields), Some(floor))
    };
    Ok(Ok(Some(Planned {
        mutation: Mutation::SetSpaceTheme(Box::new(Plan {
            local: local.into(),
            theme: theme_changed.then_some(desired),
            color,
            clear_palette,
            fields,
        })),
        overwritten: floor,
    })))
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    after_rows: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    if let Some(theme) = &plan.theme {
        db.execute(
            "DELETE FROM space_preferences WHERE space_id=? AND key='theme'",
            [&plan.local],
        )?;
        if let Some(theme) = theme {
            db.execute(
                "INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,'theme',?)",
                params![plan.local, theme],
            )?;
        }
    }
    if plan.clear_palette {
        for key in space_presentation::PALETTE_KEYS
            .into_iter()
            .chain([space_presentation::MAC_JSON])
        {
            db.execute(
                "DELETE FROM space_preferences WHERE space_id=? AND key=?",
                params![plan.local, key],
            )?;
        }
    }
    if let Some(color) = &plan.color {
        db.execute(
            "UPDATE spaces SET color_hex=?,updated_at=?,revision=? WHERE local_id=?",
            params![color, TimestampValue(date), revision, plan.local],
        )?;
    } else {
        db.execute(
            "UPDATE spaces SET revision=? WHERE local_id=?",
            params![revision, plan.local],
        )?;
    }
    after_rows()?;
    if let Some(fields) = &plan.fields {
        space_content::apply_intent(db, fields, stamp.ok_or(Error::InvalidData)?, revision)?;
    }
    Ok(())
}
