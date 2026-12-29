//! The copy of bookmark rows (`CloneBookmarks`, M5, 2026-11-17). The Store
//! reads the listed rows' members and lets `plan_clone` place each copy with
//! the planners of `CreateFolder` and `CreateBookmark`; `Store::execute`
//! writes the copies with the writers of those commands, then the
//! device-local members that the legacy copy carries. Added beside the
//! accepted commands.
use super::*;
use phi_core::{
    bookmarks::{
        cloning::{CloneBookmarks, CloneStep, ClonedMembers, MAX_CLONED_ROWS, plan_clone},
        creation::{ExtraPane, FolderBookmark, LocalAsset, SecondaryBookmark, UrlInput},
    },
    commands::EmptyTitle,
};

/// The members of a copy that no single creation command sets: the override
/// title, `source` and icon of every row, and a bookmark's last seen.
pub(super) struct Local {
    pub id: phi_core::ids::LocalTabId,
    pub override_title: Option<String>,
    pub source: i64,
    pub icon: String,
    pub last_seen: Option<TimestampValue>,
}

pub(super) struct Plan {
    pub steps: Vec<CloneStep>,
    pub locals: Vec<Local>,
}

/// One image of a row.
pub(super) fn asset(db: &Connection, id: &str, pane: i64) -> Result<Option<LocalAsset>, Error> {
    db.query_row(
        "SELECT format,bytes,width,height FROM tab_assets WHERE tab_id=? AND pane=?",
        params![id, pane],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        },
    )
    .optional()?
    .map(
        |(format, bytes, width, height)| match (format, width, height) {
            (0, None, None) => Ok(LocalAsset::Encoded(bytes)),
            (1, Some(width), Some(height)) => Ok(LocalAsset::Bgra {
                bytes,
                width: u32::try_from(width).map_err(|_| Error::InvalidData)?,
                height: u32::try_from(height).map_err(|_| Error::InvalidData)?,
            }),
            _ => Err(Error::InvalidData),
        },
    )
    .transpose()
}

pub(super) fn plan(
    db: &Connection,
    request: &Request,
    command: &CloneBookmarks,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if command.rows.is_empty() || command.rows.len() > MAX_CLONED_ROWS {
        return Ok(Err(Rejection::InvalidState));
    }
    let mut members = Vec::with_capacity(command.rows.len());
    let mut locals = Vec::with_capacity(command.rows.len());
    for row in &command.rows {
        type Source = (
            i64,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
            String,
            Option<TimestampValue>,
        );
        let found: Option<Source> = db
            .query_row(
                "SELECT row_kind,title,url,secondary_url,secondary_title,layout,override_title,source,icon,last_seen FROM tab_rows WHERE local_id=?",
                [row.id.as_str()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            kind,
            title,
            url,
            second_url,
            second_title,
            layout,
            override_title,
            source,
            icon,
            last_seen,
        )) = found
        else {
            return Ok(Err(Rejection::NotFound));
        };
        // A Pin is no bookmark row.
        if !matches!(kind, 1 | 2) {
            return Ok(Err(Rejection::InvalidState));
        }
        let folder = kind == 2;
        members.push(if folder {
            ClonedMembers::Folder { title }
        } else {
            ClonedMembers::Bookmark(Box::new(FolderBookmark {
                url: UrlInput::Serialized(url),
                title: Some(title),
                empty_title: EmptyTitle::UseUrl,
                secondary: second_url.map(|url| SecondaryBookmark {
                    url: UrlInput::Serialized(url),
                    title: second_title,
                    layout,
                }),
                // Panes 3 and 4 are copied as `CreateBookmark` takes them
                // (wider splits): a stored URL that the creation check
                // refuses refuses the copy, as for the second pane.
                extra_panes: creation::read_extra_panes(db, row.id.as_str())?
                    .into_iter()
                    .map(|pane| ExtraPane {
                        url: UrlInput::Serialized(pane.url),
                        title: pane.title,
                    })
                    .collect(),
                assets: [
                    asset(db, row.id.as_str(), 0)?,
                    asset(db, row.id.as_str(), 1)?,
                ],
            }))
        });
        locals.push((
            override_title,
            source,
            icon,
            if folder { None } else { last_seen },
        ));
    }
    // All tab families reserve physical IDs, as `CreatePins` checks them.
    let mut ids = Vec::with_capacity(command.rows.len());
    for ordinal in 0..command.rows.len() as u64 {
        let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, ordinal);
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(Err(Rejection::InvalidState));
        }
        ids.push(id);
    }
    let snapshot = movement::snapshot(db)?;
    let steps = match plan_clone(&snapshot.rows, &snapshot.roots, command, &members, &ids) {
        Ok(steps) => steps,
        Err(reason) => return Ok(Err(reason)),
    };
    let locals = ids
        .into_iter()
        .zip(locals)
        .map(|(id, (override_title, source, icon, last_seen))| Local {
            id,
            override_title,
            source,
            icon,
            last_seen,
        })
        .collect();
    Ok(Ok(Some(Planned {
        mutation: Mutation::Clone(Box::new(Plan { steps, locals })),
        overwritten: Some(snapshot.max_stamp),
    })))
}

/// Writes the device-local and source members of the copies.
pub(super) fn apply_locals(db: &Connection, locals: &[Local]) -> Result<(), Error> {
    for local in locals {
        db.execute(
            "UPDATE tab_rows SET override_title=?,source=?,icon=?,last_seen=? WHERE local_id=?",
            params![
                local.override_title,
                local.source,
                local.icon,
                local.last_seen,
                local.id.as_str()
            ],
        )?;
    }
    Ok(())
}
