//! The typed conversions between bookmarks and Pins (M5, 2026-11-17). Each
//! plans its creation and its deletion with the planners of the single
//! commands (`CreatePins` with `DeleteBookmarks`, `CreateBookmark` with
//! `DeletePin`), and `Store::execute` writes both halves in one transaction
//! under one stamp and one receipt. Added beside the accepted commands.
use super::*;
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, ExtraPane, LocalAsset, MAX_EXTRA_PANES, SecondaryBookmark, UrlInput,
        },
        deletion::DeleteRequest,
        movement::{Owner as TreeOwner, Selection},
    },
    commands::EmptyTitle,
    ids::LocalTabId,
    pins::{
        self as core_pins,
        conversion::{BookmarksToPins, MAX_CONVERTED_BOOKMARKS, MAX_CONVERTED_PINS, PinToBookmark},
    },
    row_icons::RowIcons,
};

/// Both halves of a conversion, each the mutation of its single command.
pub(super) struct Plan {
    pub create: Mutation,
    pub delete: Mutation,
    /// The primary favicon of each converted bookmark and the Pin that takes
    /// it: (from, to). Copied before the bookmarks are deleted.
    pub assets: Vec<(LocalTabId, LocalTabId)>,
    /// The icon columns of the new rows that have an icon.
    pub icons: Vec<(LocalTabId, String)>,
    /// The IDs that the answer names, in order.
    pub created: Vec<LocalTabId>,
}

/// The new rows that have an icon, with their columns.
fn icon_columns(
    rows: impl IntoIterator<Item = (LocalTabId, RowIcons)>,
) -> Vec<(LocalTabId, String)> {
    rows.into_iter()
        .filter(|(_, icons)| *icons != RowIcons::default())
        .map(|(id, icons)| (id, icons.to_column()))
        .collect()
}

fn tree_owner(profile: String, kind: i64, space: Option<String>) -> Result<TreeOwner, Error> {
    Ok(TreeOwner {
        profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
        space: match (kind, space) {
            (0, None) => SpaceRef::Default,
            (1, Some(id)) => {
                SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?)
            }
            _ => return Err(Error::InvalidData),
        },
    })
}

/// Bookmarks to Pins: the Pins as `CreatePins` creates them for these
/// bookmarks, then the bookmarks deleted as `DeleteBookmarks` deletes them.
pub(super) fn plan_to_pins(
    db: &Connection,
    request: &Request,
    command: &BookmarksToPins,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let count = command.bookmarks.len();
    let mut seen = std::collections::BTreeSet::new();
    // Both bounds follow from the request alone (ABI 1.35: at most 2,000
    // new Pins, the coordinator's decision).
    if count == 0
        || count > MAX_CONVERTED_BOOKMARKS
        || command.pin_count() > MAX_CONVERTED_PINS
        || !command.bookmarks.iter().all(|b| seen.insert(&b.id))
    {
        return Ok(Err(Rejection::InvalidState));
    }
    let mut entries = Vec::with_capacity(command.pin_count());
    let mut primaries = Vec::with_capacity(count);
    let mut icons = Vec::with_capacity(command.pin_count());
    for bookmark in &command.bookmarks {
        type Source = (
            i64,
            Option<String>,
            Option<i64>,
            Option<String>,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        );
        let row: Option<Source> = db
            .query_row(
                "SELECT row_kind,profile_id,space_ref_kind,space_id,title,url,secondary_url,secondary_title,layout,icon FROM tab_rows WHERE local_id=?",
                [bookmark.id.as_str()],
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
            profile,
            space_kind,
            space,
            title,
            url,
            second_url,
            second_title,
            layout,
            icon,
        )) = row
        else {
            return Ok(Err(Rejection::NotFound));
        };
        // A folder or a Pin is no bookmark, as the legacy conversion holds.
        if kind != 1 {
            return Ok(Err(Rejection::InvalidState));
        }
        let (Some(profile), Some(space_kind)) = (profile, space_kind) else {
            return Err(Error::InvalidData);
        };
        if tree_owner(profile, space_kind, space)? != command.source {
            return Ok(Err(Rejection::WrongOwner));
        }
        // The stated panes fix the planned IDs: a bookmark whose second pane
        // or panes 3 and 4 (wider splits) are not as stated is refused.
        let extra = creation::read_extra_panes(db, bookmark.id.as_str())?;
        if second_url.is_some() != bookmark.split
            || extra.len() != usize::from(bookmark.extra_panes)
        {
            return Ok(Err(Rejection::InvalidState));
        }
        let primary = entries.len();
        primaries.push((bookmark.id.clone(), primary));
        // Each page's icon goes to its Pin, the split's to every member.
        let RowIcons { panes, split, .. } = RowIcons::from_column(&icon);
        let split = split.filter(|_| bookmark.split);
        let pages = 1 + usize::from(bookmark.split) + extra.len();
        icons.extend(panes.into_iter().take(pages).map(|own| RowIcons {
            panes: [own, None, None, None],
            split: split.clone(),
            ..RowIcons::default()
        }));
        match second_url {
            None => entries.push(core_pins::NewPin {
                title,
                url: UrlInput::Serialized(url),
                partner: None,
                layout: None,
                panes: Vec::new(),
            }),
            Some(second_url) if extra.is_empty() => {
                // The second pane's title, or the bookmark's.
                let second_title = second_title.unwrap_or_else(|| title.clone());
                entries.push(core_pins::NewPin {
                    title,
                    url: UrlInput::Serialized(url),
                    partner: Some(primary + 1),
                    layout: layout.clone(),
                    panes: Vec::new(),
                });
                entries.push(core_pins::NewPin {
                    title: second_title,
                    url: UrlInput::Serialized(second_url),
                    partner: Some(primary),
                    layout,
                    panes: Vec::new(),
                });
            }
            Some(second_url) => {
                // A split of three or four panes (wider splits): the panes in
                // order, each a member as `CreatePins` creates a unit, each
                // titled by its pane or else by the bookmark, every member
                // with the bookmark's layout.
                let mut panes = vec![
                    (title.clone(), url),
                    (second_title.unwrap_or_else(|| title.clone()), second_url),
                ];
                panes.extend(
                    extra
                        .into_iter()
                        .map(|pane| (pane.title.unwrap_or_else(|| title.clone()), pane.url)),
                );
                let members: Vec<usize> = (primary..primary + panes.len()).collect();
                for (title, url) in panes {
                    entries.push(core_pins::NewPin {
                        title,
                        url: UrlInput::Serialized(url),
                        partner: None,
                        layout: layout.clone(),
                        panes: members.clone(),
                    });
                }
            }
        }
    }
    let create = core_pins::Create {
        owner: command.target.clone(),
        scope_generation: command.scope_generation,
        entries,
        index: command.index,
    };
    let created = match pins::plan_create(db, request, &create)? {
        Ok(Some(created)) => created,
        Ok(None) => return Err(Error::InvalidData),
        Err(reason) => return Ok(Err(reason)),
    };
    let Mutation::CreatePins(pins_plan) = &created.mutation else {
        return Err(Error::InvalidData);
    };
    let ids: Vec<LocalTabId> = pins_plan.created.iter().map(|p| p.id.clone()).collect();
    let assets = primaries
        .into_iter()
        .map(|(bookmark, index)| (bookmark, ids[index].clone()))
        .collect();
    let snapshot = movement::snapshot(db)?;
    let selection = Selection::new(command.bookmarks.iter().map(|b| b.id.clone()).collect())
        .map_err(|_| Error::InvalidData)?;
    let deletion = match phi_core::bookmarks::deletion::plan_delete(
        &snapshot.rows,
        &snapshot.roots,
        &DeleteRequest {
            selection,
            owner: command.source.clone(),
        },
    ) {
        Ok(deletion) => deletion,
        Err(reason) => return Ok(Err(reason)),
    };
    let overwritten = created.overwritten.max(Some(snapshot.max_stamp));
    Ok(Ok(Some(Planned {
        mutation: Mutation::Conversion(Box::new(Plan {
            create: created.mutation,
            delete: Mutation::Delete(deletion),
            assets,
            icons: icon_columns(ids.iter().cloned().zip(icons)),
            created: ids,
        })),
        overwritten,
    })))
}

/// A Pin unit to a bookmark: the unit deleted as `DeletePin` deletes it, and
/// one bookmark as `CreateBookmark` creates it from the unit's panes.
pub(super) fn plan_to_bookmark(
    db: &Connection,
    request: &Request,
    command: &PinToBookmark,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let deleted = match pins::plan_delete(
        db,
        &core_pins::Delete {
            id: command.pin.clone(),
            owner: command.owner.clone(),
            scope_generation: command.scope_generation,
            only_this_pane: false,
        },
    )? {
        Ok(Some(deleted)) => deleted,
        Ok(None) => return Err(Error::InvalidData),
        Err(reason) => return Ok(Err(reason)),
    };
    let Mutation::DeletePin(unit) = &deleted.mutation else {
        return Err(Error::InvalidData);
    };
    // `DeletePin` plans the unit by index, then by ID: the legacy order of
    // its panes, also for a split of three or four panes (wider splits),
    // whose Pins beyond the second become panes 3 and 4 in that order.
    if unit.removed.len() > 2 + MAX_EXTRA_PANES {
        return Err(Error::InvalidData);
    }
    let mut panes = Vec::with_capacity(unit.removed.len());
    let mut icons = RowIcons::default();
    for (pane, id) in unit.removed.iter().enumerate() {
        let (title, url, layout, icon): (String, String, Option<String>, String) = db.query_row(
            "SELECT title,url,layout,icon FROM tab_rows WHERE local_id=? AND row_kind=3",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let RowIcons {
            panes: [own, ..],
            split,
            ..
        } = RowIcons::from_column(&icon);
        icons.panes[pane] = own;
        if unit.removed.len() > 1 {
            icons.split = icons.split.or(split);
        }
        panes.push((id.clone(), title, url, layout));
    }
    let (primary_id, title, url, layout) = panes[0].clone();
    let second = panes.get(1).cloned();
    // A Pin's empty title is no pane title: stored as none.
    let extra_panes = panes
        .iter()
        .skip(2)
        .map(|(_, title, url, _)| ExtraPane {
            url: UrlInput::Serialized(url.clone()),
            title: Some(title.clone()),
        })
        .collect();
    let favicon = db
        .query_row(
            "SELECT format,bytes,width,height FROM tab_assets WHERE tab_id=? AND pane=0",
            [primary_id.as_str()],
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
        .transpose()?;
    let bookmark = CreateBookmark {
        url: UrlInput::Serialized(url),
        title: Some(title),
        empty_title: EmptyTitle::UseUrl,
        secondary: second.map(|(_, title, url, second_layout)| SecondaryBookmark {
            url: UrlInput::Serialized(url),
            title: Some(title),
            layout: layout.or(second_layout),
        }),
        extra_panes,
        assets: [favicon, None],
        destination: command.destination.clone(),
        index: command.index,
    };
    let snapshot = movement::snapshot(db)?;
    let id = phi_core::ids::generate_local_tab_id(request.store, request.operation, 0);
    let plan = match phi_core::bookmarks::creation::plan_bookmark(
        &snapshot.rows,
        &snapshot.roots,
        &bookmark,
        id.clone(),
    ) {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let overwritten = deleted.overwritten.max(Some(snapshot.max_stamp));
    Ok(Ok(Some(Planned {
        mutation: Mutation::Conversion(Box::new(Plan {
            create: Mutation::CreateBookmark(Box::new(plan)),
            delete: deleted.mutation,
            assets: Vec::new(),
            icons: icon_columns([(id.clone(), icons)]),
            created: vec![id],
        })),
        overwritten,
    })))
}

/// Writes the icons of the new rows.
pub(super) fn write_icons(db: &Connection, icons: &[(LocalTabId, String)]) -> Result<(), Error> {
    for (id, column) in icons {
        db.execute(
            "UPDATE tab_rows SET icon=? WHERE local_id=?",
            params![column, id.as_str()],
        )?;
    }
    Ok(())
}

/// Copies the primary favicon of each converted bookmark to its Pin, before
/// the bookmarks and their assets are deleted.
pub(super) fn copy_assets(
    db: &Connection,
    assets: &[(LocalTabId, LocalTabId)],
) -> Result<(), Error> {
    for (from, to) in assets {
        db.execute(
            "INSERT INTO tab_assets(tab_id,pane,format,bytes,width,height) SELECT ?,0,format,bytes,width,height FROM tab_assets WHERE tab_id=? AND pane=0",
            params![to.as_str(), from.as_str()],
        )?;
    }
    Ok(())
}
