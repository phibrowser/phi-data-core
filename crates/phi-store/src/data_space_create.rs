//! Local Space and its immediate protected root commit as one domain command.
use super::*;
use phi_core::{
    commands::CreateSpace,
    ids::{LocalTabId, generate_local_space_id, generate_local_tab_id},
    metadata_intent::{Field, Intents, Kind},
    wire::Scalar,
};

pub(super) struct Plan {
    pub id: LocalSpaceId,
    pub root: LocalTabId,
    command: CreateSpace,
    order: i64,
    display: i64,
    /// Insert-after renumber: visible rows whose order values change.
    positions: Positions,
}
fn intent(command: &CreateSpace, stamp: i64) -> Result<Intents, Error> {
    let mut intent = Intents::new(Kind::Space);
    for (field, value) in [
        (Field::Name, &command.name),
        (Field::Color, &command.color_hex),
        (Field::Icon, &command.icon_name),
    ] {
        intent
            .edit(field, Scalar::String(value.clone()), stamp, None)
            .map_err(|_| Error::InvalidData)?;
    }
    intent
        .edit(
            Field::LocalProfile,
            Scalar::String(command.profile.as_str().into()),
            stamp,
            None,
        )
        .map_err(|_| Error::InvalidData)?;
    intent
        .edit(Field::Theme, Scalar::String(String::new()), stamp, None)
        .map_err(|_| Error::InvalidData)?;
    for field in [Field::OpacityLight, Field::OpacityDark] {
        intent
            .edit(field, Scalar::Int(-1), stamp, None)
            .map_err(|_| Error::InvalidData)?;
    }
    Ok(intent)
}
/// Visible rows `(local_id, index)` whose order values change.
type Positions = Vec<(String, i64)>;
/// Native UI placement (Mac `createSpaceBody(afterSpaceId:)`): the visible strip
/// in `display_order, local_id` order is renumbered densely with the new Space
/// directly after the anchor. `None` appends, as Mac does when the anchor is
/// absent. Rust additionally appends, never rejects, when the anchor is hidden
/// or runtime Incognito, when any visible row is not writable (for example its
/// Profile is unavailable), or when publishing the planned strip would rewrite
/// a previously attributable rank. Hidden rows are never renumbered.
fn placement(
    db: &Connection,
    command: &CreateSpace,
    id: &LocalSpaceId,
) -> Result<Option<(i64, Positions)>, Error> {
    let Some(after) = &command.after else {
        return Ok(None);
    };
    let mut q = db.prepare(
        "SELECT local_id,profile_id,sort_order,display_order FROM spaces WHERE visibility=0 ORDER BY display_order,local_id",
    )?;
    let strip = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .filter(|r| {
            r.as_ref().map_or(true, |(local, ..)| {
                local != "incognito-space" && !local.starts_with("space.incognito")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Some(anchor) = strip.iter().position(|(local, ..)| local == after.as_str()) else {
        return Ok(None);
    };
    for (local, profile, ..) in &strip {
        let profile = LocalProfileId::new(profile.clone()).map_err(|_| Error::InvalidData)?;
        let space = LocalSpaceId::new(local.clone()).map_err(|_| Error::InvalidData)?;
        if !writable_owner(db, &profile, &SpaceRef::Space(space))? {
            return Ok(None);
        }
    }
    let mut planned: Vec<String> = strip.iter().map(|(local, ..)| local.clone()).collect();
    planned.insert(anchor + 1, id.as_str().to_owned());
    let new = super::sync::metadata::initial_spaces::CreateSpaceRow {
        id,
        name: &command.name,
        color_hex: &command.color_hex,
        icon_name: &command.icon_name,
    };
    if super::sync::metadata::initial_spaces::placement_rewrites_ranks(db, &planned, &new)? {
        return Ok(None);
    }
    let mut positions = Vec::new();
    for (index, (local, _, order, display)) in strip.iter().enumerate() {
        let index = if index <= anchor { index } else { index + 1 };
        let index = i64::try_from(index).map_err(|_| Error::Exhausted)?;
        if *order != index || *display != index {
            positions.push((local.clone(), index));
        }
    }
    let index = i64::try_from(anchor + 1).map_err(|_| Error::Exhausted)?;
    Ok(Some((index, positions)))
}
pub(super) fn plan(
    db: &Connection,
    request: &Request,
    command: &CreateSpace,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
        [command.profile.as_str()],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    if command.root_title.len() > wire::MAX_MESSAGE_BYTES || intent(command, i64::MAX).is_err() {
        return Ok(Err(Rejection::InvalidState));
    }
    let id = generate_local_space_id(request.store, request.operation, 0);
    let root = generate_local_tab_id(request.store, request.operation, 0);
    if db.query_row("SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=?1) OR EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?1) OR EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?2)",params![id.as_str(),root.as_str()],|r|r.get::<_,bool>(0))? {return Ok(Err(Rejection::InvalidState))}
    let (order, display, positions) = match placement(db, command, &id)? {
        Some((index, positions)) => (index, index, positions),
        None => {
            let (order, display): (i64, i64) = db.query_row(
                "SELECT coalesce(max(sort_order),-1),coalesce(max(display_order),-1) FROM spaces",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (Some(order), Some(display)) = (order.checked_add(1), display.checked_add(1))
            else {
                return Ok(Err(Rejection::InvalidState));
            };
            (order, display, Vec::new())
        }
    };
    Ok(Ok(Some(Planned {
        mutation: Mutation::CreateSpace(Box::new(Plan {
            id,
            root,
            command: command.clone(),
            order,
            display,
            positions,
        })),
        overwritten: Some(0),
    })))
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
    after_rows: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let c = &plan.command;
    for (id, index) in &plan.positions {
        db.execute(
            "UPDATE spaces SET sort_order=?,display_order=?,revision=? WHERE local_id=?",
            params![index, index, revision, id],
        )?;
    }
    db.execute("INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,?,?,?,?,?,?,?,?,0,?)",params![plan.id.as_str(),c.profile.as_str(),c.name,c.color_hex,c.icon_name,plan.order,plan.display,TimestampValue(date),TimestampValue(date),revision])?;
    // Roots are local presentation anchors, never independently published
    // bookmarks. No parent, rank, sync identity or edit stamp is fabricated.
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,content_stamp,location_stamp,revision) VALUES(?,2,3,?,?,0,?,?,0,'default',0,0,0,?,1,?,0,0,0,?)",params![plan.root.as_str(),c.root_title,phi_core::bookmarks::creation::FOLDER_URL,TimestampValue(date),TimestampValue(date),c.profile.as_str(),plan.id.as_str(),revision])?;
    db.execute("INSERT INTO bookmark_roots(profile_id,space_ref_kind,space_ref_id,root_id) VALUES(?,1,?,?)",params![c.profile.as_str(),plan.id.as_str(),plan.root.as_str()])?;
    after_rows()?;
    db.execute(
        "INSERT INTO space_local_state VALUES(?,?,NULL,?)",
        params![
            plan.id.as_str(),
            crate::values::MetadataIntentValue(intent(c, stamp)?),
            revision
        ],
    )?;
    Ok(())
}
