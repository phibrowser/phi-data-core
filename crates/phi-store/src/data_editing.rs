use super::*;
use phi_core::bookmarks::{
    creation::LocalAsset,
    editing::{self, Content, EditBookmark, EditPlan, Target},
    movement::Owner,
};

pub(super) fn plan(
    db: &Connection,
    command: &EditBookmark,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let Some(row) = read_bookmark(db, command.id.as_str())? else {
        return Ok(Err(Rejection::NotFound));
    };
    let owner = Owner {
        profile: row.profile,
        space: row.space,
    };
    type Extra = (i64, Option<String>, Option<String>, Option<String>, String);
    let (kind, secondary_url, secondary_title, layout, icon): Extra = db.query_row(
        "SELECT row_kind,secondary_url,secondary_title,layout,icon FROM tab_rows WHERE local_id=?",
        [command.id.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    let mut assets = [None, None];
    let mut query =
        db.prepare("SELECT pane,format,bytes,width,height FROM tab_assets WHERE tab_id=?")?;
    let mut rows = query.query([command.id.as_str()])?;
    while let Some(asset) = rows.next()? {
        let pane = usize::try_from(asset.get::<_, i64>(0)?).map_err(|_| Error::InvalidData)?;
        let bytes: Vec<u8> = asset.get(2)?;
        let value = match asset.get::<_, i64>(1)? {
            0 => LocalAsset::Encoded(bytes),
            1 => LocalAsset::Bgra {
                bytes,
                width: u32::try_from(asset.get::<_, i64>(3)?)
                    .map_err(|_| Error::UnsupportedState)?,
                height: u32::try_from(asset.get::<_, i64>(4)?)
                    .map_err(|_| Error::UnsupportedState)?,
            },
            _ => return Err(Error::UnsupportedState),
        };
        *assets.get_mut(pane).ok_or(Error::InvalidData)? = Some(value);
    }
    let content = Content {
        title: row.title,
        url: row.url,
        secondary_url,
        secondary_title,
        layout,
        icon,
        assets,
        extra_panes: creation::read_extra_panes(db, command.id.as_str())?,
    };
    Ok(editing::plan_edit(
        command,
        Target {
            owner: &owner,
            folder: kind == 2,
            protected_root: row.root,
            content: &content,
        },
    )
    .map(|plan| {
        plan.map(|plan| Planned {
            overwritten: plan.sync_changes.any().then_some(row.content_stamp),
            mutation: Mutation::EditBookmark {
                id: command.id.as_str().into(),
                plan: Box::new(plan),
                sync_uuid: row.sync_uuid,
            },
        })
    }))
}

pub(super) fn apply(
    db: &Connection,
    id: &str,
    plan: &EditPlan,
    stamp: Option<i64>,
    date: LocalTimestamp,
    revision: i64,
    mut after_asset: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if plan.sync_changes.any() != stamp.is_some() {
        return Err(Error::InvalidData);
    }
    let c = &plan.content;
    // Panes 3 and 4 (schema 11, wider splits) as the plan has them: cleared
    // with the second pane, replaced by a set. One statement, because the
    // table's CHECKs hold them to a second pane. Since slice 6 (the wire of
    // Mac 461fd42d) they and the layout are synced: a change of either takes
    // the stamp; only content (not the layout alone) moves the edit date.
    let (pane3, pane4) = (c.extra_panes.first(), c.extra_panes.get(1));
    if c.extra_panes.len() > 2 {
        return Err(Error::InvalidData);
    }
    let content = plan.sync_changes.content();
    db.execute("UPDATE tab_rows SET title=?,url=?,secondary_url=?,secondary_title=?,layout=?,icon=?,updated_at=?,revision=?,content_stamp=CASE WHEN ? THEN ? ELSE content_stamp END,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END,pane3_url=?,pane3_title=?,pane4_url=?,pane4_title=? WHERE local_id=?",params![c.title,c.url,c.secondary_url,c.secondary_title,c.layout,c.icon,TimestampValue(date),revision,stamp.is_some(),stamp,content,TimestampValue(date),pane3.map(|p|p.url.as_str()),pane3.and_then(|p|p.title.as_deref()),pane4.map(|p|p.url.as_str()),pane4.and_then(|p|p.title.as_deref()),id])?;
    for (pane, changed) in plan.assets_changed.iter().enumerate() {
        if *changed {
            creation::replace_asset(db, id, pane, c.assets[pane].as_ref())?;
            after_asset(pane)?;
        }
    }
    Ok(())
}

pub(super) fn intent(
    db: &Connection,
    identity: &[u8],
    id: &str,
    plan: &EditPlan,
    stamp: i64,
) -> Result<(), Error> {
    update_bookmark_intent(db, identity, id, |bookmark| {
        let changes = plan.sync_changes;
        let c = &plan.content;
        for (changed, field, value) in [
            (changes.title, &mut bookmark.title, c.title.as_str()),
            (changes.url, &mut bookmark.url, c.url.as_str()),
            (
                changes.secondary_url,
                &mut bookmark.secondary_url,
                c.secondary_url.as_deref().unwrap_or(""),
            ),
            (
                changes.secondary_title,
                &mut bookmark.secondary_title,
                c.secondary_title.as_deref().unwrap_or(""),
            ),
        ] {
            if changed {
                let field = field.get_or_insert_default();
                field.value = Some(wire::Scalar::String(value.into()));
                field.updated_at_ms = stamp;
            }
        }
        // The split fields (slice 6, Mac 461fd42d): absent until first used,
        // `""` once cleared; only with a second pane.
        let second = c.secondary_url.is_some();
        let panes: Vec<_> = c
            .extra_panes
            .iter()
            .filter(|_| second)
            .map(|p| phi_core::split_wire::ExtraPane {
                url: p.url.clone(),
                title: p.title.clone(),
            })
            .collect();
        for (changed, field, value) in [
            (
                changes.extra_panes,
                &mut bookmark.split_extra_panes,
                phi_core::split_wire::encode_extra_panes(&panes),
            ),
            (
                changes.layout,
                &mut bookmark.split_layout,
                if second {
                    phi_core::split_wire::wire_layout(c.layout.as_deref()).to_owned()
                } else {
                    String::new()
                },
            ),
        ] {
            if changed && (field.is_some() || !value.is_empty()) {
                let field = field.get_or_insert_default();
                field.value = Some(wire::Scalar::String(value));
                field.updated_at_ms = stamp;
            }
        }
    })
}
