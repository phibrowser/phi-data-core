//! Apply one final physical forest and accepted payloads in the caller's page TX.
use super::*;
use crate::values::RankValue;
use phi_core::rank::StoredRank;

pub(super) fn local_id(
    db: &Connection,
    domain: &str,
    parts: &[&[u8]],
) -> Result<LocalTabId, Error> {
    let name = derived(db, domain, parts)?;
    if taken(db, &name)?.is_some() {
        return Err(Error::RecoveryRequired);
    }
    LocalTabId::new(name).map_err(|_| Error::InvalidData)
}
fn derived(db: &Connection, domain: &str, parts: &[&[u8]]) -> Result<String, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    hash.update([0]);
    hash.update(store);
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    Ok(format!(
        "{domain}-{}",
        hash.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
/// Whether a row holds `name`, and if one does, whether it is unsigned.
fn taken(db: &Connection, name: &str) -> Result<Option<bool>, Error> {
    db.query_row(
        "SELECT sync_uuid IS NULL FROM tab_rows WHERE local_id=?",
        [name],
        |r| r.get::<_, bool>(0),
    )
    .optional()
    .map_err(Into::into)
}
/// The local ID of the row that the landing creates for a Bookmark identity
/// that no row of the store claims: the ID derived from the identity, as
/// before. A cleanup of the sync setup (the removal of this device, the
/// reset, the reconfiguration) takes every identity and keeps the rows, so a
/// row that an earlier enrollment landed can hold that ID without its
/// identity. When the account's Bookmark arrives again after a new pairing,
/// it gets the first free ID derived from the identity and an ordinal
/// (finding V5 of the first real-device run, 2026-11-24). The kept row stays
/// an ordinary unsigned row and is matched to nothing. A row that holds the
/// ID with an identity still refuses the page, as before.
pub(super) fn landed_bookmark_id(db: &Connection, identity: &[u8]) -> Result<LocalTabId, Error> {
    const DOMAIN: &str = "phi-bookmark-sync-v1";
    let mut name = derived(db, DOMAIN, &[identity])?;
    let rows: i64 = db.query_row("SELECT count(*) FROM tab_rows", [], |r| r.get(0))?;
    let mut ordinal = 0i64;
    while let Some(unsigned) = taken(db, &name)? {
        // Each taken name is another row, so a free one comes within the
        // count of the rows.
        if !unsigned || ordinal >= rows {
            return Err(Error::RecoveryRequired);
        }
        ordinal += 1;
        name = derived(db, DOMAIN, &[identity, &ordinal.to_be_bytes()])?;
    }
    LocalTabId::new(name).map_err(|_| Error::InvalidData)
}
pub(super) fn roots(
    db: &Connection,
    input: &mut materialization::Input,
    owners: &state::Owners,
) -> Result<Vec<movement::TreeRoot>, Error> {
    let mut added = Vec::new();
    let mut existing: BTreeSet<_> = input.roots.iter().map(|r| r.owner.clone()).collect();
    for step in &input.steps {
        let (raw, parent) = match &step.action {
            landing::Action::Create {
                payload, parent, ..
            }
            | landing::Action::Move {
                payload, parent, ..
            }
            | landing::Action::Claim {
                payload, parent, ..
            } => (payload, parent.as_deref()),
            landing::Action::Update { payload } => (payload, None),
            _ => continue,
        };
        let b = decoded(raw, &step.identity)?;
        if !parent
            .unwrap_or_else(|| value(&b.parent_uuid).str())
            .is_empty()
        {
            continue;
        }
        let Ok(global) = SpaceUuid::new(value(&b.space_uuid).str().into()) else {
            continue;
        };
        if !owners.landing.get(&global).is_some_and(|o| o.eligible) {
            continue;
        }
        let owner = owners.physical.get(&global).ok_or(Error::InvalidData)?;
        if !existing.insert(owner.clone()) {
            continue;
        }
        let space = state::space_id(&owner.space)?;
        let id = local_id(
            db,
            "phi-bookmark-root-v1",
            &[owner.profile.as_str().as_bytes(), space.as_str().as_bytes()],
        )?;
        let root = movement::TreeRoot {
            id: id.clone(),
            owner: owner.clone(),
        };
        // The landing of a Space makes the root of a Space that it lands
        // (`space_root`, finding 2 of the replica witnesses), so for such a
        // Space the root is found above and none is added here.
        input.rows.push(materialization::Row {
            identity: None,
            tree: movement::TreeRow {
                id,
                parent: None,
                folder: true,
                owner: owner.clone(),
                index: 0,
                rank: None,
            },
        });
        input.roots.push(root.clone());
        added.push(root);
    }
    Ok(added)
}
fn columns(owner: &movement::Owner) -> (i64, Option<&str>) {
    match &owner.space {
        SpaceRef::Default => (0, None),
        SpaceRef::Space(id) => (1, Some(id.as_str())),
    }
}
/// The row of a root that sync lands: a folder without a parent, rank, sync
/// identity or title, at the time zero, and its `bookmark_roots` row. The
/// bookmark landing and the landing of a Space write a root through this one
/// function, so the two paths give the same shape.
fn insert_root(
    db: &Connection,
    id: &LocalTabId,
    owner: &movement::Owner,
    index: i64,
    revision: i64,
) -> Result<(), Error> {
    let (kind, space) = columns(owner);
    let created = TimestampValue(LocalTimestamp::from_unix_milliseconds(0));
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,parent_id,sync_uuid,revision) VALUES(?,2,3,'',?,?,?,?,0,'default',0,0,0,?,?,?,0,NULL,NULL,?)",params![id.as_str(),phi_core::bookmarks::creation::FOLDER_URL,index,created,created,owner.profile.as_str(),kind,space,revision])?;
    db.execute("INSERT INTO bookmark_roots(profile_id,space_ref_kind,space_ref_id,root_id) VALUES(?,?,?,?)",params![owner.profile.as_str(),kind,space.unwrap_or(""),id.as_str()])?;
    Ok(())
}
/// The bookmark root of a Space that the landing of Spaces landed, in the
/// same transaction (finding 2 of the replica witnesses, fixed 2026-11-23):
/// a Space that arrives without bookmarks has its root at once, with the ID
/// that the bookmark landing derives for it (`roots`), so whichever comes
/// first the store holds one root. A Space that has a root keeps it.
/// Returns whether a root was made.
pub(in crate::data::sync) fn space_root(
    db: &Connection,
    profile: &LocalProfileId,
    space: &LocalSpaceId,
    revision: i64,
) -> Result<bool, Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=?)",
        [space.as_str()],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let id = local_id(
        db,
        "phi-bookmark-root-v1",
        &[profile.as_str().as_bytes(), space.as_str().as_bytes()],
    )?;
    let owner = movement::Owner {
        profile: profile.clone(),
        space: SpaceRef::Space(space.clone()),
    };
    insert_root(db, &id, &owner, 0, revision)?;
    Ok(true)
}
pub(super) fn apply(
    db: &Connection,
    initial: &[materialization::Row],
    plan: &materialization::Plan,
    roots: &[movement::TreeRoot],
    payloads: &BTreeMap<BookmarkUuid, Vec<u8>>,
    revision: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let before: BTreeMap<_, _> = initial.iter().map(|r| (&r.tree.id, r)).collect();
    let roots: BTreeMap<_, _> = roots.iter().map(|r| (&r.id, r)).collect();
    for row in &plan.rows {
        let tree = &row.tree;
        let (kind, space) = columns(&tree.owner);
        if before.contains_key(&tree.id) {
            continue;
        }
        if roots.contains_key(&tree.id) {
            insert_root(db, &tree.id, &tree.owner, tree.index, revision)?;
            after()?;
            continue;
        }
        let identity = row.identity.as_ref().ok_or(Error::InvalidData)?;
        let b = decoded(payloads.get(identity).ok_or(Error::InvalidData)?, identity)?;
        let created = TimestampValue(LocalTimestamp::from_unix_milliseconds(b.created_at_ms));
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,parent_id,sync_uuid,revision) VALUES(?,?,?,?,?,?,?,?,?,'default',0,0,0,?,?,?,0,?,?,?)",params![tree.id.as_str(),if tree.folder {2} else {1},if tree.folder {3} else {2},value(&b.title).str(),value(&b.url).str(),tree.index,created,created,b.source,tree.owner.profile.as_str(),kind,space,tree.parent.as_ref().map(LocalTabId::as_str),identity.as_bytes(),revision])?;
        after()?;
    }
    // Parent FKs are deferred. Apply the complete final forest, rather than
    // replaying UI move commands through transient cycles and half-retagged rows.
    for row in &plan.rows {
        if before.get(&row.tree.id).is_none_or(|old| *old == row) {
            continue;
        }
        let tree = &row.tree;
        let (kind, space) = columns(&tree.owner);
        db.execute("UPDATE tab_rows SET parent_id=?,profile_id=?,space_ref_kind=?,space_id=?,local_index=?,sync_uuid=?,revision=? WHERE local_id=?",params![tree.parent.as_ref().map(LocalTabId::as_str),tree.owner.profile.as_str(),kind,space,tree.index,row.identity.as_ref().map(BookmarkUuid::as_bytes),revision,tree.id.as_str()])?;
        after()?;
    }
    // Only confirmed remote identities are removed. The final forest has already
    // moved every surviving descendant, including unsigned local-only rows.
    for row in initial.iter().filter(|r| {
        r.identity
            .as_ref()
            .is_some_and(|id| plan.deleted.contains(id))
    }) {
        let local = row.tree.id.as_str();
        db.execute("DELETE FROM tab_assets WHERE tab_id=?", [local])?;
        db.execute("UPDATE tab_rows SET split_partner=NULL,revision=? WHERE split_partner=? AND row_kind<>3", params![revision,local])?;
        db.execute("DELETE FROM tab_rows WHERE local_id=?", [local])?;
        after()?;
    }
    for row in &plan.rows {
        let Some(id) = &row.identity else {
            continue;
        };
        if !plan.applied.contains(id) {
            continue;
        }
        let b = decoded(payloads.get(id).ok_or(Error::InvalidData)?, id)?;
        payload(db, row.tree.id.as_str(), &b, revision)?;
        after()?;
    }
    Ok(())
}
pub(super) fn payload(
    db: &Connection,
    local: &str,
    b: &BookmarkEntity,
    revision: i64,
) -> Result<(), Error> {
    type Current = (
        String,
        String,
        Option<String>,
        Option<String>,
        [(Option<String>, Option<String>); 2],
    );
    let (title, url, secondary_url, secondary_title, panes): Current = db.query_row(
        "SELECT title,url,secondary_url,secondary_title,pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=?",
        [local],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                [(r.get(4)?, r.get(5)?), (r.get(6)?, r.get(7)?)],
            ))
        },
    )?;
    // Slice 6: a landed change of panes 3 and 4 is a content change, as the
    // Mac's landing moves its content edit date for it.
    let current_panes: Vec<phi_core::split_wire::ExtraPane> = panes
        .iter()
        .filter_map(|(url, title)| {
            url.clone().map(|url| phi_core::split_wire::ExtraPane {
                url,
                title: title.clone(),
            })
        })
        .collect();
    let landed_panes = phi_core::split_wire::extra_panes(&b.split_extra_panes);
    let panes_changed = !b.is_folder
        && !value(&b.secondary_url).str().is_empty()
        && b.split_extra_panes.is_some()
        && landed_panes.iter().take(2).cloned().collect::<Vec<_>>() != current_panes;
    let changed = title != value(&b.title).str()
        || url != value(&b.url).str()
        || secondary_url.as_deref().unwrap_or("") != value(&b.secondary_url).str()
        || secondary_title.as_deref().unwrap_or("") != value(&b.secondary_title).str()
        || panes_changed;
    let content_stamp = merge::bookmark_content_stamp(b);
    let content_date = (content_stamp != 0)
        .then(|| TimestampValue(LocalTimestamp::from_unix_milliseconds(content_stamp)));
    let rank = RankValue(StoredRank::from_wire(
        b.rank.clone().ok_or(Error::InvalidData)?,
    ));
    let location = merge::bookmark_location_stamp(b);
    // An arriving empty secondary URL clears the second pane, and with it the
    // local panes 3 and 4 (schema 11), as the Mac clears its extra panes.
    let n=db.execute("UPDATE tab_rows SET title=?,url=?,layout=CASE WHEN coalesce(secondary_url,'')<>'' AND ?='' THEN NULL ELSE layout END,secondary_url=CASE WHEN coalesce(secondary_url,'')=? THEN secondary_url ELSE nullif(?,'') END,secondary_title=CASE WHEN coalesce(secondary_title,'')=? THEN secondary_title ELSE nullif(?,'') END,pane3_url=CASE WHEN ?='' THEN NULL ELSE pane3_url END,pane3_title=CASE WHEN ?='' THEN NULL ELSE pane3_title END,pane4_url=CASE WHEN ?='' THEN NULL ELSE pane4_url END,pane4_title=CASE WHEN ?='' THEN NULL ELSE pane4_title END,rank=?,content_stamp=?,location_stamp=?,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END,updated_at=CASE WHEN ? THEN ? ELSE updated_at END,revision=? WHERE local_id=? AND sync_uuid=? AND row_kind=?",params![value(&b.title).str(),value(&b.url).str(),value(&b.secondary_url).str(),value(&b.secondary_url).str(),value(&b.secondary_url).str(),value(&b.secondary_title).str(),value(&b.secondary_title).str(),value(&b.secondary_url).str(),value(&b.secondary_url).str(),value(&b.secondary_url).str(),value(&b.secondary_url).str(),rank,content_stamp,location,changed,content_date,changed,TimestampValue(LocalTimestamp::from_unix_milliseconds(content_stamp)),revision,local,b.bookmark_uuid.as_bytes(),if b.is_folder {2} else {1}])?;
    if n != 1 {
        return Err(Error::InvalidData);
    }
    // The split fields of Mac 461fd42d (slice 6), only with a second pane and
    // only when the landed payload carries them: an absent field means that no
    // device ever published it, so a local value stays. Panes after the fourth
    // (the Mac has no bound) stay on the wire only; the merged baseline keeps
    // them and the projection re-emits it.
    if !b.is_folder && !value(&b.secondary_url).str().is_empty() {
        if b.split_extra_panes.is_some() {
            let panes = phi_core::split_wire::extra_panes(&b.split_extra_panes);
            let pane = |i: usize| {
                panes
                    .get(i)
                    .map(|p| (p.url.as_str(), p.title.as_deref()))
                    .unzip()
            };
            let ((u3, t3), (u4, t4)) = (pane(0), pane(1));
            db.execute(
                "UPDATE tab_rows SET pane3_url=?,pane3_title=?,pane4_url=?,pane4_title=? WHERE local_id=?",
                params![u3, t3.flatten(), u4, t4.flatten(), local],
            )?;
        }
        if let Some(layout) = &b.split_layout {
            db.execute(
                "UPDATE tab_rows SET layout=nullif(?1,'') WHERE local_id=?2 AND (CASE WHEN layout IS NULL OR layout IN ('','vertical') THEN '' ELSE layout END)<>?1",
                params![layout.str(), local],
            )?;
        }
    }
    if !b.is_folder {
        let old: Vec<&str> = [Some(url.as_str()), secondary_url.as_deref()]
            .into_iter()
            .chain(panes.iter().map(|(url, _)| url.as_deref()))
            .flatten()
            .collect();
        row_icons::follow_pages(db, local, &old)?;
    }
    Ok(())
}
#[cfg(test)]
#[path = "data_sync_bookmark_write_tests.rs"]
mod tests;
