use super::*;
use crate::values::RankValue;
use phi_core::{
    bookmarks::creation::{BookmarkPlan, CreationPlan, FOLDER_URL, LocalAsset, StoredPane},
    rank::StoredRank,
};

pub(super) fn insert(
    db: &Connection,
    plan: &CreationPlan,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    insert_node(db, plan, true, FOLDER_URL, date, stamp, revision)
}

pub(super) fn insert_bookmark(
    db: &Connection,
    plan: &BookmarkPlan,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
    mut after_asset: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    insert_node(db, &plan.node, false, &plan.url, date, stamp, revision)?;
    db.execute(
        "UPDATE tab_rows SET secondary_url=?,secondary_title=?,layout=? WHERE local_id=?",
        params![
            plan.secondary_url,
            plan.secondary_title,
            plan.layout,
            plan.node.id.as_str()
        ],
    )?;
    write_extra_panes(db, plan.node.id.as_str(), &plan.extra_panes)?;
    for (pane, asset) in plan.assets.iter().enumerate() {
        if let Some(asset) = asset {
            replace_asset(db, plan.node.id.as_str(), pane, Some(asset))?;
            after_asset(pane)?;
        }
    }
    Ok(())
}

/// Writes panes 3 and 4 of a bookmark (schema 11, wider splits), NULL where
/// absent. The table's CHECKs hold them to a bookmark with a second pane.
pub(super) fn write_extra_panes(
    db: &Connection,
    id: &str,
    panes: &[StoredPane],
) -> Result<(), Error> {
    if panes.len() > 2 {
        return Err(Error::InvalidData);
    }
    let (pane3, pane4) = (panes.first(), panes.get(1));
    db.execute(
        "UPDATE tab_rows SET pane3_url=?,pane3_title=?,pane4_url=?,pane4_title=? WHERE local_id=?",
        params![
            pane3.map(|p| p.url.as_str()),
            pane3.and_then(|p| p.title.as_deref()),
            pane4.map(|p| p.url.as_str()),
            pane4.and_then(|p| p.title.as_deref()),
            id
        ],
    )?;
    Ok(())
}

/// Reads panes 3 and 4 of a row (schema 11, wider splits), in order.
pub(super) fn read_extra_panes(db: &Connection, id: &str) -> Result<Vec<StoredPane>, Error> {
    let [pane3_url, pane3_title, pane4_url, pane4_title]: [Option<String>; 4] = db.query_row(
        "SELECT pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=?",
        [id],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    )?;
    Ok([(pane3_url, pane3_title), (pane4_url, pane4_title)]
        .into_iter()
        .filter_map(|(url, title)| url.map(|url| StoredPane { url, title }))
        .collect())
}

pub(super) fn replace_asset(
    db: &Connection,
    id: &str,
    pane: usize,
    asset: Option<&LocalAsset>,
) -> Result<(), Error> {
    db.execute(
        "DELETE FROM tab_assets WHERE tab_id=? AND pane=?",
        params![id, pane as i64],
    )?;
    if let Some(asset) = asset {
        let (format, bytes, width, height) = match asset {
            LocalAsset::Encoded(bytes) => (0, bytes, None, None),
            LocalAsset::Bgra {
                bytes,
                width,
                height,
            } => (1, bytes, Some(i64::from(*width)), Some(i64::from(*height))),
        };
        db.execute(
            "INSERT INTO tab_assets(tab_id,pane,format,bytes,width,height) VALUES(?,?,?,?,?,?)",
            params![id, pane as i64, format, bytes, width, height],
        )?;
    }
    Ok(())
}

fn insert_node(
    db: &Connection,
    plan: &CreationPlan,
    folder: bool,
    url: &str,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    let (kind, space) = match &plan.owner.space {
        SpaceRef::Default => (0, None),
        SpaceRef::Space(id) => (1, Some(id.as_str())),
    };
    // A new node's position/rank starts as derived (zero), matching the first
    // publication rule. Subsequent explicit moves reserve their own edit stamp.
    let rank = RankValue(StoredRank::new(plan.rank.clone(), 0).map_err(|_| Error::InvalidData)?);
    let row_kind = if folder { 2 } else { 1 };
    let source_type = if folder { 3 } else { 2 };
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,content_edited_at,content_stamp,location_stamp,parent_id,rank,revision) VALUES(?,?,?,?,?,?,?,?,0,'default',0,0,0,?,?,?,0,?,?,0,?,?,?)",params![plan.id.as_str(),row_kind,source_type,plan.title,url,plan.index,TimestampValue(date),TimestampValue(date),plan.owner.profile.as_str(),kind,space,TimestampValue(date),stamp,plan.parent.as_str(),rank,revision])?;
    Ok(())
}
