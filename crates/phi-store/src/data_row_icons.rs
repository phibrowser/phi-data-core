//! The custom icons of folders, bookmarks and splits (ABI 1.74): a folder's
//! icon and color, the icon of each page of a bookmark, and the icon that
//! stands for a whole split. They share the row's `icon` column
//! (`phi_core::row_icons`).
//!
//! The write is device-local like that of a Pin's own icon (`pin_icon`): no
//! logical stamp, publication, receipt or operation, and a value equal to the
//! stored one commits nothing. A clone, a transfer, a scope conversion, a
//! guest's transfer and a conversion between bookmarks and Pins carry the
//! icons. An edit or a landed version of a bookmark keeps each icon with its
//! page. The icon of a pinned split is in every member and goes with the
//! split's layout when a member leaves.
use super::*;
use phi_core::{
    ids::LocalTabId,
    row_icons::{MAX_PANES, RowIcons, valid_color, valid_icon},
};

/// Every custom icon of one row; what is `None` is removed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Icons {
    Folder {
        icon: Option<String>,
        color: Option<String>,
    },
    Bookmark {
        /// In pane order; pages past the end have none.
        panes: Vec<Option<String>>,
        split: Option<String>,
    },
    /// The icon of the whole split that the named Pin is a member of.
    PinSplit(Option<String>),
}

impl Icons {
    /// Whether every value is one that a host may set.
    pub fn valid(&self) -> bool {
        let icon = |icon: &Option<String>| icon.as_deref().is_none_or(valid_icon);
        match self {
            Self::Folder { icon: own, color } => {
                icon(own) && color.as_deref().is_none_or(valid_color)
            }
            Self::Bookmark { panes, split } => {
                panes.len() <= MAX_PANES && panes.iter().all(icon) && icon(split)
            }
            Self::PinSplit(split) => icon(split),
        }
    }
}

/// What a write of a row's icons did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IconsSet {
    /// The view moved to `revision`. `pins` names the family: the Pins, or
    /// the bookmarks.
    Set { revision: StoreRevision, pins: bool },
    /// The row has those icons already. Nothing was written.
    Unchanged(StoreRevision),
    /// No row of that ID and kind, or a gate refused it. Nothing was written.
    Refused(StoreRevision, Rejection),
}

fn column(db: &Connection, id: &str) -> Result<String, Error> {
    Ok(
        db.query_row("SELECT icon FROM tab_rows WHERE local_id=?", [id], |r| {
            r.get(0)
        })?,
    )
}

/// Removes the icon of a split that the row is no longer in.
pub(super) fn clear_split(db: &Connection, id: &LocalTabId) -> Result<(), Error> {
    let mut icons = RowIcons::from_column(&column(db, id.as_str())?);
    if icons.split.take().is_some() {
        db.execute(
            "UPDATE tab_rows SET icon=? WHERE local_id=?",
            params![icons.to_column(), id.as_str()],
        )?;
    }
    Ok(())
}

/// Keeps a bookmark's icons with its pages after a landed version changed
/// them from `old`.
pub(super) fn follow_pages(db: &Connection, id: &str, old: &[&str]) -> Result<(), Error> {
    let pages = pages(db, id)?;
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    if pages == old {
        return Ok(());
    }
    let stored = column(db, id)?;
    let icons = RowIcons::from_column(&stored);
    let next = icons.clone().following(old, &pages);
    if next != icons {
        db.execute(
            "UPDATE tab_rows SET icon=? WHERE local_id=?",
            params![next.to_column(), id],
        )?;
    }
    Ok(())
}

/// The page URLs of a bookmark, in pane order.
fn pages(db: &Connection, id: &str) -> Result<Vec<String>, Error> {
    let pages: [Option<String>; MAX_PANES] = db.query_row(
        "SELECT url,secondary_url,pane3_url,pane4_url FROM tab_rows WHERE local_id=?",
        [id],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    )?;
    Ok(pages.into_iter().flatten().collect())
}

/// Every member of the Pin's split; none for a Pin in no split.
fn split_members(db: &Connection, id: &str) -> Result<Vec<String>, Error> {
    let mut query = db.prepare(
        "SELECT m.local_id FROM tab_rows p JOIN tab_rows m ON m.row_kind=3 AND (m.split_anchor=p.split_anchor \
         OR (p.split_anchor IS NULL AND (m.local_id=p.split_partner OR m.split_partner=p.local_id \
         OR (m.local_id=p.local_id AND (p.split_partner IS NOT NULL OR EXISTS(SELECT 1 FROM tab_rows o WHERE o.row_kind=3 AND o.split_partner=p.local_id)))))) \
         WHERE p.local_id=? ORDER BY m.local_id",
    )?;
    let members = query.query_map([id], |r| r.get(0))?;
    members.collect::<Result<_, _>>().map_err(Into::into)
}

impl Store<'_, '_> {
    /// Sets every custom icon of a folder or a bookmark, or the icon of a
    /// pinned split in all its members. The gates are those of the last-seen
    /// mark, for each row that is written. Values that [`Icons::valid`]
    /// refuses are `InvalidData`; more icons than pages, and a split icon
    /// without a split, are `InvalidState`.
    pub fn set_row_icons(
        &mut self,
        token: MountToken,
        row: &LocalTabId,
        icons: &Icons,
    ) -> Result<IconsSet, Error> {
        self.ready(token)?;
        if !icons.valid() {
            return Err(Error::InvalidData);
        }
        let (view, sequence) = header(&self.db)?;
        let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let planned = match self.plan_row_icons(view, row, icons)? {
            Ok(planned) => planned,
            Err(rejection) => return Ok(IconsSet::Refused(revision, rejection)),
        };
        if planned.is_empty() {
            return Ok(IconsSet::Unchanged(revision));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
            now.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let next = revision.next().map_err(|_| Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let write = (|| {
            if header(&tx)? != (view, sequence - 1) {
                return Err(Error::RecoveryRequired);
            }
            for (id, column) in &planned {
                if tx.execute(
                    "UPDATE tab_rows SET icon=?,updated_at=?,revision=? WHERE local_id=?",
                    params![column, TimestampValue(date), next.get(), id],
                )? != 1
                {
                    return Err(Error::InvalidData);
                }
            }
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![next.get(), sequence],
            )?;
            Ok(())
        })();
        if let Err(error) = write {
            if tx.rollback().is_err() {
                self.fenced = true;
                return Err(Error::CommitOutcomeUnknown);
            }
            return Err(error);
        }
        if tx.commit().is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(IconsSet::Set {
            revision: next,
            pins: matches!(icons, Icons::PinSplit(_)),
        })
    }

    /// The rows whose column changes, with their new columns.
    fn plan_row_icons(
        &self,
        view: i64,
        row: &LocalTabId,
        icons: &Icons,
    ) -> Result<Result<Vec<(String, String)>, Rejection>, Error> {
        let kind: Option<i64> = self
            .db
            .query_row(
                "SELECT row_kind FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let expected = match icons {
            Icons::Bookmark { .. } => 1,
            Icons::Folder { .. } => 2,
            Icons::PinSplit(_) => 3,
        };
        if kind != Some(expected) {
            return Ok(Err(Rejection::NotFound));
        }
        let rows = if expected == 3 {
            let members = split_members(&self.db, row.as_str())?;
            if members.is_empty() {
                return Ok(Err(Rejection::InvalidState));
            }
            members
        } else {
            vec![row.as_str().to_owned()]
        };
        let repairs = repairs::load(&self.db, view)?;
        let mut planned = Vec::new();
        for id in rows {
            if let Some(case) = repairs.protecting(&id) {
                return Ok(Err(Rejection::PinIdentityRepairRequired(case)));
            }
            if expected == 3 {
                if let Err(rejection) = pins::seen_gate(&self.db, &id)? {
                    return Ok(Err(rejection));
                }
            } else {
                let bookmark = read_bookmark(&self.db, &id)?.ok_or(Error::InvalidData)?;
                if bookmark.root {
                    return Ok(Err(Rejection::ProtectedRoot));
                }
                if !writable_owner(&self.db, &bookmark.profile, &bookmark.space)? {
                    return Ok(Err(Rejection::UnavailableOwner));
                }
            }
            let stored = RowIcons::from_column(&column(&self.db, &id)?);
            let mut next = stored.clone();
            match icons {
                Icons::Folder { icon, color } => {
                    next.panes[0].clone_from(icon);
                    next.folder_color.clone_from(color);
                }
                Icons::Bookmark { panes, split } => {
                    let pages = pages(&self.db, &id)?.len();
                    if panes.len() > pages || (split.is_some() && pages < 2) {
                        return Ok(Err(Rejection::InvalidState));
                    }
                    next.panes = Default::default();
                    next.panes[..panes.len()].clone_from_slice(panes);
                    next.split.clone_from(split);
                }
                Icons::PinSplit(split) => next.split.clone_from(split),
            }
            if next != stored {
                planned.push((id, next.to_column()));
            }
        }
        Ok(Ok(planned))
    }
}
