//! The order of the rows of one rank when one of them gains its published
//! identity (finding 5 of the replica witnesses, 2026-11-23).
//!
//! A new bookmark gets its rank at the command, so two devices that append to
//! one folder at the same time publish equal ranks. A landing orders equal
//! ranks by identity, and the local ID stands in for a row that has none: the
//! author orders its own new row by a key that no other device sees. When the
//! service accepts the first commit of such a row, the rows of its rank in
//! its group are ordered again by the landing's rule, in the places that they
//! already hold. No rank, stamp or payload changes and nothing is published.
use super::*;
use std::collections::BTreeSet;

/// The local row of a bookmark whose commit, once accepted, is the first
/// publication of its identity.
pub(in crate::data::sync) fn first_publication(
    db: &Connection,
    sent: &phi_core::sync::prepared::Snapshot,
) -> Result<Option<String>, Error> {
    if sent.key.kind != Kind::Bookmark || sent.deleted {
        return Ok(None);
    }
    let id = BookmarkUuid::from_utf8(&sent.key.identity).map_err(|_| Error::InvalidData)?;
    Ok(state::read(db, &id)?
        .filter(|c| c.server_id.is_none() && !c.pending_delete && !c.deleted_before_publish)
        .and_then(|c| c.local))
}

/// Orders again, for each row of `published`, the rows of its group that
/// share its rank. A group whose ranks differ is not read past its ranks, and
/// a row whose rank cannot be read takes no part.
pub(in crate::data::sync) fn settle(
    db: &Connection,
    published: &BTreeSet<String>,
    revision: i64,
) -> Result<(), Error> {
    if published.is_empty() {
        return Ok(());
    }
    let rows = state::rows(db)?.physical;
    let cursors = state::cursors(db)?;
    let rank = |row: &materialization::Row| -> Result<Option<String>, Error> {
        let baseline = match &row.identity {
            Some(id) if row.tree.rank.is_none() => cursors
                .get(id)
                .and_then(|c| c.baseline.as_deref())
                .map(|bytes| decoded(bytes, id).map(|e| value(&e.rank).str().to_owned()))
                .transpose()?,
            _ => None,
        };
        Ok(materialization::standing_rank(row, baseline.as_deref())
            .ok()
            .map(str::to_owned))
    };
    let mut groups = BTreeSet::new();
    for row in &rows {
        if published.contains(row.tree.id.as_str())
            && let Some(parent) = &row.tree.parent
            && let Some(rank) = rank(row)?
        {
            groups.insert((parent.clone(), rank));
        }
    }
    for (parent, shared) in groups {
        let mut tied = Vec::new();
        for row in rows
            .iter()
            .filter(|row| row.tree.parent.as_ref() == Some(&parent))
        {
            if rank(row)?.as_deref() == Some(shared.as_str()) {
                tied.push(row);
            }
        }
        if tied.len() < 2 {
            continue;
        }
        let mut places: Vec<_> = tied.iter().map(|row| row.tree.index).collect();
        places.sort_unstable();
        tied.sort_by(|a, b| materialization::sibling_order(a, &shared, b, &shared));
        for (row, place) in tied.iter().zip(places) {
            if row.tree.index != place {
                db.execute(
                    "UPDATE tab_rows SET local_index=?,revision=? WHERE local_id=?",
                    params![place, revision, row.tree.id.as_str()],
                )?;
            }
        }
    }
    Ok(())
}
