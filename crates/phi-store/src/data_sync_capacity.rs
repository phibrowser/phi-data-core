//! Whether the sync could still read the account's rows once all of them are
//! published. Every landed page reads a family whole, and answers
//! [`Error::RecoveryRequired`] when the family is beyond 16 MiB, so an account
//! that grows over that stops syncing. Something that adds many rows at once
//! asks here first; the transfer of a guest does.
//!
//! The answer is for the published state, which is the largest one: a
//! published row is held twice on the wire (the last server value and the last
//! reconciled one) beside its row. Of the bounds of a family the landing plan's
//! is the largest for each bookmark (`docs/guest-transfer.md`, section 8), so
//! the bookmarks are charged by the landing plan itself. The other families are
//! estimated from above; they never come near.
use super::*;
use phi_core::{
    bookmarks::landing::{self, Cursor, Input},
    ids::{BookmarkUuid, SpaceUuid},
};

/// Kept free in each family for what comes on top of the rows at rest: a page
/// of arrivals, and the edits and stamps that wait to be published.
pub(in crate::data) const RESERVE: usize = 1024 * 1024;
/// The bytes of a family at which the sync's own bound leaves the reserve.
const ROOM: usize = landing::MAX_INPUT_BYTES - RESERVE;

#[cfg(test)]
thread_local! {
    /// A smaller room for a witness.
    pub(in crate::data) static LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(ROOM) };
}
fn room() -> usize {
    #[cfg(not(test))]
    return ROOM;
    #[cfg(test)]
    return LIMIT.with(std::cell::Cell::get);
}

/// More than the wire form of a Pin, its keys and stamps can add to its
/// content, in all that the Pin planners charge.
const PIN: i64 = 2_048;
/// The same for a rule.
const RULE: i64 = 1_024;
/// The same for a Space, for its mapping and for the evidence of a pairing.
const SPACE: i64 = 1_024;

/// Whether every family of the account stays readable for the sync.
pub(in crate::data) fn fits(db: &Connection) -> Result<bool, Error> {
    let room = room();
    // The measurement by hand lets everything pass.
    #[cfg(test)]
    if room == usize::MAX {
        return Ok(true);
    }
    if bookmarks(db)?.is_none_or(|bytes| bytes > room) {
        return Ok(false);
    }
    for (rows, bytes) in [pins(db)?, rules(db)?, spaces(db)?] {
        if rows > landing::MAX_ROWS as i64
            || usize::try_from(bytes).map_err(|_| Error::Exhausted)? > room
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What the landing plan charges for the account's bookmarks when all of them
/// are published. `None`: more than its bound.
pub(in crate::data) fn bookmarks(db: &Connection) -> Result<Option<usize>, Error> {
    let mut input = Input::default();
    let mut more = 0_usize;
    for (n, row) in bookmark_projection::published(db)?.into_iter().enumerate() {
        let id = match row.identity.clone() {
            Some(id) => id,
            // Not zero, which stands for a parent without an identity: a row
            // must not be its own parent.
            None => BookmarkUuid::new(format!(
                "{:08x}{}",
                n + 1,
                &bookmark_projection::UNKNOWN[8..]
            ))
            .map_err(|_| Error::InvalidData)?,
        };
        match row.payload(&id) {
            Some(payload) => {
                input.local.insert(id.clone(), payload.clone());
                input.cursors.insert(
                    id.clone(),
                    Cursor {
                        baseline: Some(payload),
                        owner: Some(row.owner),
                        ..Default::default()
                    },
                );
            }
            // Held back from the sync as it is; its text counts all the same.
            None => more += 2 * row.text + 1_024,
        }
        input.live_identities.insert(id.clone());
        if row.folder {
            input.live_parents.insert(id);
        }
    }
    // What the cursors keep beside the published value of a row: edits that
    // wait in either direction, and the values of deleted bookmarks.
    let mut query = db.prepare("SELECT identity,owner_uuid,reconciled_payload,coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0),coalesce(length(server_payload),0) FROM entity_cursors WHERE kind=3")?;
    let mut cursors = query.query([])?;
    while let Some(row) = cursors.next()? {
        more += usize::try_from(row.get::<_, i64>(3)?).map_err(|_| Error::InvalidData)?;
        let id =
            BookmarkUuid::from_utf8(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        if input.cursors.contains_key(&id) {
            continue;
        }
        more += usize::try_from(row.get::<_, i64>(4)?).map_err(|_| Error::InvalidData)?;
        let owner = row
            .get::<_, Option<Vec<u8>>>(1)?
            .map(|owner| SpaceUuid::from_utf8(&owner))
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        input.cursors.insert(
            id,
            Cursor {
                baseline: row.get(2)?,
                owner,
                ..Default::default()
            },
        );
    }
    match landing::charged(&input) {
        Ok(bytes) => Ok(Some(bytes.saturating_add(more))),
        Err(landing::Error::Limit) => Ok(None),
        Err(_) => Err(Error::RecoveryRequired),
    }
}

fn sum(db: &Connection, sql: &str, fixed: i64) -> Result<(i64, i64), Error> {
    let (rows, bytes): (i64, i64) = db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((
        rows,
        rows.checked_mul(fixed)
            .and_then(|all| all.checked_add(bytes))
            .ok_or(Error::Exhausted)?,
    ))
}
/// The content of a Pin is held by its row, by its seed and intent, and by two
/// wire values; a waiting edit adds one more.
pub(in crate::data) fn pins(db: &Connection) -> Result<(i64, i64), Error> {
    let (rows, bytes) = sum(
        db,
        "SELECT count(*),coalesce(sum(4*(length(CAST(title AS BLOB))+length(CAST(url AS BLOB))+length(pin_lineage)+coalesce(length(rank),0))+coalesce(length(pin_projection_seed),0)+coalesce(length(content_intent),0)),0) FROM tab_rows WHERE row_kind=3",
        PIN,
    )?;
    Ok((rows, bytes + kept(db, 4)?))
}
pub(in crate::data) fn rules(db: &Connection) -> Result<(i64, i64), Error> {
    let (rows, bytes) = sum(
        db,
        "SELECT count(*),coalesce(sum(4*(length(CAST(host AS BLOB))+coalesce(length(CAST(path_prefix AS BLOB)),0)+coalesce(length(rank),0))),0) FROM url_rules",
        RULE,
    )?;
    Ok((rows, bytes + kept(db, 5)?))
}
pub(in crate::data) fn spaces(db: &Connection) -> Result<(i64, i64), Error> {
    sum(
        db,
        "SELECT count(*),coalesce(sum(2*(length(CAST(local_id AS BLOB))+length(CAST(profile_id AS BLOB))+length(CAST(name AS BLOB)))),0)+(SELECT coalesce(sum(coalesce(length(intent),0)+coalesce(length(projection_seed),0)),0) FROM space_local_state)+(SELECT coalesce(sum(64+coalesce(length(CAST(text_value AS BLOB)),0)),0) FROM space_preferences) FROM spaces",
        SPACE,
    )
}
/// The values that the cursors of a family hold now, of deleted rows too.
fn kept(db: &Connection, kind: i64) -> Result<i64, Error> {
    Ok(db.query_row(
        "SELECT coalesce(sum(length(identity)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0)),0) FROM entity_cursors WHERE kind=?",
        [kind],
        |r| r.get(0),
    )?)
}
