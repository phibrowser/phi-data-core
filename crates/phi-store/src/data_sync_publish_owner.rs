//! Per-family operations behind one account publication dispatcher.
use super::*;
use phi_core::sync::prepared::EntityKey;

pub(super) use metadata::publication::{confirmed, held, missing_baseline};
pub(super) fn snapshot(db: &Connection, key: &EntityKey) -> Result<Option<Snapshot>, Error> {
    match key.kind {
        Kind::Bookmark => bookmarks::publication::snapshot(db, key),
        Kind::Pin => pins::publication::snapshot(db, key),
        Kind::Rule => owned_rules::publication::snapshot(db, key),
        _ => metadata::publication::snapshot(db, key),
    }
}
pub(super) fn accepted(
    db: &Connection,
    j: &journal::Journal,
    snapshot: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    match snapshot.key.kind {
        Kind::Bookmark if snapshot.deleted => {
            bookmarks::tombstones::accepted(db, j, snapshot, server, now)
        }
        Kind::Bookmark => bookmarks::publication::accepted(db, snapshot, server),
        Kind::Pin if snapshot.deleted => {
            pins::publication::tombstones::accepted(db, j, snapshot, server, now)
        }
        Kind::Pin => pins::publication::accepted(db, snapshot, server),
        Kind::Rule => owned_rules::publication::accepted(db, j, snapshot, server, now),
        _ => metadata::publication::accepted(db, snapshot, server, now),
    }
}
pub(super) fn invalid(
    db: &Connection,
    j: &journal::Journal,
    snapshot: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    match snapshot.key.kind {
        Kind::Bookmark if snapshot.deleted => bookmarks::tombstones::invalid(db, j, snapshot, now),
        Kind::Bookmark => bookmarks::publication::invalid(db, snapshot),
        Kind::Pin if snapshot.deleted => {
            pins::publication::tombstones::invalid(db, j, snapshot, now)
        }
        Kind::Pin => pins::publication::invalid(db, snapshot),
        Kind::Rule => owned_rules::publication::invalid(db, j, snapshot, now),
        _ => metadata::publication::invalid(db, snapshot, now),
    }
}
pub(super) fn harvest(
    db: &Connection,
    snapshot: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    match snapshot.key.kind {
        Kind::Bookmark if snapshot.deleted => bookmarks::tombstones::harvest(db, snapshot, outcome),
        Kind::Bookmark => bookmarks::publication::harvest(db, snapshot, outcome),
        Kind::Pin if snapshot.deleted => {
            pins::publication::tombstones::harvest(db, snapshot, outcome)
        }
        Kind::Pin => pins::publication::harvest(db, snapshot, outcome),
        Kind::Rule => owned_rules::publication::harvest(db, snapshot, outcome),
        _ => metadata::publication::harvest(db, snapshot, outcome),
    }
}
