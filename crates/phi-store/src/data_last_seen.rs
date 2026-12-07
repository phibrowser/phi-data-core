//! The device-local "last seen" time of a bookmark or a Pin: when the user last
//! opened the row (docs/local-transactions.md, "Device-local last seen").
//!
//! It never enters sync content: it reserves no logical stamp, changes no
//! pending bytes and no publication, and keeps no receipt. The write is
//! idempotent by itself: the stored time is the later of the stored one and
//! the host's. A local-only change of a row moves the row and view revisions
//! and the raw `updated_at`, as a local-only bookmark edit does; a time that is
//! not later commits nothing. Transfer and scope conversion carry the column
//! as they carry every local column.
use super::*;

/// What a mark did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Seen {
    /// The row has the new time; the view moved to `revision`. `pin` names
    /// the family: the Pins, or the bookmarks.
    Marked { revision: StoreRevision, pin: bool },
    /// The stored time is the same or later. Nothing was written.
    Unchanged(StoreRevision),
    /// No bookmark or Pin of that ID (a folder is none), or a gate of the
    /// row's family refused it. Nothing was written.
    Refused(StoreRevision, Rejection),
}

impl Store<'_, '_> {
    /// Marks one bookmark or Pin as seen at `seen_ms`, wall time in
    /// milliseconds since 1970. The gates are those of a local-only edit of
    /// the row's family: a row under a pending Pin repair, an unavailable
    /// owner, and for a Pin a pending scope choice or a Pin that is not
    /// materialized in the actual scope.
    pub fn mark_seen(
        &mut self,
        token: MountToken,
        row: &phi_core::ids::LocalTabId,
        seen_ms: i64,
    ) -> Result<Seen, Error> {
        self.ready(token)?;
        let (view, sequence) = header(&self.db)?;
        let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let seen = LocalTimestamp::from_unix_milliseconds(seen_ms);
        let target: Option<(i64, Option<TimestampValue>)> = self
            .db
            .query_row(
                "SELECT row_kind,last_seen FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let refused = |rejection| Ok(Seen::Refused(revision, rejection));
        let Some((kind, stored)) = target else {
            return refused(Rejection::NotFound);
        };
        let pin = match kind {
            1 => false,
            3 => true,
            _ => return refused(Rejection::NotFound),
        };
        if let Some(case) = repairs::load(&self.db, view)?.protecting(row.as_str()) {
            return refused(Rejection::PinIdentityRepairRequired(case));
        }
        if pin {
            if let Err(rejection) = pins::seen_gate(&self.db, row.as_str())? {
                return refused(rejection);
            }
        } else {
            let bookmark = read_bookmark(&self.db, row.as_str())?.ok_or(Error::InvalidData)?;
            if !writable_owner(&self.db, &bookmark.profile, &bookmark.space)? {
                return refused(Rejection::UnavailableOwner);
            }
        }
        let rounding = MillisecondRounding::NearestTiesAwayFromZero;
        if let Some(TimestampValue(stored)) = stored
            && stored
                .to_wire_milliseconds(rounding)
                .map_err(|_| Error::InvalidData)?
                >= seen
                    .to_wire_milliseconds(rounding)
                    .map_err(|_| Error::InvalidData)?
        {
            return Ok(Seen::Unchanged(revision));
        }
        let next = revision.next().map_err(|_| Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let write = (|| {
            if header(&tx)? != (view, sequence - 1) {
                return Err(Error::RecoveryRequired);
            }
            let changed = tx.execute(
                "UPDATE tab_rows SET last_seen=?,updated_at=?,revision=? WHERE local_id=?",
                params![
                    TimestampValue(seen),
                    TimestampValue(seen),
                    next.get(),
                    row.as_str()
                ],
            )?;
            if changed != 1 {
                return Err(Error::InvalidData);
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
        Ok(Seen::Marked {
            revision: next,
            pin,
        })
    }
}
