//! What a deletion of bookmark rows would take with it, before the user
//! confirms it (M5 W5, obligation O32; the design is the implementer's).
//! The preview runs the deletion's own planning (`plan`, with every gate a
//! `DeleteBookmarks` meets) in a read transaction and counts the rows of the
//! plan; it writes nothing. Counts only: no ID, title or URL. Design:
//! docs/architecture.md, "Read models".
use super::*;
use phi_core::bookmarks::deletion::DeleteRequest;
use std::collections::BTreeSet;

/// The answer of a preview at one view revision. A host that sends the
/// deletion with this `revision` as its expected revision deletes exactly
/// what was counted, or is refused with `StaleRevision`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarkDeletionPreview {
    pub store: StoreId,
    pub revision: StoreRevision,
    /// The rejection that `DeleteBookmarks` would get now; every count is
    /// zero then.
    pub refused: Option<Rejection>,
    /// Selected rows that no other selected row contains: what the user
    /// deletes, as the legacy Bookmark Manager counts it (`rootBookmarks`).
    pub roots: u64,
    /// Roots that are folders: their content goes with them.
    pub folder_roots: u64,
    /// Bookmarks removed, the content of removed folders included.
    pub bookmarks: u64,
    /// Folders removed, nested folders included.
    pub folders: u64,
    /// Removed bookmarks of two to four panes: every pane goes with the row.
    pub splits: u64,
    /// Removed rows whose deletion is published as a tombstone, so that it
    /// reaches the account and the user's other devices with the next round;
    /// the other rows were never sent and their deletion stays here.
    pub on_account: u64,
}

impl Store<'_, '_> {
    /// Counts what `DeleteBookmarks` with this request would remove now.
    pub fn preview_bookmark_deletion(
        &self,
        token: MountToken,
        request: &DeleteRequest,
    ) -> Result<BookmarkDeletionPreview, Error> {
        self.ready(token)?;
        let transaction = self.db.unchecked_transaction()?;
        let (revision, _) = header(&transaction)?;
        let mut preview = BookmarkDeletionPreview {
            store: token.store(),
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            refused: None,
            roots: 0,
            folder_roots: 0,
            bookmarks: 0,
            folders: 0,
            splits: 0,
            on_account: 0,
        };
        let planned = plan(
            &transaction,
            &Request {
                // Planning a deletion reads no operation; no receipt is
                // looked up or written.
                operation: OperationId::from_bytes([0; 16]),
                store: token.store(),
                expected_revision: None,
                command: Command::DeleteBookmarks(request.clone()),
            },
        )?;
        let deletion = match planned {
            Err(rejection) => {
                preview.refused = Some(rejection);
                return Ok(preview);
            }
            Ok(None) => return Ok(preview),
            Ok(Some(Planned {
                mutation: Mutation::Delete(deletion),
                ..
            })) => deletion,
            Ok(Some(_)) => return Err(Error::InvalidData),
        };
        let removed: BTreeSet<&str> = deletion.deleted.iter().map(|id| id.as_str()).collect();
        let selected: BTreeSet<&str> = request
            .selection
            .items()
            .iter()
            .map(|id| id.as_str())
            .collect();
        for id in &deletion.deleted {
            let (kind, parent, split, identity): (i64, Option<String>, bool, Option<Vec<u8>>) =
                transaction.query_row(
                    "SELECT row_kind,parent_id,secondary_url IS NOT NULL,sync_uuid FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
            let folder = kind == 2;
            if folder {
                preview.folders += 1;
            } else {
                preview.bookmarks += 1;
                preview.splits += u64::from(split);
            }
            if selected.contains(id.as_str())
                && parent
                    .as_deref()
                    .is_none_or(|parent| !removed.contains(parent))
            {
                preview.roots += 1;
                preview.folder_roots += u64::from(folder);
            }
            if let Some(identity) = identity
                && deletion::published(&transaction, &identity, id)?
            {
                preview.on_account += 1;
            }
        }
        Ok(preview)
    }
}
