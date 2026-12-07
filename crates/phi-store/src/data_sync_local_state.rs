//! Items that the publication cannot send for want of the local state that
//! the Store's own creates leave (M6-4a, the coordinator's ruling of
//! 2026-12-02): a never-published bookmark, folder, Pin, Space or URL rule
//! whose projection the Store skips. A round that ends with such an item is
//! reported as blocked on local state, never as a success.
//!
//! The check names only the state that the projections read and that a
//! round cannot supply: a bookmark's or folder's rank and stamps, a Pin's
//! rank, stamp and content intent, a Space's local state, a rule's stamps
//! and rank. Every create of the Store's own writes them, and every landed
//! item has its cursor's carriers, so the check finds only rows that an
//! importer or a damaged store left without them. A Pin that a cleanup kept
//! with its last synced projection as its seed (a kept backup, 2026-11-30)
//! is published from that seed by its own rules and is not named here.
use super::*;

/// Whether any never-published item lacks the local state that its
/// publication reads.
pub(crate) fn missing(db: &Connection) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT \
         EXISTS(SELECT 1 FROM tab_rows t WHERE t.row_kind IN (1,2) AND t.sync_uuid IS NULL \
           AND NOT EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id) \
           AND (t.rank IS NULL OR t.content_stamp IS NULL OR t.location_stamp IS NULL)) \
         OR EXISTS(SELECT 1 FROM tab_rows t WHERE t.row_kind=3 AND t.pin_projection_seed IS NULL \
           AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=4 AND c.local_claim=t.local_id) \
           AND (t.rank IS NULL OR t.content_stamp IS NULL OR t.content_intent IS NULL)) \
         OR EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id \
           JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id \
           WHERE s.visibility=0 AND p.availability=0 \
           AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 AND c.identity=m.global_uuid) \
           AND NOT EXISTS(SELECT 1 FROM space_local_state l WHERE l.local_id=s.local_id)) \
         OR EXISTS(SELECT 1 FROM url_rules u JOIN entity_cursors c ON c.kind=5 AND c.identity=u.sync_uuid \
           WHERE u.deleted_at IS NULL AND c.server_payload IS NULL AND c.reconciled_payload IS NULL \
           AND c.pending_outbound IS NULL \
           AND (u.content_stamp IS NULL OR u.target_stamp IS NULL OR u.rank IS NULL))",
        [],
        |r| r.get(0),
    )?)
}
