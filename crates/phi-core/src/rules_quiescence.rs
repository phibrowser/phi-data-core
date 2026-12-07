//! The ten native URL-rule at-rest predicates. The Store captures this before
//! page landing, then only subtracts candidates after row changes. A successful
//! check does not prove enrollment/replay gates or settle an uncertain request.
use crate::ids::RuleUuid;

pub struct Cursor<'a> {
    /// Validated, version-compatible comparison views, not differently encoded
    /// raw imported payloads. Original bytes remain in their durable carriers.
    pub server: Option<&'a [u8]>,
    pub reconciled: Option<&'a [u8]>,
    pub pending_apply: bool,
    pub pending_delete: bool,
    pub pending_tombstone: bool,
    pub entity_id: &'a str,
}

pub struct State<'a> {
    pub identity: Option<&'a RuleUuid>,
    pub cursor: Option<&'a Cursor<'a>>,
    pub pending_local_edit: bool,
    pub deleted: bool,
    /// The normalized signature exists and passes both account-owner gates.
    pub valid_signature: bool,
    pub tombstone_this_page: bool,
}

pub fn is_at_rest(state: &State<'_>) -> bool {
    if state.identity.is_none() {
        return false;
    }
    let Some(cursor) = state.cursor else {
        return false;
    };
    // Published; account and landed views match; no parked live arrival, local
    // deletion or remote tombstone; no local edit; live; eligible signature;
    // no unkeyed identity repair; no newly arrived tombstone on this page.
    cursor.server.is_some()
        && cursor.server == cursor.reconciled
        && !cursor.pending_apply
        && !cursor.pending_delete
        && !cursor.pending_tombstone
        && !state.pending_local_edit
        && !state.deleted
        && state.valid_signature
        && !(cursor.entity_id.is_empty() && cursor.reconciled.is_some())
        && !state.tombstone_this_page
}
