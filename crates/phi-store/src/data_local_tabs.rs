//! Preserved temporary/unknown metadata. Raw type, lineage, dormancy and edit
//! dates are source fields; none grants a bookmark or pin publication identity.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn validate(db: &Connection, revision: i64) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows t WHERE row_kind IN(4,5) AND (
           length(CAST(local_id AS BLOB))=0 OR revision>?1
           OR (row_kind=4 AND source_type<>0) OR (row_kind=5 AND source_type IN(0,1,2,3))
           OR (space_ref_kind IS NOT NULL AND profile_id IS NULL)
           OR (space_ref_kind=1 AND NOT EXISTS(SELECT 1 FROM spaces s WHERE s.local_id=t.space_id))
           OR EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind IN(3,4) AND c.local_claim=t.local_id)))",
        [revision], |r| r.get::<_,bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    // A native Space rebind preserves these raw Profile tags. Both references
    // must still exist, but the Space's current Profile is not their authority.
    // A mixed bookmark/opaque hierarchy needs an explicit mutation owner. Do not
    // admit it and later let a bookmark move orphan or misattribute its children.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN tab_rows p ON p.local_id=t.parent_id WHERE (t.row_kind IN(4,5))<>(p.row_kind IN(4,5)))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::UnsupportedState);
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN tab_rows p ON p.local_id=t.parent_id WHERE t.row_kind IN(4,5) AND (t.profile_id IS NOT p.profile_id OR t.space_ref_kind IS NOT p.space_ref_kind OR t.space_id IS NOT p.space_id))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::InvalidData);
    }
    let parents = db
        .prepare("SELECT local_id,parent_id FROM tab_rows WHERE row_kind IN(4,5)")?
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let mut complete = BTreeSet::new();
    for id in parents.keys() {
        let mut path = BTreeSet::new();
        let mut next = Some(id);
        while let Some(id) = next {
            if complete.contains(id) {
                break;
            }
            if !path.insert(id.clone()) {
                return Err(Error::InvalidData);
            }
            next = parents.get(id).ok_or(Error::InvalidData)?.as_ref();
        }
        complete.extend(path);
    }
    Ok(())
}
