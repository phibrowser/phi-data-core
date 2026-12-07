//! The local ID that the landing gives a Bookmark that no row claims (finding
//! V5 of the first real-device run, 2026-11-24), on a synthetic table that
//! has only the two columns that the choice reads.
use super::*;

const ARRIVING: &[u8] = b"8f2d1c4e-account-bookmark";

fn table() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE store_meta(singleton INTEGER PRIMARY KEY, store_uuid BLOB NOT NULL);
         INSERT INTO store_meta VALUES(1, x'00112233445566778899aabbccddeeff');
         CREATE TABLE tab_rows(local_id TEXT PRIMARY KEY, sync_uuid BLOB);",
    )
    .unwrap();
    db
}

fn holds(db: &Connection, id: &LocalTabId, identity: Option<&[u8]>) {
    db.execute(
        "INSERT INTO tab_rows(local_id,sync_uuid) VALUES(?,?)",
        params![id.as_str(), identity],
    )
    .unwrap();
}

#[test]
fn a_free_derived_id_is_the_one_that_the_landing_always_gave() {
    let db = table();
    let landed = landed_bookmark_id(&db, ARRIVING).unwrap();
    assert_eq!(
        landed,
        local_id(&db, "phi-bookmark-sync-v1", &[ARRIVING]).unwrap()
    );
    assert!(landed.as_str().starts_with("phi-bookmark-sync-v1-"));
}

#[test]
fn an_id_that_a_kept_unsigned_row_holds_gives_way_to_the_next_free_one() {
    let db = table();
    let derived = landed_bookmark_id(&db, ARRIVING).unwrap();
    // A cleanup of the sync setup kept the row that an earlier enrollment
    // landed for this Bookmark, without its identity.
    holds(&db, &derived, None);
    let first = landed_bookmark_id(&db, ARRIVING).unwrap();
    assert_ne!(first, derived);
    assert!(first.as_str().starts_with("phi-bookmark-sync-v1-"));
    // The choice depends on the store and the identity only.
    assert_eq!(landed_bookmark_id(&db, ARRIVING).unwrap(), first);
    // A second cleanup kept that row too: the next ordinal.
    holds(&db, &first, None);
    let second = landed_bookmark_id(&db, ARRIVING).unwrap();
    assert!(second != derived && second != first);
    // Another identity keeps its own derived ID.
    assert_eq!(
        landed_bookmark_id(&db, b"another").unwrap(),
        local_id(&db, "phi-bookmark-sync-v1", &[b"another"]).unwrap()
    );
}

#[test]
fn an_id_that_a_row_with_an_identity_holds_still_refuses_the_page() {
    let db = table();
    let derived = landed_bookmark_id(&db, ARRIVING).unwrap();
    holds(&db, &derived, Some(b"someone-else"));
    assert!(matches!(
        landed_bookmark_id(&db, ARRIVING),
        Err(Error::RecoveryRequired)
    ));
    // So does one further down the chain.
    let db = table();
    let derived = landed_bookmark_id(&db, ARRIVING).unwrap();
    holds(&db, &derived, None);
    let first = landed_bookmark_id(&db, ARRIVING).unwrap();
    holds(&db, &first, Some(b"someone-else"));
    assert!(matches!(
        landed_bookmark_id(&db, ARRIVING),
        Err(Error::RecoveryRequired)
    ));
}

#[test]
fn the_ids_of_roots_still_refuse_any_row_that_holds_them() {
    let db = table();
    let root = local_id(&db, "phi-bookmark-root-v1", &[b"Default", b"space"]).unwrap();
    holds(&db, &root, None);
    assert!(matches!(
        local_id(&db, "phi-bookmark-root-v1", &[b"Default", b"space"]),
        Err(Error::RecoveryRequired)
    ));
}
