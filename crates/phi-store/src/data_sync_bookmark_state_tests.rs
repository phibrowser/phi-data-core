//! The positive attribution of a real import (M6-5): an activated store
//! built from a staged export, not an SQL-written stand-in, enables the
//! content matching of its imported bookmarks and folders.
use super::*;
use crate::{
    migration::tests::Account, migration_activate::tests::mountable, migration_import::tests::Codec,
};

#[test]
fn an_activated_import_offers_its_bookmarks_for_content_matching() {
    let account = Account::new();
    let codec = Codec::default();
    let digest = account.verified(&codec, mountable());
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    validate_origins(&db).unwrap();
    let marked: usize = db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE bookmark_adoption_manifest IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize;
    let attributed: usize = db
        .query_row(
            "SELECT count(*) FROM tab_rows t, store_meta m WHERE t.row_kind IN (1,2) AND t.bookmark_adoption_manifest=m.imported_manifest_digest AND m.migration_uuid IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize;
    assert!(marked > 0);
    assert_eq!(attributed, marked);
    assert_eq!(rows(&db).unwrap().adoption.len(), marked);
}
