//! Origin admission and stable first-publication identities.
use super::*;

#[test]
fn new_core_lookalikes_remain_distinct_from_remote_rows_before_first_publication() {
    for (restart, migrated_account) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, mut proof) = paired(&mut store);
        if migrated_account {
            mark_imported(&mut store, &[]);
        }
        let (folder, child) = unsigned_tree(&mut store);
        let before: (String, String, TimestampValue, i64) = store
            .db
            .query_row(
                "SELECT title,parent_id,created_at,content_stamp FROM tab_rows WHERE local_id=?",
                [child.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            proof = fresh(&mut store, &private);
        }
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &adoption_page()).unwrap();
        assert_ne!(local(&store.db, "adopted-folder"), folder.as_str());
        assert_ne!(local(&store.db, "adopted-child"), child.as_str());
        let after: (String, String, TimestampValue, i64) = store
            .db
            .query_row(
                "SELECT title,parent_id,created_at,content_stamp FROM tab_rows WHERE local_id=?",
                [child.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(after, before);
        for id in [&folder, &child] {
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT sync_uuid IS NULL FROM tab_rows WHERE local_id=?",
                        [id.as_str()],
                        |r| r.get::<_, bool>(0),
                    )
                    .unwrap()
            );
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                    [child.as_str()],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap(),
            2
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_ne!(local(&store.db, "adopted-folder"), folder.as_str());
        assert_ne!(local(&store.db, "adopted-child"), child.as_str());
    }
}

#[test]
fn imported_candidates_win_only_their_own_matches_among_earlier_new_core_lookalikes() {
    use phi_core::bookmarks::{
        creation::CreateFolder,
        movement::{Destination, Owner, Parent},
    };
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = paired(&mut store);
    let (folder, child) = legacy_tree(&mut store);
    let request = Request {
        operation: OperationId::from_bytes([213; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::CreateFolder(CreateFolder {
            title: "Adopted folder".into(),
            index: Some(0),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let new_folder = ids[0].clone();
    let mut request = super::super::super::bookmark_creation::command();
    request.operation = OperationId::from_bytes([214; 16]);
    request.expected_revision = None;
    let Command::CreateBookmark(b) = &mut request.command else {
        panic!()
    };
    b.destination.parent = Parent::Explicit(folder.clone());
    b.url =
        phi_core::bookmarks::creation::UrlInput::Serialized("https://example.test/remote".into());
    b.index = Some(0);
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let new_child = ids[0].clone();
    for (new, legacy) in [(&new_folder, &folder), (&new_child, &child)] {
        let index = |id: &LocalTabId| {
            store
                .db
                .query_row(
                    "SELECT local_index FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
        };
        assert!(index(new) < index(legacy));
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &adoption_page()).unwrap();
    assert_eq!(local(&store.db, "adopted-folder"), folder.as_str());
    assert_eq!(local(&store.db, "adopted-child"), child.as_str());
    for id in [&new_folder, &new_child] {
        assert!(store.db.query_row("SELECT sync_uuid IS NULL AND bookmark_adoption_manifest IS NULL FROM tab_rows WHERE local_id=?",[id.as_str()],|r|r.get::<_,bool>(0)).unwrap());
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(local(&store.db, "adopted-child"), child.as_str());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT bookmark_adoption_manifest FROM tab_rows WHERE local_id=?",
                [child.as_str()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        vec![211; 32]
    );
}

#[test]
fn malformed_or_unbound_bookmark_origin_refuses_mount_without_changing_evidence() {
    for case in 0..4 {
        let f = Fixture::new();
        let db = f.connection();
        db.execute("UPDATE store_meta SET migration_uuid=?,imported_manifest_digest=?,storage_commit_sequence=2",params![&[210u8;16][..],&[211u8;32][..]]).unwrap();
        let row = if case == 3 { "root" } else { "a" };
        db.execute(
            "UPDATE tab_rows SET bookmark_adoption_manifest=? WHERE local_id=?",
            params![&[211u8; 32][..], row],
        )
        .unwrap();
        match case {
            0 => {
                db.execute("UPDATE store_meta SET migration_uuid=NULL", [])
                    .unwrap();
            }
            1 => {
                db.execute("UPDATE store_meta SET imported_manifest_digest=NULL", [])
                    .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE store_meta SET imported_manifest_digest=?",
                    [&[212u8; 32][..]],
                )
                .unwrap();
            }
            _ => {}
        }
        drop(db);
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            matches!(Store::open(&mut control, &f.path), Err(Error::InvalidData)),
            "case {case}"
        );
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn bookmark_origin_is_part_of_the_logical_snapshot_and_rejects_truncated_digests() {
    let f = Fixture::new();
    let db = f.connection();
    db.execute("UPDATE store_meta SET migration_uuid=?,imported_manifest_digest=?,storage_commit_sequence=2",params![&[210u8;16][..],&[211u8;32][..]]).unwrap();
    let before = f.scan().digest();
    assert!(
        db.execute(
            "UPDATE tab_rows SET bookmark_adoption_manifest=zeroblob(31) WHERE local_id='a'",
            []
        )
        .is_err()
    );
    assert_eq!(f.scan().digest(), before);
    db.execute(
        "UPDATE tab_rows SET bookmark_adoption_manifest=? WHERE local_id='a'",
        [&[211u8; 32][..]],
    )
    .unwrap();
    let marked = f.scan().digest();
    assert_ne!(marked, before);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT bookmark_adoption_manifest FROM tab_rows WHERE local_id='a'",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        vec![211; 32]
    );
    drop(store);
    assert_eq!(f.scan().digest(), marked);
}
