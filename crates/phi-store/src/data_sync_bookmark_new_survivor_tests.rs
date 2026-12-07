//! Newly materialized rows use the final survivor forest in the page transaction.
use super::*;

#[test]
fn bookmark_new_child_and_ancestor_deletion_preserve_native_page_order_semantics() {
    for order in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &bookmark("removed", "", true, 100)),
                arrival(1, &bookmark("survivor", "removed", true, 100)),
            ],
        );
        let survivor = local(&store.db, "survivor");
        let saved: (TimestampValue, i64) = store
            .db
            .query_row(
                "SELECT updated_at,content_stamp FROM tab_rows WHERE local_id=?",
                [&survivor],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let child = arrival(1, &bookmark("new-child", "survivor", false, 200));
        let death = revival_tests::death("removed", 2);
        if order < 2 {
            let first = if order == 0 {
                child.clone()
            } else {
                death.clone()
            };
            drain(&mut store, &private, &proof, &[first]);
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            drain(
                &mut store,
                &private,
                &proof,
                &[if order == 0 { death } else { child }],
            );
        } else {
            drain(
                &mut store,
                &private,
                &proof,
                &if order == 2 {
                    vec![child, death]
                } else {
                    vec![death, child]
                },
            );
        }
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('removed' AS BLOB))",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN bookmark_roots r ON r.root_id=t.parent_id WHERE t.local_id=?)",[&survivor],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT parent_id FROM tab_rows WHERE sync_uuid=CAST('new-child' AS BLOB)",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            if order != 1 {
                "root".to_owned()
            } else {
                survivor.clone()
            },
            "order {order}"
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT updated_at,content_stamp FROM tab_rows WHERE local_id=?",
                    [&survivor],
                    |r| Ok((r.get::<_, TimestampValue>(0)?, r.get::<_, i64>(1)?))
                )
                .unwrap(),
            saved
        );
        assert!(store.db.query_row("SELECT pending_inbound IS NULL AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('new-child' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_new_survivor_creation_lift_and_marker_recover_together_at_every_write_boundary() {
    survivor_failure_case(false);
    survivor_failure_case(true);
}
fn survivor_failure_case(existing: bool) {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..64).map(Failure::SyncBookmark))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[
                arrival(1, &bookmark("removed", "", true, 100)),
                arrival(1, &bookmark("survivor", "removed", true, 100)),
            ],
        );
        if existing {
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &bookmark("new-child", "", false, 100))],
            );
        }
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"new-survivor-atomic",
                false,
                &[
                    arrival(
                        if existing { 2 } else { 1 },
                        &bookmark("new-child", "survivor", false, 200),
                    ),
                    revival_tests::death("removed", 2),
                ],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncBookmark(_)) && result.is_ok();
        if !exhausted {
            assert_eq!(
                result,
                Err(if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                }),
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('removed' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
            for id in ["survivor", "new-child"] {
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT parent_id FROM tab_rows WHERE sync_uuid=?",
                            [id.as_bytes()],
                            |r| r.get::<_, String>(0)
                        )
                        .unwrap(),
                    if existing && id == "new-child" {
                        local(&store.db, "survivor")
                    } else {
                        "root".into()
                    }
                );
            }
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"new-survivor-atomic".to_vec())
            );
            assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_inbound IS NULL AND server_version=? FROM entity_cursors WHERE kind=3 AND identity=CAST('new-child' AS BLOB)",[if existing { 2 } else { 1 }],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(visited >= 6);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("New survivor callback enumeration did not terminate");
}

#[test]
fn bookmark_existing_move_keeps_a_surviving_parent_and_lifts_untargeted_descendants() {
    for folder in [false, true] {
        for reverse in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let mut initial = vec![
                arrival(1, &bookmark("removed", "", true, 100)),
                arrival(1, &bookmark("survivor", "removed", true, 100)),
                arrival(1, &bookmark("mover", "", folder, 100)),
            ];
            if folder {
                initial.push(arrival(1, &bookmark("grandchild", "mover", false, 100)));
            }
            drain(&mut store, &private, &proof, &initial);
            let destination = local(&store.db, "survivor");
            let mut arrivals = vec![
                arrival(2, &bookmark("mover", "survivor", folder, 200)),
                revival_tests::death("removed", 2),
            ];
            if reverse {
                arrivals.reverse();
            }
            drain(&mut store, &private, &proof, &arrivals);
            assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('removed' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT parent_id FROM tab_rows WHERE sync_uuid=CAST('mover' AS BLOB)",
                        [],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                destination
            );
            for id in std::iter::once("survivor").chain(folder.then_some("grandchild")) {
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT parent_id FROM tab_rows WHERE sync_uuid=?",
                            [id.as_bytes()],
                            |r| r.get::<_, String>(0)
                        )
                        .unwrap(),
                    "root"
                );
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
