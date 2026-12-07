use super::*;

fn imported(
    store: &mut Store<'_, '_>,
    id: &str,
    source: Option<i64>,
    different_unknown: bool,
) -> Vec<u8> {
    let canonical: Vec<u8> = store
        .db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=5 AND identity=?",
            [id.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(canonical.ends_with(&[0xa0, 6, 1]));
    let mut reordered = vec![0xa0, 6, if different_unknown { 2 } else { 1 }];
    reordered.extend_from_slice(&canonical[..canonical.len() - 3]);
    store.commit_lifecycle(|db| {
        db.execute("UPDATE entity_cursors SET server_payload=?,server_provenance=?,reconciled_provenance=? WHERE kind=5 AND identity=?",params![reordered,source,source.map(|_|2),id.as_bytes()])?;
        Ok(())
    }).unwrap();
    reordered
}

#[test]
fn rule_imported_comparison_authorizes_only_equivalent_supported_carriers() {
    for different_unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"imported",
                false,
                &[
                    arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                    arrival(1, &rule("rule-b", "incognito-space", "a.test", false, 100)),
                ],
            ),
        )
        .unwrap();
        let original = imported(&mut store, "rule-a", Some(1), different_unknown);
        let other = imported(&mut store, "rule-b", Some(2), false);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"compare-imported", false, &[]),
        )
        .unwrap();
        assert_eq!(count(&store), if different_unknown { 2 } else { 1 });
        for (id, expected, source) in [("rule-a", original, 1), ("rule-b", other, 2)] {
            assert_eq!(store.db.query_row("SELECT server_payload,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=5 AND identity=?",[id.as_bytes()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap(),(expected,source,2));
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_unattributed_carriers_cannot_authorize_publication_or_remote_deletion() {
    for source in [None, Some(4)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"unknown-origin",
                false,
                &[arrival(
                    1,
                    &rule("rule-a", "incognito-space", "a.test", false, 100),
                )],
            ),
        )
        .unwrap();
        let original = imported(&mut store, "rule-a", source, false);
        let local = deletion::row(&store, "rule-a");
        publication::edit(&mut store, &local);
        let h = publication::drain(&mut store, &private, &proof);
        let mut drained = false;
        for op in 200..232 {
            match store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([op; 16]),
                    &private,
                )
                .unwrap()
            {
                sync::publish::Preparation::Ready(p) => {
                    let j = journal::read(&store.db, BatchId::from_bytes([op; 16]))
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        j.artifact.record().entries[0].snapshot.key.kind,
                        phi_core::projection::Kind::Settings,
                        "unattributed Rule cannot publish"
                    );
                    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
                    publication::complete(&mut store, a, &j, 1).unwrap();
                }
                sync::publish::Preparation::Blocked(sync::publish::Block::MetadataPending) => {}
                sync::publish::Preparation::NoChange => {
                    drained = true;
                    break;
                }
                other => panic!("unexpected preparation {other:?}"),
            }
        }
        assert!(drained);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"unknown-delete", false, &[deletion::tomb("rule-a", 2)]),
        )
        .unwrap();
        assert_eq!(count(&store), 1);
        assert_eq!(store.db.query_row("SELECT server_payload,server_provenance,pending_tombstone FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,bool>(2)?))).unwrap(),(original,source,true));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_imported_unknown_difference_is_an_owed_merge_that_resists_remote_deletion() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"owed-native",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    imported(&mut store, "rule-a", Some(1), true);
    assert!(
        store
            .db
            .query_row("SELECT pending_local_edit=0 FROM url_rules", [], |r| r
                .get::<_, bool>(0))
            .unwrap()
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"owed-delete", false, &[deletion::tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(
        count(&store),
        1,
        "the account-owed merge independently resists deletion"
    );
    assert!(store.db.query_row("SELECT server_payload IS NULL AND server_provenance IS NULL AND reconciled_provenance=2 AND pending_outbound IS NOT NULL AND pending_tombstone=0 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    let h = publication::drain(&mut store, &private, &proof);
    let (a, j) = publication::issue(&mut store, &h, &private, 220);
    assert!(
        j.artifact
            .record()
            .entries
            .iter()
            .all(|e| !e.snapshot.deleted)
    );
    publication::complete(&mut store, a, &j, 3).unwrap();
    assert!(store.db.query_row("SELECT server_provenance=3 AND reconciled_provenance=3 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
