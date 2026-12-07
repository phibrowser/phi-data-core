use super::*;

#[test]
fn rule_tail_extreme_native_date_cannot_block_an_exact_live_ack() {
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
            b"extreme",
            false,
            &[
                arrival(1, &rule("rule-a", "incognito-space", "a.test", false, 100)),
                arrival(
                    1,
                    &rule("rule-b", "incognito-space", "a.test", true, i64::MAX - 1),
                ),
            ],
        ),
    )
    .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT ask=1 AND content_stamp=? AND target_stamp=100 FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[i64::MAX-1],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(store.control.state().unwrap().high_water, i64::MAX);
    let (a, j) = publication::issue(&mut store, &h, &private, 215);
    assert!(
        j.artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.identity == b"rule-b" && e.snapshot.deleted)
    );
    publication::complete(&mut store, a, &j, 2).unwrap();
    // A synthetic retained dirty flag exercises the conservative clearing
    // boundary independently from the normal M2 no-local-edit predicate.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE url_rules SET pending_local_edit=1 WHERE sync_uuid=CAST('rule-a' AS BLOB)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let (a, j) = publication::issue(&mut store, &h, &private, 225);
    assert!(
        j.artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.identity == b"rule-a" && !e.snapshot.deleted)
    );
    // A Date mirror outside native Int64 conversion grants no dirty-flag clear,
    // but the accepted transport association must still settle atomically.
    publication::complete(&mut store, a, &j, 2).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_local_edit=1 FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(store.db.query_row("SELECT server_version=2 AND server_payload=reconciled_payload AND pending_outbound IS NULL FROM entity_cursors WHERE kind=5 AND identity=CAST('rule-a' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        journal::read(&store.db, j.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::Processed
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([235; 16]),
                &private
            )
            .unwrap(),
        sync::publish::Preparation::NoChange
    ));
    assert!(store.db.query_row("SELECT ask=1 AND content_stamp=? AND pending_local_edit=0 FROM url_rules WHERE sync_uuid=CAST('rule-a' AS BLOB)",[i64::MAX-1],|r|r.get::<_,bool>(0)).unwrap());
}
