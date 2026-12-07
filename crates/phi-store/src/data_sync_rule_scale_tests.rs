use super::*;

#[test]
fn rule_transfer_large_fan_in_rereads_the_winner_and_preserves_exact_order() {
    for n in [64, 256] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let names: Vec<_> = (0..n).map(|i| format!("rule-{i:04}")).collect();
        let mut entries: Vec<_> = names
            .iter()
            .map(|id| arrival(1, &rule(id, "incognito-space", "same.test", false, 100)))
            .collect();
        entries.push(arrival(
            1,
            &rule("target", "incognito-space", "same.test", false, 100),
        ));
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"large-fan-in", false, &entries),
        )
        .unwrap();
        let edits = names
            .iter()
            .enumerate()
            .map(|(i, id)| rules::Edit {
                id: deletion::row(&store, id),
                content: Some(Content {
                    host: format!("edit-{i:04}.test"),
                    path: Some("/".into()),
                    ask: true,
                }),
                target: None,
                index: None,
            })
            .collect();
        deletion::change(
            &mut store,
            234,
            rules::Request {
                edits,
                ..Default::default()
            },
        );
        let stamp: i64 = store
            .db
            .query_row(
                "SELECT content_stamp FROM url_rules WHERE sync_uuid=CAST('rule-0000' AS BLOB)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let rank =
            crate::data::rules::effective_rank(&store.db, deletion::row(&store, "target").as_str())
                .unwrap();
        let tombs: Vec<_> = names.iter().rev().map(|id| deletion::tomb(id, 2)).collect();
        let h = begin(&mut store, &private, &proof);
        let started = std::time::Instant::now();
        finish(
            &mut store,
            &h,
            &private,
            &page(b"fan-in-complete", false, &tombs),
        )
        .unwrap();
        eprintln!(
            "Rule alpha fan-in sources={n}, elapsed_ms={}",
            started.elapsed().as_millis()
        );
        assert_eq!(count(&store), 1);
        assert!(store.db.query_row("SELECT host='edit-0000.test' AND content_stamp=? AND pending_local_edit=1 FROM url_rules WHERE sync_uuid=CAST('target' AS BLOB)",[stamp],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            crate::data::rules::effective_rank(&store.db, deletion::row(&store, "target").as_str())
                .unwrap(),
            rank
        );
        assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=5 AND deleted_at_ms IS NOT NULL AND pending_tombstone=0",[],|r|r.get::<_,i64>(0)).unwrap(),n);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
