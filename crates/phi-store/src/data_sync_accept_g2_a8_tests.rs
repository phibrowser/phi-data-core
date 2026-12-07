//! M4 acceptance G2.10 (design-review A8): scope X -> Y -> X after an
//! uncertain commit response. Registered under the initial-reservation scope
//! suite to reuse its unsent and dispatched first-publication fixtures.
use super::*;

fn kind31(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Issues the next requests of a round. Settings requests (the cancelled
/// choice's register) are acknowledged at their base version + 1; the first
/// Pin request is returned unacknowledged.
fn retry_pin_request(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> (publish::Attempt, journal::Journal) {
    for operation in 215..240u8 {
        let prepared = match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => p,
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => panic!("retry: {other:?}"),
        };
        let attempt = store
            .issue_sync_commit(store.token(), prepared, private)
            .unwrap();
        let j = store
            .db
            .prepare("SELECT batch_uuid FROM prepared_batches WHERE status=1")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|b| {
                journal::read(
                    &store.db,
                    BatchId::from_bytes(b.unwrap().try_into().unwrap()),
                )
                .unwrap()
                .unwrap()
            })
            .find(|j| j.artifact.record().exact_request == attempt.body())
            .unwrap();
        if j.artifact.record().entries[0].snapshot.key.kind == Kind::Pin {
            return (attempt, j);
        }
        assert!(
            j.artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.key.kind == Kind::Settings)
        );
        let outcomes: Vec<_> = j
            .artifact
            .record()
            .entries
            .iter()
            .map(|e| {
                (
                    u64::try_from(e.snapshot.base_server_version).unwrap() + 1,
                    1,
                )
            })
            .collect();
        complete_outcomes(store, attempt, &j, &outcomes).unwrap();
    }
    panic!("no Pin retry")
}

/// The first publication of a split Pin pair is dispatched and its reply is
/// lost. A scope choice is made while that outcome is unknown; Apply is
/// refused without writes (the request owner settles first), and Cancel
/// returns to the actual scope. Rows and cursors are unchanged, no kind-31
/// proof exists, and the Store mounts. After remount the retry is the
/// byte-identical original request, and its ACK binds the original
/// first-publication identities to the original local rows.
#[test]
fn accept_g2_a8_cancel_after_an_uncertain_response_keeps_the_first_publication_identity() {
    for try_apply_first in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _, ids, _, reservation) = prepared(&mut store, true);
        // Dispatched; the reply is lost.
        drop(
            store
                .issue_sync_commit(store.token(), reservation, &private)
                .unwrap(),
        );
        let original = journal::read(&store.db, BatchId::from_bytes([210; 16]))
            .unwrap()
            .unwrap();
        let cursors = cursor_images(&store.db);
        let rows = source_images(&store.db, &ids);
        let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        if try_apply_first {
            let refused = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(refused, Outcome::Rejected { .. }),
                "unknown outcome owns the reservation: {refused:?}"
            );
            assert_eq!(cursor_images(&store.db), cursors);
            assert_eq!(source_images(&store.db, &ids), rows);
            assert_eq!(kind31(&store), 0);
        }
        let Command::ApplyPinScope(pending) = &apply.command else {
            panic!()
        };
        let cancel = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([245; 16]),
            expected_revision: None,
            command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                transition: pending.transition,
                desired_revision: pending.desired_revision,
            }),
        };
        let cancelled = store.execute_at(store.token(), &cancel, date()).unwrap();
        assert!(
            matches!(cancelled, Outcome::Changed(_)),
            "try_apply_first={try_apply_first}: {cancelled:?}"
        );
        let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(after.actual, before.actual);
        assert!(after.pending.is_none());
        assert_eq!(after.generation.get(), before.generation.get() + 1);
        assert_eq!(cursor_images(&store.db), cursors);
        assert_eq!(source_images(&store.db, &ids), rows);
        assert_eq!(kind31(&store), 0, "a return to actual needs no proof");
        drop(store);
        // The lost reply is recovered on a new mount, exactly as sent.
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), Some(after));
        let proof = fresh(&mut store, &private);
        let h = empty_round(&mut store, &private, &proof);
        let (attempt, retry) = retry_pin_request(&mut store, &h, &private);
        assert_eq!(retry.artifact.record(), original.artifact.record());
        assert_eq!(attempt.body(), original.artifact.request().body());
        complete(&mut store, attempt, &original, 1, 1).unwrap();
        for entry in &original.artifact.record().entries {
            let claim: Option<String> = store
                .db
                .query_row(
                    "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=? AND server_version=1",
                    [&entry.snapshot.key.identity],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                claim, entry.snapshot.local_claim,
                "try_apply_first={try_apply_first}: first-publication identity kept"
            );
        }
        assert_eq!(source_images(&store.db, &ids).len(), ids.len());
        assert_eq!(kind31(&store), 0);
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan);
        assert_eq!(
            store.execute_at(store.token(), &cancel, date()).unwrap(),
            cancelled
        );
    }
}

/// Non-Pin X -> Y -> X: the only in-flight first publication is the Settings
/// scope register, dispatched with a lost reply. The Store then converts
/// App -> Profile -> App with no Pin rows. Each Apply writes exactly one
/// kind-31 proof (two in total; the return needs no extra proof), the Store
/// remounts, and the lost request retries byte-identically before any newer
/// Settings intent is published.
#[test]
fn accept_g2_a8_non_pin_round_trip_after_an_uncertain_settings_response() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = empty_round(&mut store, &private, &proof);
    let Preparation::Ready(prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([250; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("first Settings publication")
    };
    drop(
        store
            .issue_sync_commit(store.token(), prepared, &private)
            .unwrap(),
    );
    let batch: Vec<u8> = store
        .db
        .query_row(
            "SELECT batch_uuid FROM prepared_batches WHERE status=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let batch = BatchId::from_bytes(batch.try_into().unwrap());
    let original = journal::read(&store.db, batch).unwrap().unwrap();
    assert!(
        original
            .artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.key.kind == Kind::Settings)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        0,
        "no Pin rows"
    );
    let start = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    for (target, operation) in [
        (phi_core::pins::Scope::Profile, 242),
        (phi_core::pins::Scope::App, 236),
    ] {
        let apply = scope_request(&mut store, target, operation);
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "{target:?}: {outcome:?}"
        );
    }
    let back = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(back.actual, start.actual);
    assert!(back.pending.is_none());
    assert_eq!(back.generation.get(), start.generation.get() + 2);
    assert_eq!(kind31(&store), 2, "one proof per Apply, none extra");
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), Some(back));
    let proof = fresh(&mut store, &private);
    let h = empty_round(&mut store, &private, &proof);
    let Preparation::Ready(prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([251; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("lost Settings request retry")
    };
    let attempt = store
        .issue_sync_commit(store.token(), prepared, &private)
        .unwrap();
    assert_eq!(attempt.body(), original.artifact.request().body());
    let retried = journal::read(&store.db, batch).unwrap().unwrap();
    assert_eq!(retried.artifact.record(), original.artifact.record());
    assert_eq!(kind31(&store), 2);
}
