//! M4 review fixes, G2 follower (2026-11-04), review R-g2-3: a live Pin edit
//! the service rejected (gate kept) and a held newer peer version of the same
//! Pin while a Profile choice is pending. The reference is the same input
//! under the stable scope. Synthetic temporary Stores only.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};

fn ledger(db: &Connection) -> Vec<(i64, i64, i64, Option<i64>)> {
    db.prepare("SELECT server_version,reason,disposition,resolved_by_version FROM unreadable_arrivals WHERE inferred_kind=4 ORDER BY server_version")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn source_row(db: &Connection, id: &LocalTabId) -> (String, String, Option<Vec<u8>>) {
    db.query_row(
        "SELECT title,url,content_intent FROM tab_rows WHERE local_id=?",
        [id.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}

/// The stable-scope reference lands the newer version automatically: the
/// cursor takes it as its next CAS base, the rejected edit stays owed and its
/// rejection gate is kept. With the choice pending, the follower lands the
/// held version through that same page landing immediately before Apply and
/// applies on its first Wake (never `LocalRecovery`, never Cancel). The App
/// source row, its cursor, the rejection and the raw ledger equal the stable
/// reference; reopen is byte-stable and the gate survives it.
#[test]
fn rg2_rejected_update_and_held_newer_version_apply_like_the_stable_scope() {
    let run = |pending: bool| {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("live-scope", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let id = LocalTabId::new(local(&store.db, "live-scope")).unwrap();
        edit(&mut store, "live-scope", 205);
        let h = empty_round(&mut store, &private, &proof);
        let (attempt, original) = issue(&mut store, &h, &private, 210);
        complete(&mut store, attempt, &original, 1, 4).unwrap();
        let entity = original.artifact.record().entries[0].snapshot.key.clone();
        let rejection = crate::data::sync::capture_rejection(&store.db, &entity).unwrap();
        assert!(rejection.is_some());
        let apply = pending.then(|| scope_request(&mut store, phi_core::pins::Scope::Profile, 242));
        let proof = fresh(&mut store, &private);
        land(
            &mut store,
            &private,
            &proof,
            b"newer",
            &[arrival(2, &pin("live-scope", "", "R", 300))],
        );
        if pending {
            let progress = store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            if let Progress::Waiting(w) = &progress {
                assert!(!w.dependencies.contains(&Dependency::LocalRecovery));
            }
            assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, phi_core::pins::Scope::Profile);
        }
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after", &[]);
        let kept = crate::data::sync::capture_rejection(&store.db, &entity).unwrap();
        assert_eq!(
            kept, rejection,
            "pending={pending}: the gate stays with the edit"
        );
        let state = (
            source_row(&store.db, &id),
            store
                .db
                .query_row(
                    "SELECT server_id,server_version,server_payload,reconciled_payload,pending_outbound,local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                    [key("live-scope")],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Option<Vec<u8>>>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, Option<Vec<u8>>>(4)?,
                            r.get::<_, Option<String>>(5)?,
                        ))
                    },
                )
                .unwrap(),
            ledger(&store.db),
        );
        if let Some(apply) = apply {
            let scan = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(f.scan(), scan, "reopen is byte-stable");
            assert_eq!(
                crate::data::sync::capture_rejection(&store.db, &entity).unwrap(),
                rejection
            );
            assert_eq!(
                store
                    .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
                    .unwrap(),
                Progress::Stable
            );
            assert!(matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected { .. }
            ));
        }
        state
    };
    let reference = run(false);
    assert_eq!(
        reference.1.1, 2,
        "the stable scope takes the newer version as its CAS base"
    );
    assert!(reference.1.4.is_some(), "the rejected edit stays owed");
    assert_eq!(run(true), reference);
}
