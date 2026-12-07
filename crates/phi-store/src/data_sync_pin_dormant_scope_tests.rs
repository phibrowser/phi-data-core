//! A dormant Pin copy parked for another pinned-tab scope (Mac
//! `parkedForScope`) lands and becomes live once the actual scope changes to
//! its scope; until then it is not held work.
use super::initial::scope_request;
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};

fn raw_pins(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND inferred_kind=4 AND disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn pin_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
            r.get(0)
        })
        .unwrap()
}

#[test]
fn a_dormant_copy_lands_live_after_the_scope_changes_to_its_scope() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let profile = metadata_tests::mapped(&store).0;
    let raw = super::super::orphan_tests::owned("dormant-copy", PinOwner::Profile(profile.clone()));

    // Stable App scope: the Profile-owned copy parks raw and is not held work.
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(b"dormant-copy", false, &[arrival(1, &raw)]),
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert_eq!(raw_pins(&store), 1);
    assert_eq!(pin_rows(&store), 0);

    // The local choice moves to Profile scope and the follower applies it.
    scope_request(&mut store, phi_core::pins::Scope::Profile, 236);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, phi_core::pins::Scope::Profile);
    assert!(state.pending.is_none());

    // The next page lands the copy as a live row with its exact envelope.
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(&mut store, &h, &private, &page(b"after-apply", false, &[])).unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let check = |store: &Store<'_, '_>| {
        assert_eq!(raw_pins(store), 0);
        assert_eq!(pin_rows(store), 1);
        let key = phi_core::pin_identity::Key::new(
            "dormant-copy".into(),
            PinOwner::Profile(profile.clone()),
        )
        .unwrap()
        .encode();
        let (server, claim): (Vec<u8>, Option<String>) = store
            .db
            .query_row(
                "SELECT server_payload,local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(server, raw);
        let owner: i64 = store
            .db
            .query_row(
                "SELECT pin_owner_kind FROM tab_rows WHERE local_id=?",
                [claim.unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(owner, 1);
    };
    check(&store);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    check(&store);
}
