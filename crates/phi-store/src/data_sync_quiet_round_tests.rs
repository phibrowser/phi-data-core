//! A round whose steps change nothing that a snapshot shows names no family
//! (finding 3 of the replica witnesses, fixed 2026-11-23). The consumers of a
//! remote deletion (a rule's, a Pin's and a Space's tombstone) finish it
//! again when a later page brings it again; they no longer rewrite rows that
//! already hold its result, so such a page counts no family. The runtime
//! witnesses are `a_round_after_a_rule_deletion_names_no_family`,
//! `..._pane_deletion_...` and `..._space_deletion_...`.
use super::every_kind::*;
use super::*;

/// A pull round to its end on `store`, with no commit: the families that
/// its steps counted.
fn quiet_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &Service,
) -> Vec<crate::data::read::Family> {
    let _ = store.take_round_changes(store.token()).unwrap();
    let h = replica::pull(store, private, server, 25);
    let now = store.sync_session.observed_time();
    store.end_sync_round(store.token(), &h, now).unwrap();
    store.take_round_changes(store.token()).unwrap().to_vec()
}

#[test]
fn pages_that_bring_finished_deletions_again_change_no_family() {
    let fa = Fixture::new_replica("account", [201; 16]);
    let fb = Fixture::new_replica("account", [202; 16]);
    for f in [&fa, &fb] {
        let db = f.connection();
        db.execute_batch(
            "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
        )
        .unwrap();
        fixture_pin_scope(&db, 0).unwrap();
        let v = phi_core::wire::SettingValue {
            value: Some(phi_core::wire::Scalar::Bool(false)),
            ..Default::default()
        };
        db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    }
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let ka = replica::initialize(&mut a, 211);
    let kb = replica::initialize(&mut b, 212);
    for st in [&mut a, &mut b] {
        seed_ordinary(st);
    }
    let mut server = Service::default();
    server.seed_profile(&a);
    server.seed(
        commits::Kind::Profile,
        &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
    );
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    let mut ops = Operations::default();
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let seeded: Vec<u8> =
        a.db.query_row(
            "SELECT identity FROM entity_cursors WHERE kind=2",
            [],
            |r| r.get(0),
        )
        .unwrap();

    // A makes a bookmark, a Pin and a rule of each name, and a Space; B
    // deletes the first of each kind and the Space.
    let locals = create(&mut a, &mut ops, &seeded);
    let created = create_space(&mut a, &mut ops);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    let ids = resolve(&a, &locals);
    let space = space_identity(&a, &created);
    delete(&mut b, &mut ops, &ids, 0, 2_000_000);
    delete_space(&mut b, &mut ops, &space);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
    assert_eq!(local(&a, &ids, 0), [None, None, None]);

    // Every later page brings the finished deletions again; a round of pulls
    // on either device counts no family, also the second time.
    for _ in 0..2 {
        assert_eq!(quiet_round(&mut a, &ka, &server), []);
        assert_eq!(quiet_round(&mut b, &kb, &server), []);
    }
}
