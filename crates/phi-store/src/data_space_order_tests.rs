use super::*;
use crate::values::{MetadataIntentValue, MetadataSeedValue};
use phi_core::metadata_intent::{Field, Seed};

fn command(ids: &[&str], op: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::ReorderSpaces(
            ids.iter()
                .map(|s| LocalSpaceId::new((*s).into()).unwrap())
                .collect(),
        ),
    }
}
fn ordered(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT local_id FROM spaces WHERE visibility=0 ORDER BY display_order,local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn rank(store: &Store<'_, '_>, id: &str) -> Option<SettingValue> {
    let value: Option<MetadataIntentValue> = store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten();
    value.and_then(|v| v.0.get(Field::Rank).cloned())
}
fn dates(store: &Store<'_, '_>) -> Vec<(String, TimestampValue, TimestampValue)> {
    store
        .db
        .prepare("SELECT local_id,created_at,updated_at FROM spaces ORDER BY local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn offline() -> Fixture {
    let f = Fixture::new();
    let db = f.connection();
    for (i, id) in ["a", "b", "c"].iter().enumerate() {
        db.execute(
            "INSERT INTO spaces VALUES(?,'Default','Local','','',?,?,?, ?,0,0)",
            params![
                id,
                i as i64,
                i as i64,
                TimestampValue(date()),
                TimestampValue(date())
            ],
        )
        .unwrap();
    }
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    f
}
#[test]
fn space_order_offline_is_atomic_date_preserving_and_has_exact_replay_and_noop() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let original_dates = dates(&store);
    let c = command(&["c", "a", "b"], 91);
    let result = store.execute_at(store.token(), &c, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    assert_eq!(ordered(&store), ["c", "a", "b"]);
    assert_eq!(dates(&store), original_dates);
    for (id, value) in [("c", "V"), ("a", "k"), ("b", "s")] {
        assert_eq!(rank(&store, id), Some(SettingValue::string(value, 1123)));
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let before = f.scan();
    assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
    assert_eq!(f.scan(), before);
    let clock = store.control.state().unwrap().high_water;
    assert!(matches!(
        store
            .execute_at(store.token(), &command(&["c", "a", "b"], 92), date())
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(store.control.state().unwrap().high_water, clock);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(ordered(&store), ["c", "a", "b"]);
    assert_eq!(dates(&store), original_dates);
    assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
}

#[test]
fn space_order_full_membership_and_owner_checks_run_before_clock_reservation() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (i, ids) in [
        vec![],
        vec!["a", "b"],
        vec!["c", "a", "a"],
        vec!["a", "b", "missing"],
    ]
    .iter()
    .enumerate()
    {
        let before = store.control.state().unwrap();
        assert!(matches!(
            store
                .execute_at(store.token(), &command(ids, 91 + i as u8), date())
                .unwrap(),
            Outcome::Rejected {
                reason: Rejection::InvalidState,
                ..
            }
        ));
        assert_eq!(store.control.state().unwrap(), before);
        assert_eq!(ordered(&store), ["a", "b", "c"]);
    }
    // An unavailable native owner cannot be moved through the strip API.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profiles SET availability=2 WHERE local_id='Default'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let clock = store.control.state().unwrap().high_water;
    assert!(matches!(
        store
            .execute_at(store.token(), &command(&["c", "a", "b"], 100), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::UnavailableOwner,
            ..
        }
    ));
    assert_eq!(store.control.state().unwrap().high_water, clock);
}

#[test]
fn space_order_rolls_back_every_boundary_and_a_late_state_sql_failure() {
    for failure in [
        Some(Failure::Reservation),
        Some(Failure::Row),
        Some(Failure::Intent),
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_order BEFORE INSERT ON space_local_state WHEN NEW.local_id='b' BEGIN SELECT RAISE(ABORT,'second intent'); END").unwrap();
        }
        store.failure = failure;
        let c = command(&["c", "a", "b"], 91);
        assert!(store.execute_at(store.token(), &c, date()).is_err());
        if failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &c, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(ordered(&store), ["c", "a", "b"]);
        assert!(
            rank(&store, "a").is_some()
                && rank(&store, "b").is_some()
                && rank(&store, "c").is_some()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn space_order_retained_unmapped_ties_get_distinct_ranks_and_keep_unknowns() {
    let f = offline();
    let db = f.connection();
    for id in ["a", "b", "c"] {
        let mut e = PhiEntity::decode(&payload(&format!("retired-{id}"), "Local", 1)).unwrap();
        let Some(EntityKind::Space(s)) = &mut e.kind else {
            panic!()
        };
        s.rank.as_mut().unwrap().unknown = vec![0xa0, 6, 9];
        let seed = Seed::from_payload(&e.encode()).unwrap();
        db.execute(
            "INSERT INTO space_local_state VALUES(?,NULL,?,0)",
            params![id, MetadataSeedValue(seed)],
        )
        .unwrap();
    }
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &command(&["c", "b", "a"], 91), date())
        .unwrap();
    let values = [
        rank(&store, "c").unwrap(),
        rank(&store, "b").unwrap(),
        rank(&store, "a").unwrap(),
    ];
    assert_eq!(
        values.iter().map(|v| v.str()).collect::<Vec<_>>(),
        ["V", "k", "s"]
    );
    assert!(
        values
            .iter()
            .all(|v| v.unknown == [0xa0, 6, 9] && v.updated_at_ms == 1123)
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_order_minimal_rank_survives_unrelated_landing_agent_slots_and_exact_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 3);
    let initial = ordered(&store);
    assert_eq!(initial.len(), 3);
    store.commit_lifecycle(|db|{db.execute("INSERT INTO spaces VALUES('agent','Default','Agent Space','#5856D6','emoji:1F916',3,3,?,?,0,0)",params![TimestampValue(date()),TimestampValue(date())])?;Ok(())}).unwrap();
    let desired = [
        initial[2].as_str(),
        "agent",
        initial[0].as_str(),
        initial[1].as_str(),
    ];
    let original_dates = dates(&store);
    store
        .execute_at(store.token(), &command(&desired, 91), date())
        .unwrap();
    assert_eq!(ordered(&store), desired);
    assert_eq!(dates(&store), original_dates);
    assert_eq!(
        rank(&store, &initial[2]),
        Some(SettingValue::string("F", 1123))
    );
    assert!(rank(&store, &initial[0]).is_none() && rank(&store, &initial[1]).is_none());
    assert!(rank(&store, "agent").is_none());
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"unrelated",
            false,
            &[arrival(3, &payload("space-00", "New name", 50))],
        ),
    )
    .unwrap();
    assert_eq!(
        ordered(&store),
        desired,
        "another landing must read outstanding ranks on every participating Space"
    );
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let entry = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.local_claim.as_deref() == Some(initial[2].as_str()))
        .unwrap();
    let Some(EntityKind::Space(s)) = PhiEntity::decode(entry.snapshot.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(s.rank, Some(SettingValue::string("F", 1123)));
    complete(&mut store, a, &results(&sent, 1, 4));
    assert!(rank(&store, &initial[2]).is_none());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(ordered(&store), desired);
}

#[test]
fn space_order_local_ranks_win_in_the_persisted_page_gap_and_late_ack_keeps_later_order() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 3);
    let initial = ordered(&store);
    let h = begin(&mut store, &private, &proof);
    let mut arrivals = (0..25)
        .map(|n| arrival(1, &payload(&format!("before-{n:02}"), "Filler", 1)))
        .collect::<Vec<_>>();
    let mut remote = PhiEntity::decode(&payload("space-02", "Remote", 50)).unwrap();
    let Some(EntityKind::Space(s)) = &mut remote.kind else {
        panic!()
    };
    s.rank = Some(SettingValue::string("z", 50));
    arrivals.push(arrival(3, &remote.encode()));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"rank-gap", false, &arrivals),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",[b"space-02".as_slice()],|r|r.get::<_,bool>(0)).unwrap());
    let mut desired = ordered(&store);
    desired.retain(|id| id != &initial[2]);
    desired.insert(0, initial[2].clone());
    let c = command(&desired.iter().map(String::as_str).collect::<Vec<_>>(), 91);
    store.execute_at(store.token(), &c, date()).unwrap();
    let first = rank(&store, &initial[2]).unwrap();
    assert!(first.updated_at_ms > 50);
    store
        .materialize_sync_spaces(store.token(), &h, 1200)
        .unwrap();
    assert_eq!(ordered(&store), desired);
    assert_eq!(rank(&store, &initial[2]), Some(first));
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let mut later = desired.clone();
    later.reverse();
    store
        .execute_at(
            store.token(),
            &command(&later.iter().map(String::as_str).collect::<Vec<_>>(), 93),
            date(),
        )
        .unwrap();
    let before: Vec<_> = later.iter().map(|id| rank(&store, id)).collect();
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(ordered(&store), later);
    assert_eq!(
        later.iter().map(|id| rank(&store, id)).collect::<Vec<_>>(),
        before
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(ordered(&store), later);
}

#[test]
fn space_order_agent_only_move_keeps_user_ranks_and_clock_exact() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &command(&["c", "a", "b"], 91), date())
        .unwrap();
    store.commit_lifecycle(|db|{db.execute("INSERT INTO spaces VALUES('agent','Default','Agent','#5856D6','emoji:1F916',3,3,?,?,0,0)",params![TimestampValue(date()),TimestampValue(date())])?;Ok(())}).unwrap();
    let before = [rank(&store, "c"), rank(&store, "a"), rank(&store, "b")];
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &command(&["agent", "c", "a", "b"], 92),
            date(),
        )
        .unwrap();
    assert_eq!(ordered(&store), ["agent", "c", "a", "b"]);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert_eq!(
        [rank(&store, "c"), rank(&store, "a"), rank(&store, "b")],
        before
    );
    assert!(rank(&store, "agent").is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_order_does_not_reapply_old_account_role_over_an_unmapped_local_selection() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 2);
    let mapped = ordered(&store)[0].clone();
    let mut c = command(&[], 91);
    c.command = Command::CreateSpace(phi_core::commands::CreateSpace {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        name: "Offline".into(),
        color_hex: "#fff".into(),
        icon_name: "work".into(),
        root_title: "Bookmarks".into(),
        after: None,
    });
    let Outcome::SpaceCreated { id, .. } = store.execute_at(store.token(), &c, date()).unwrap()
    else {
        panic!()
    };
    for (op, local) in [(92, mapped.as_str()), (93, id.as_str())] {
        let mut c = command(&[], op);
        c.command = Command::SetDefaultSpace(LocalSpaceId::new(local.into()).unwrap());
        store.execute_at(store.token(), &c, date()).unwrap();
    }
    assert_eq!(store.current_default_space(store.token()).unwrap(), id);
    let before: Vec<u8> = store
        .db
        .query_row(
            "SELECT stand_in FROM setting_values WHERE key='PhiDefaultSpaceUuid'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut ids = ordered(&store);
    ids.reverse();
    store
        .execute_at(
            store.token(),
            &command(&ids.iter().map(String::as_str).collect::<Vec<_>>(), 94),
            date(),
        )
        .unwrap();
    assert_eq!(store.current_default_space(store.token()).unwrap(), id);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT stand_in FROM setting_values WHERE key='PhiDefaultSpaceUuid'",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        before
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
