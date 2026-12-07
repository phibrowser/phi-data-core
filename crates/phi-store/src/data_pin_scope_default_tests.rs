use super::*;
fn reserved_fixture(scope: i64) -> Fixture {
    let f = fixture(if scope == 2 { 3 } else { scope });
    f.connection().execute("INSERT INTO spaces SELECT 'default-space',profile_id,'Default',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    f
}
#[test]
fn reserved_space_scope_all_six_directions_keep_sources_assets_and_typed_default_targets() {
    for (source, source_number) in [(Scope::App, 0), (Scope::Profile, 1), (Scope::Space, 2)] {
        for target in [Scope::Space, Scope::App, Scope::Profile] {
            if source == target {
                continue;
            }
            let f = reserved_fixture(source_number);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = images(&store);
            let (choice, result) = choose(&mut store, target, 181);
            let apply = application(&choice, &result, 182);
            let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(outcome, Outcome::Changed(_)),
                "{source:?}->{target:?}: {outcome:?}"
            );
            let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(
                (scope.actual, scope.desired, scope.generation.get()),
                (target, target, 5)
            );
            assert!(scope.pending.is_none());
            for (id, image) in before {
                assert_eq!(images(&store)[&id].comparable, image.comparable);
            }
            if target == Scope::Space {
                assert_eq!(store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND pin_owner_id='default-space' AND space_ref_kind=0 AND space_id IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),1);
            }
            // A v7 body with bindings, recorded in the A27 owner-identity
            // order: the v22 wrapper around it.
            let (format, evidence): (i64, Vec<u8>) = store
                .db
                .query_row(
                    "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(format, 22);
            assert!(
                crate::data::tests::v22_body(&evidence)
                    .starts_with(b"phi-pin-scope-conversion-v7\0")
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let after = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                outcome
            );
            assert_eq!(f.scan(), after);
        }
    }
}

#[test]
fn reserved_space_scope_rolls_back_rows_assets_and_history_or_recovers_exact_commit() {
    for failure in (0..=8).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = reserved_fixture(0);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Space, 181);
        let request = application(&choice, &result, 182);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31 AND format_version=22 AND substr(evidence,38,28)=CAST('phi-pin-scope-conversion-v7'||char(0) AS BLOB)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn reserved_scope_history_cannot_acquire_a_remote_decision_by_rehashing_the_presence_suffix() {
    let f = reserved_fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Space, 181);
    store
        .execute_at(store.token(), &application(&choice, &result, 182), date())
        .unwrap();
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw.pop(), Some(0));
    raw.push(1);
    raw.extend([7; 32]);
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
            params![raw, digest.as_slice()],
        )
        .unwrap();
    let before = f.scan();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}
