use super::*;

#[test]
fn historical_v2_variants_remain_readable_without_a_reference_stamp() {
    let f = variant_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::App, 217);
    let apply = application(&choice, &result, 218);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw.pop(), Some(0));
    raw[..b"phi-pin-scope-conversion-v2\0".len()].copy_from_slice(b"phi-pin-scope-conversion-v2\0");
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store.db.execute("UPDATE lifecycle_journals SET format_version=2,evidence=?,decision_digest=? WHERE kind=31",params![raw,digest.as_slice()]).unwrap();
    let before = images(&store);
    validate_local_subset(&store.db).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
    assert_eq!(images(&store), before);
}

#[test]
fn reference_stamp_and_unknown_fields_survive_clock_saturation() {
    let f = split_variant_fixture(true);
    let db = f.connection();
    for id in ["pin-a", "peer-a", "other-pin", "peer-b"] {
        let mut intent = db
            .query_row(
                "SELECT content_intent FROM tab_rows WHERE local_id=?",
                [id],
                |r| r.get::<_, ContentIntentValue>(0),
            )
            .unwrap()
            .0;
        let value = intent.get(Field::SplitPartner).unwrap().str().to_string();
        intent
            .edit(Field::SplitPartner, value, i64::MAX, None)
            .unwrap();
        db.execute(
            "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
            params![ContentIntentValue(intent), id],
        )
        .unwrap();
    }
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::App, 219);
    let apply = application(&choice, &result, 220);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)));
    assert_eq!(store.control.state().unwrap().high_water, i64::MAX);
    for i in [2, 3] {
        let id = phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, i);
        let value = store
            .db
            .query_row(
                "SELECT content_intent FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, ContentIntentValue>(0),
            )
            .unwrap()
            .0;
        assert_eq!(
            value.get(Field::SplitPartner).unwrap().updated_at_ms,
            i64::MAX
        );
        assert_eq!(
            value.get(Field::SplitPartner).unwrap().unknown,
            vec![0x78, 19]
        );
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}

#[test]
fn scope_reference_output_and_clock_proof_are_rechecked_after_checksum_replacement() {
    for corruption in 0..4 {
        let f = split_variant_fixture(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 221);
        let apply = application(&choice, &result, 222);
        store.execute_at(store.token(), &apply, date()).unwrap();
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let end = raw.len();
        assert_eq!(raw[end - 9], 1);
        let mut version = 3;
        match corruption {
            0 => raw[end - 8..].copy_from_slice(&82i64.to_be_bytes()),
            1 => raw[end - 8..].copy_from_slice(&i64::MAX.to_be_bytes()),
            2 => {
                raw.truncate(end - 8);
                raw[end - 9] = 0;
            }
            3 => {
                raw.truncate(end - 9);
                raw[..b"phi-pin-scope-conversion-v2\0".len()]
                    .copy_from_slice(b"phi-pin-scope-conversion-v2\0");
                version = 2;
            }
            _ => unreachable!(),
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store.db.execute("UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=31",params![version,raw,digest.as_slice()]).unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&store.db).is_err(), "{corruption}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn reference_conversion_rolls_back_data_but_never_reuses_a_failed_clock_reservation() {
    let points = (0..=18).map(Failure::PinScope).chain([
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]);
    for failure in points {
        let f = split_variant_fixture(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 223);
        let apply = application(&choice, &result, 224);
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        let reserved = store.control.state().unwrap().high_water;
        assert!(reserved > high);
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)));
        if failure == Failure::Commit {
            assert_eq!(store.control.state().unwrap().high_water, reserved);
        } else {
            assert!(store.control.state().unwrap().high_water > reserved);
        }
        assert_eq!(images(&store).len(), 8);
        validate_local_subset(&store.db).unwrap();
    }
}

#[test]
fn scope_reference_process_exit_retains_the_clock_and_exact_committed_intent() {
    for phase in ["uncommitted", "committed"] {
        let f = split_variant_fixture(true);
        let (apply, before, high) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, result) = choose(&mut store, Scope::App, 161);
            (
                application(&choice, &result, 162),
                f.scan(),
                store.control.state().unwrap().high_water,
            )
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::actual_scope_conversion_crash_child",
                "--nocapture",
            ])
            .env("PHI_SCOPE_CRASH_DIR", &f.dir)
            .env("PHI_SCOPE_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let reserved = store.control.state().unwrap().high_water;
        assert!(reserved > high);
        let committed = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if phase == "committed" {
            assert_eq!(f.scan().digest(), committed.digest());
            assert_eq!(store.control.state().unwrap().high_water, reserved);
        } else {
            assert!(store.control.state().unwrap().high_water > reserved);
        }
        assert_eq!(images(&store).len(), 8);
        validate_local_subset(&store.db).unwrap();
    }
}
