use super::*;
#[path = "data_pin_scope_origin_tests.rs"]
mod origins;
#[path = "data_pin_scope_match_tests.rs"]
mod page_matches;
#[path = "data_pin_scope_reference_tests.rs"]
mod reference;
#[path = "data_pin_scope_seeded_tests.rs"]
mod seeded;
fn variant_fixture() -> Fixture {
    variant_fixture_in(fixture(1))
}
fn variant_fixture_in(f: Fixture) -> Fixture {
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(
        &db,
        "other-pin",
        "00000000-0000-0000-0000-000000000000",
        0,
        Some("Other"),
    );
    let mut value = intents(&db);
    value
        .edit(Field::Title, "second variant".into(), 81, None)
        .unwrap();
    db.execute("UPDATE tab_rows SET title='second variant',content_stamp=81,content_intent=? WHERE local_id='other-pin'", [ContentIntentValue(value)]).unwrap();
    db.execute(
        "INSERT INTO tab_assets VALUES('other-pin',1,0,x'010203',NULL,NULL)",
        [],
    )
    .unwrap();
    drop(db);
    f
}
#[test]
fn local_scope_variants_preserve_all_content_and_assets_through_reopen_and_retry() {
    let f = variant_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let after = images(&store);
    assert_eq!(after.len(), 4);
    for image in before.values() {
        assert_eq!(after[image.row.as_str()], *image);
    }
    let target: Vec<(String, Vec<u8>, String)> = store.db.prepare("SELECT local_id,pin_lineage,title FROM tab_rows WHERE pin_owner_kind=0 ORDER BY local_index").unwrap().query_map([], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().map(Result::unwrap).collect();
    assert_eq!(target.len(), 2);
    assert_eq!(target[0].1, b"00000000-0000-0000-0000-000000000000");
    assert_eq!(target[1].1, b"31244946-3f53-b84e-cc83-2960d660e534");
    assert_eq!(after[&target[0].0].comparable, before["pin-a"].comparable);
    assert_eq!(
        after[&target[1].0].comparable,
        before["other-pin"].comparable
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(images(&store), after);
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(images(&store), after);
}

#[test]
fn multiple_spaces_can_preserve_variants_under_an_unmapped_profile() {
    let f = variant_fixture();
    let db = f.connection();
    db.execute("INSERT INTO spaces SELECT 'home',profile_id,'Home',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    db.execute(
        "UPDATE data_settings SET actual_pin_scope=2,desired_pin_scope=2",
        [],
    )
    .unwrap();
    db.execute("UPDATE tab_rows SET pin_owner_kind=2,profile_id='Default',space_ref_kind=1,space_id=CASE local_id WHEN 'pin-a' THEN 'work' ELSE 'home' END,pin_owner_id=CASE local_id WHEN 'pin-a' THEN 'work' ELSE 'home' END WHERE row_kind=3",[]).unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::Profile, 215);
    let apply = application(&choice, &result, 216);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(images(&store).len(), 4);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE pin_owner_kind=1 AND pin_owner_id='Default'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(store.db.query_row("SELECT (SELECT count(*) FROM profile_mappings)+(SELECT count(*) FROM space_mappings)+(SELECT count(*) FROM entity_cursors WHERE kind=4)",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    let after = images(&store);
    for (id, image) in before {
        assert_eq!(after[&id], image);
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(images(&store), after);
}

fn split_variant_fixture(pending_link: bool) -> Fixture {
    let f = variant_fixture();
    let db = f.connection();
    copy(&db, "peer-a", "peer", 1, Some("Default"));
    copy(&db, "peer-b", "peer", 1, Some("Other"));
    let mut value = intents(&db);
    value
        .edit(Field::Title, "different peer".into(), 81, None)
        .unwrap();
    db.execute("UPDATE tab_rows SET title='different peer',content_stamp=81,content_intent=? WHERE local_id='peer-b'", [ContentIntentValue(value)]).unwrap();
    for (id, partner, lineage) in [
        ("pin-a", "peer-a", "peer"),
        ("peer-a", "pin-a", "00000000-0000-0000-0000-000000000000"),
        ("other-pin", "peer-b", "peer"),
        (
            "peer-b",
            "other-pin",
            "00000000-0000-0000-0000-000000000000",
        ),
    ] {
        db.execute(
            "UPDATE tab_rows SET split_partner=? WHERE local_id=?",
            params![partner, id],
        )
        .unwrap();
        if pending_link {
            let mut value = db
                .query_row(
                    "SELECT content_intent FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| r.get::<_, ContentIntentValue>(0),
                )
                .unwrap()
                .0;
            value
                .edit(
                    Field::SplitPartner,
                    lineage.into(),
                    82,
                    Some(&wire::SettingValue {
                        unknown: vec![0x78, 19],
                        ..Default::default()
                    }),
                )
                .unwrap();
            db.execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                params![ContentIntentValue(value), id],
            )
            .unwrap();
        }
    }
    drop(db);
    f
}
#[test]
fn derived_split_components_remap_links_and_preserve_all_other_fields() {
    for pending_link in [false, true] {
        let f = split_variant_fixture(pending_link);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = images(&store);
        let (choice, result) = choose(&mut store, Scope::App, 213);
        let apply = application(&choice, &result, 214);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        let after = images(&store);
        assert_eq!(after.len(), 8);
        let stamp = store.control.state().unwrap().high_water;
        assert!(stamp > 82);
        for (i, source) in ["pin-a", "peer-a", "other-pin", "peer-b"]
            .iter()
            .enumerate()
        {
            let id =
                phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, i as u64);
            let partner = phi_core::ids::generate_local_tab_id(
                store.token.store,
                choice.operation,
                (i ^ 1) as u64,
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [id.as_str()],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                partner.as_str()
            );
            assert_eq!(after[*source], before[*source]);
            if i < 2 {
                assert_eq!(after[id.as_str()].comparable, before[*source].comparable);
            } else {
                let old = pin_evidence::decode_original(&before[*source].original).unwrap();
                let new = pin_evidence::decode_original(&after[id.as_str()].original).unwrap();
                for (a, b) in old.pin().iter().zip(new.pin()) {
                    if [
                        4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 18, 19, 20, 22, 26, 27, 28, 29, 31, 36,
                        37,
                    ]
                    .contains(&a.id())
                    {
                        assert_eq!(a.value(), b.value(), "{}", a.id());
                    }
                }
                let intent = store
                    .db
                    .query_row(
                        "SELECT content_intent FROM tab_rows WHERE local_id=?",
                        [id.as_str()],
                        |r| r.get::<_, ContentIntentValue>(0),
                    )
                    .unwrap()
                    .0;
                let original = store
                    .db
                    .query_row(
                        "SELECT content_intent FROM tab_rows WHERE local_id=?",
                        [*source],
                        |r| r.get::<_, ContentIntentValue>(0),
                    )
                    .unwrap()
                    .0;
                for field in [Field::Title, Field::Url] {
                    assert_eq!(intent.get(field), original.get(field));
                }
                let link = intent.get(Field::SplitPartner).unwrap();
                let lineage: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                        [partner.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(link.str().as_bytes(), lineage);
                assert_eq!(link.updated_at_ms, stamp);
                assert_eq!(
                    link.unknown,
                    if pending_link { vec![0x78, 19] } else { vec![] }
                );
            }
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
    }
}

// Walk only the existing v1 frames; do not use the implementation decoder to
// manufacture the expected compatibility boundary or validate corrupt records.
fn provenance_offset(raw: &[u8]) -> usize {
    fn count(raw: &[u8], at: &mut usize) -> usize {
        let n = u64::from_be_bytes(raw[*at..*at + 8].try_into().unwrap()) as usize;
        *at += 8;
        n
    }
    fn field(raw: &[u8], at: &mut usize) {
        let n = count(raw, at);
        *at += n;
        assert!(*at <= raw.len());
    }
    let mut at = b"phi-pin-scope-conversion-v2\0".len() + 16 + 16 + 32;
    let expected = raw[at];
    at += 1 + if expected == 1 { 8 } else { 0 };
    at += 8 + 8 + 16;
    field(raw, &mut at);
    for _ in 0..count(raw, &mut at) {
        field(raw, &mut at);
    }
    for _ in 0..count(raw, &mut at) {
        field(raw, &mut at);
        field(raw, &mut at);
    }
    for _ in 0..2 {
        for _ in 0..count(raw, &mut at) {
            field(raw, &mut at);
        }
    }
    at
}
#[test]
fn scope_allocation_provenance_is_recomputed_even_with_a_valid_replacement_digest() {
    for corrupt in 0..6 {
        let f = variant_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 203);
        let apply = application(&choice, &result, 204);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let offset = provenance_offset(&raw);
        let mut version = 3;
        match corrupt {
            0 => {
                let end = raw.len();
                raw[end - 2] = 2;
            }
            1 => {
                let end = raw.len();
                raw[end - 10..end - 2].copy_from_slice(&2u64.to_be_bytes());
            }
            2 => {
                raw[offset + 8..offset + 16].copy_from_slice(&1u64.to_be_bytes());
            }
            3 => {
                let needle = b"Other";
                let n = raw[offset..]
                    .windows(needle.len())
                    .position(|b| b == needle)
                    .unwrap()
                    + offset;
                raw[n..n + 5].copy_from_slice(b"Wrong");
            }
            4 => {
                raw.truncate(offset);
                raw[..b"phi-pin-scope-conversion-v1\0".len()]
                    .copy_from_slice(b"phi-pin-scope-conversion-v1\0");
                version = 1;
            }
            5 => raw.push(0),
            _ => unreachable!(),
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store.db.execute("UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=31",params![version,raw,digest.as_slice()]).unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&store.db).is_err(), "{corrupt}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corrupt}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}
#[test]
fn historical_v1_scope_receipts_remain_readable_without_variant_authority() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 205);
    let apply = application(&choice, &result, 206);
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    raw.truncate(provenance_offset(&raw));
    raw[..b"phi-pin-scope-conversion-v1\0".len()].copy_from_slice(b"phi-pin-scope-conversion-v1\0");
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store.db.execute("UPDATE lifecycle_journals SET format_version=1,evidence=?,decision_digest=? WHERE kind=31",params![raw,digest.as_slice()]).unwrap();
    validate_local_subset(&store.db).unwrap();
    let physical = images(&store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(images(&store), physical);
}
#[test]
fn scope_completion_requires_the_original_choice_to_precede_application() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 207);
    let apply = application(&choice, &result, 208);
    store.execute_at(store.token(), &apply, date()).unwrap();
    store.db.execute("UPDATE command_receipts SET committed_sequence=(SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?1) WHERE operation_uuid=?2",params![apply.operation.as_bytes().as_slice(),choice.operation.as_bytes().as_slice()]).unwrap();
    assert!(validate_local_subset(&store.db).is_err());
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}
#[test]
fn local_variant_conversion_collision_and_local_only_differences_stay_pending() {
    for case in 0..3 {
        let f = variant_fixture();
        let db = f.connection();
        if case == 0 {
            copy(
                &db,
                "occupied",
                "31244946-3f53-b84e-cc83-2960d660e534",
                1,
                Some("Default"),
            );
            db.execute("UPDATE tab_rows SET pin_owner_kind=0,pin_owner_id='',profile_id=NULL WHERE local_id='occupied'",[]).unwrap();
        } else {
            let original = intents(&db);
            db.execute("UPDATE tab_rows SET title='é',content_intent=?,content_stamp=80,layout='horizontal' WHERE local_id='other-pin'",[ContentIntentValue(original)]).unwrap();
            if case == 2 {
                db.execute(
                    "UPDATE tab_rows SET layout='vertical' WHERE local_id='other-pin'",
                    [],
                )
                .unwrap();
            }
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 209);
        let apply = application(&choice, &result, 210);
        let before = images(&store);
        let state = store.inspect_pin_scope(store.token()).unwrap();
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        if case == 0 {
            assert!(
                matches!(
                    done,
                    Outcome::Rejected {
                        reason: Rejection::ScopeApplicationBlocked,
                        ..
                    }
                ),
                "{case}: {done:?}"
            );
            assert_eq!(images(&store), before);
            assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
        } else {
            // Slice 4b (kind-31 v23): old, a layout (case 1) or images and
            // other device data alone (case 2) kept the choice pending; new,
            // layouts that differ stay two Pins (the second on a derived
            // lineage) and device data merges into one. The occupied derived
            // identity (case 0) still blocks.
            assert!(matches!(done, Outcome::Changed(_)), "{case}: {done:?}");
            let app: i64 = store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(app, if case == 1 { 2 } else { 1 }, "{case}");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn local_variant_conversion_faults_keep_provenance_rows_and_receipts_atomic() {
    let points = (0..=10).map(Failure::PinScope).chain([
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]);
    for failure in points {
        let f = variant_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 211);
        let apply = application(&choice, &result, 212);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(images(&store).len(), 4);
        validate_local_subset(&store.db).unwrap();
    }
}
#[test]
fn local_variant_conversion_process_exit_reuses_original_allocation() {
    for phase in ["uncommitted", "committed"] {
        let f = variant_fixture();
        let (apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, result) = choose(&mut store, Scope::App, 161);
            (application(&choice, &result, 162), f.scan())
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
        let committed = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if phase == "committed" {
            assert_eq!(f.scan().digest(), committed.digest());
        }
        assert_eq!(images(&store).len(), 4);
        validate_local_subset(&store.db).unwrap();
    }
}
