#[path = "data_pin_scope_budget_tests.rs"]
mod budget;
#[path = "data_pin_scope_default_tests.rs"]
mod default_tests;
#[path = "data_pin_scope_deleted_space_tests.rs"]
mod deleted_space;
#[path = "data_pin_scope_deletion_history_tests.rs"]
mod deletion_history;
#[path = "data_pin_scope_follower_tests.rs"]
mod follower_tests;
#[path = "data_pin_scope_merge_tests.rs"]
mod merges;
#[path = "data_pin_scope_repair_tests.rs"]
mod scope_repairs;
#[path = "data_pin_scope_variant_tests.rs"]
mod variants;
#[path = "data_pin_scope_wire_tests.rs"]
mod wire_scope;
use super::*;
use crate::pin_evidence;
use phi_core::pins::scope::ApplyScope;
use std::collections::BTreeMap;
fn choose(store: &mut Store<'_, '_>, target: Scope, operation: u8) -> (Request, Outcome) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let r = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let result = store.execute_at(store.token(), &r, date()).unwrap();
    assert!(matches!(result, Outcome::PinScopeRequested { .. }));
    (r, result)
}
fn application(choice: &Request, result: &Outcome, operation: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: choice.store,
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: result.revision(),
        }),
    }
}
fn images(store: &Store<'_, '_>) -> BTreeMap<String, pin_evidence::Image> {
    let mut q = store
        .db
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap();
    let ids = q
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| LocalTabId::new(r.unwrap()).unwrap())
        .collect::<Vec<_>>();
    pin_evidence::capture_in_view(
        &store.db,
        store.token.store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        &ids,
    )
    .unwrap()
    .into_iter()
    .map(|i| (i.row.as_str().into(), i))
    .collect()
}
fn copy(db: &Connection, id: &str, lineage: &str, index: i64, profile: Option<&str>) {
    let schema = crate::schema::data_tables()
        .into_iter()
        .find(|t| t.id == 6)
        .unwrap();
    let columns = schema
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let values = schema
        .columns
        .iter()
        .map(|c| match c.name.as_str() {
            "local_id" => "?1",
            "pin_lineage" => "?2",
            "local_index" => "?3",
            "profile_id" if profile.is_some() => "?4",
            "pin_owner_id" if profile.is_some() => "?4",
            "pin_owner_kind" if profile.is_some() => "1",
            "space_id" | "space_ref_kind" if profile.is_some() => "NULL",
            name => name,
        })
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "INSERT INTO tab_rows({columns}) SELECT {values} FROM tab_rows WHERE local_id='pin-a'"
    );
    if let Some(p) = profile {
        db.execute(&sql, params![id, lineage.as_bytes(), index, p])
            .unwrap();
    } else {
        db.execute(&sql, params![id, lineage.as_bytes(), index])
            .unwrap();
    }
    db.execute("INSERT INTO tab_assets SELECT ?,pane,format,bytes,width,height FROM tab_assets WHERE tab_id='pin-a'",[id]).unwrap();
}
fn split_fixture() -> Fixture {
    let f = fixture(0);
    let db = f.connection();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-a',1,0,x'01020304',NULL,NULL)",
        [],
    )
    .unwrap();
    copy(&db, "pin-b", "second", 1, None);
    copy(&db, "pin-c", "third", 2, None);
    db.execute("UPDATE tab_rows SET split_partner=CASE local_id WHEN 'pin-a' THEN 'pin-b' ELSE 'pin-a' END WHERE local_id IN('pin-a','pin-b')",[]).unwrap();
    db.execute("INSERT INTO spaces SELECT 'second-space',profile_id,'Second',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    f
}
#[test]
fn actual_scope_conversion_preserves_whole_split_components_assets_backups_and_later_edits() {
    let f = split_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let original = images(&store);
    let (choice, result) = choose(&mut store, Scope::Space, 101);
    let apply = application(&choice, &result, 102);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let converted = images(&store);
    assert_eq!(converted.len(), 9);
    for (id, image) in &original {
        assert_eq!(converted[id].original, image.original);
    }
    for image in converted
        .values()
        .filter(|i| !original.contains_key(i.row.as_str()))
    {
        assert_eq!(image.comparable, original["pin-a"].comparable);
        let (partner, owner): (Option<String>, String) = store
            .db
            .query_row(
                "SELECT split_partner,pin_owner_id FROM tab_rows WHERE local_id=?",
                [image.row.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        if let Some(partner) = partner {
            let back: (String, String) = store
                .db
                .query_row(
                    "SELECT split_partner,pin_owner_id FROM tab_rows WHERE local_id=?",
                    [partner],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(back, (image.row.as_str().into(), owner));
        }
    }
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    let (back, back_result) = choose(&mut store, Scope::App, 103);
    let back_apply = application(&back, &back_result, 104);
    let done = store
        .execute_at(store.token(), &back_apply, date())
        .unwrap();
    assert!(matches!(done, Outcome::Changed(_)));
    let after = images(&store);
    assert_eq!(after.len(), 9);
    assert!(!after.contains_key("pin-a"));
    let app_row:String=store.db.query_row("SELECT local_id FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND pin_lineage=CAST('third' AS BLOB)",[],|r|r.get(0)).unwrap();
    let mut edit = super::super::edit(0, 105, Some("after conversion"), None);
    let Command::EditPin(c) = &mut edit.command else {
        unreachable!()
    };
    c.id = LocalTabId::new(app_row).unwrap();
    c.scope_generation = Generation::new(6).unwrap();
    store.execute_at(store.token(), &edit, date()).unwrap();
    let later = physical(&store.db);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .execute_at(store.token(), &back_apply, date())
            .unwrap(),
        done
    );
    assert_eq!(physical(&store.db), later);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}
#[test]
fn actual_scope_conversion_keeps_no_space_profile_dormant_and_restores_it_when_leaving_space() {
    let f = fixture(1);
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('NoSpace','no-space-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(&db, "no-space-pin", "no-space-lineage", 0, Some("NoSpace"));
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::Space, 111);
    let apply = application(&choice, &result, 112);
    store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(
        store
            .db
            .query_row(
                "SELECT pin_dormant=1 FROM tab_rows WHERE local_id='no-space-pin'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert_eq!(
        images(&store)["no-space-pin"].comparable,
        before["no-space-pin"].comparable
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 113);
    let apply = application(&choice, &result, 114);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND pin_owner_id='NoSpace' AND pin_dormant=0",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn actual_scope_conversion_rolls_back_every_row_asset_header_receipt_and_history_boundary() {
    let points = (0..=20).map(Failure::PinScope).chain([
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]);
    for failure in points {
        let f = split_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Space, 121);
        let apply = application(&choice, &result, 122);
        let before = f.scan();
        let old = physical(&store.db);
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
        if failure != Failure::Commit {
            assert_eq!(physical(&store.db), old);
        }
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            Scope::Space
        );
    }
}
#[test]
fn actual_scope_conversion_refuses_stale_choices_and_lossy_collapses_without_changing_actual_rows()
{
    // Slice 4b (kind-31 v23): old, a differing override title was a refused
    // lossy collapse; new, it is device data that the merge keeps from the
    // representative (`merged`). A compared cell still refuses (`different`).
    for (different, merged) in [(false, false), (true, false), (false, true)] {
        let f = fixture(1);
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
        if different {
            db.execute("UPDATE tab_rows SET secondary_title='distinct local data' WHERE local_id='other-pin'",[]).unwrap();
        }
        if merged {
            db.execute("UPDATE tab_rows SET override_title='distinct local data' WHERE local_id='other-pin'",[]).unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 131);
        let apply = application(&choice, &result, 132);
        let original = physical(&store.db);
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        if different {
            assert!(matches!(
                outcome,
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ));
            assert_eq!(physical(&store.db), original);
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .actual,
                Scope::Profile
            );
            assert!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending
                    .is_some()
            );
        } else {
            assert!(matches!(outcome, Outcome::Changed(_)));
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (first, result) = choose(&mut store, Scope::Profile, 141);
    let old = application(&first, &result, 142);
    choose(&mut store, Scope::Space, 143);
    let before = physical(&store.db);
    assert!(matches!(
        store.execute_at(store.token(), &old, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleScope,
            ..
        }
    ));
    assert_eq!(physical(&store.db), before);
}
#[test]
fn actual_scope_conversion_history_refuses_corruption_and_missing_request_receipts() {
    for sql in [
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=31",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=31",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=31",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=31",
        "UPDATE lifecycle_journals SET stage=100 WHERE kind=31",
        "DELETE FROM command_receipts WHERE operation_uuid=(SELECT target_identity FROM lifecycle_journals WHERE kind=31)",
        "DELETE FROM command_receipts WHERE result_version=1 AND substr(result,1,2)=x'0108'",
    ] {
        let f = fixture(0);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Profile, 151);
        let apply = application(&choice, &result, 152);
        store.execute_at(store.token(), &apply, date()).unwrap();
        drop(store);
        f.connection().execute(sql, []).unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&f.connection()).is_err(), "{sql}");
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn actual_scope_conversion_history_rechecks_images_after_a_valid_checksum_replacement() {
    for corrupt_timestamp in [false, true] {
        let f = fixture(0);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::Profile, 153);
        let apply = application(&choice, &result, 154);
        store.execute_at(store.token(), &apply, date()).unwrap();
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut needle = if corrupt_timestamp { 8u32 } else { 4u32 }
            .to_be_bytes()
            .to_vec();
        let value = if corrupt_timestamp {
            LocalTimestamp::from_unix_milliseconds(100).encode()
        } else {
            "é".as_bytes().to_vec()
        };
        needle.push(if corrupt_timestamp { 4 } else { 3 });
        needle.extend((value.len() as u64).to_be_bytes());
        needle.extend(&value);
        let positions: Vec<_> = raw
            .windows(needle.len())
            .enumerate()
            .filter_map(|(i, v)| (v == needle).then_some(i))
            .collect();
        assert_eq!(positions.len(), 3, "source, retained backup and new target");
        if corrupt_timestamp {
            // Every image agrees, so materialization equality alone cannot catch
            // the invalid domain encoding; the complete originals must decode it.
            for i in positions {
                raw[i + 13] = 255;
            }
        } else {
            let last = *positions.last().unwrap();
            raw[last + 13..last + 15].copy_from_slice(b"xx");
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                params![raw, digest.as_slice()],
            )
            .unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&store.db).is_err());
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan().digest(), before.digest());
    }
}

/// 2026-12-01: the decoded and shape-checked form of a kind-31 record is kept
/// for the process by its complete bytes (`history::decoded`). A record read
/// and kept once, then replaced by other bytes of the same length that decode
/// and fail the shape check, is refused on every read and by the mount: the
/// kept form is never handed to other bytes, and a failure is never kept.
#[test]
fn a_kept_conversion_record_is_never_taken_for_other_bytes_or_a_failure() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 155);
    let apply = application(&choice, &result, 156);
    store.execute_at(store.token(), &apply, date()).unwrap();
    // The record is read, checked and kept.
    assert!(validate_local_subset(&store.db).is_ok());
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let length = raw.len();
    // The new target's title, two bytes in the last image: the record still
    // decodes, and the recomputed conversion differs from it.
    let mut needle = 4u32.to_be_bytes().to_vec();
    needle.push(3);
    needle.extend(("é".len() as u64).to_be_bytes());
    needle.extend("é".as_bytes());
    let last = raw
        .windows(needle.len())
        .enumerate()
        .rev()
        .find_map(|(i, v)| (v == needle).then_some(i))
        .unwrap();
    raw[last + 13..last + 15].copy_from_slice(b"xx");
    assert_eq!(raw.len(), length);
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
            params![raw, digest.as_slice()],
        )
        .unwrap();
    for _ in 0..2 {
        assert!(validate_local_subset(&store.db).is_err());
    }
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn actual_scope_conversion_history_survives_initial_enrollment() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::Profile, 155);
    let apply = application(&choice, &result, 156);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    let private = phi_core::keys::DevicePrivateKey::from_bytes(&[91; 32]).unwrap();
    let (draft, _) =
        phi_core::keys::bootstrap::Draft::generate(private.public_key().unwrap()).unwrap();
    store
        .stage_bootstrap(store.token(), OperationId::from_bytes([190; 16]), &draft)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        read_receipt(&store.db, apply.operation).unwrap(),
        Some((apply.digest(), done))
    );
    validate_local_subset(&store.db).unwrap();
}

#[test]
fn actual_scope_conversion_holds_wire_claims_default_aliases_and_foreign_row_id_collisions() {
    for case in 0..4 {
        let f = match case {
            0 => super::super::cursors::established(0, true),
            1 | 3 => fixture(3),
            _ => fixture(0),
        };
        if case == 2 {
            let id = phi_core::ids::generate_local_tab_id(
                StoreId::from_bytes([2; 16]),
                OperationId::from_bytes([171; 16]),
                0,
            );
            f.connection()
                .execute(
                    "UPDATE tab_rows SET local_id=? WHERE local_id='a'",
                    [id.as_str()],
                )
                .unwrap();
            f.connection()
                .execute(
                    "UPDATE entity_cursors SET local_claim=? WHERE kind=3 AND local_claim='a'",
                    [id.as_str()],
                )
                .unwrap();
        }
        if case == 3 {
            f.connection()
                .execute(
                    "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                    [],
                )
                .unwrap();
            f.connection().execute("INSERT INTO spaces SELECT 'default-space','Other','Default',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path)
            .unwrap_or_else(|error| panic!("fixture {case}: {error:?}"));
        let (choice, result) = choose(&mut store, Scope::Profile, 171);
        let apply = application(&choice, &result, 172);
        let before = physical(&store.db);
        let state = store.inspect_pin_scope(store.token()).unwrap();
        let high = store.control.state().unwrap().high_water;
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(
                outcome,
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ),
            "{case}: {outcome:?}"
        );
        assert_eq!(physical(&store.db), before);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(physical(&store.db), before);
    }
}

#[test]
fn actual_scope_conversion_crash_child() {
    let Ok(dir) = std::env::var("PHI_SCOPE_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_SCOPE_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    let apply = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([162; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    std::process::exit(72);
}

#[test]
fn actual_scope_conversion_process_exit_preserves_atomic_scope_rows_and_both_receipts() {
    for phase in ["uncommitted", "committed"] {
        let f = split_fixture();
        let (apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, result) = choose(&mut store, Scope::Space, 161);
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
        assert_eq!(images(&store).len(), 9);
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            Scope::Space
        );
        validate_local_subset(&store.db).unwrap();
    }
}
