use super::*;
use phi_core::commands::CreateSpace;

type RootFields = (
    String,
    String,
    i64,
    i64,
    Option<String>,
    Option<Vec<u8>>,
    i64,
    i64,
);

fn create(op: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "Work\0é".into(),
            color_hex: "#123".into(),
            icon_name: "work".into(),
            root_title: "书签".into(),
            after: None,
        }),
    }
}
#[test]
fn space_create_commits_distinct_identity_root_alias_fields_and_original_receipt() {
    let f = Fixture::new();
    let db = f.connection();
    db.execute(
        "INSERT INTO spaces VALUES('existing','Default','Old','','',7,2,?,?,0,0)",
        params![TimestampValue(date()), TimestampValue(date())],
    )
    .unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = create(91);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    let Outcome::SpaceCreated { revision, id, root } = outcome.clone() else {
        panic!()
    };
    assert_eq!(revision.get(), 1);
    assert_ne!(id.as_str(), root.as_str());
    assert_ne!(
        id.as_str(),
        phi_core::ids::generate_space_uuid(request.store, request.operation, 0).as_str()
    );
    let fields:(String,String,String,String,i64,i64,TimestampValue,TimestampValue)=store.db.query_row("SELECT profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at FROM spaces WHERE local_id=?",[id.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).unwrap();
    assert_eq!(
        fields,
        (
            "Default".into(),
            "Work\0é".into(),
            "#123".into(),
            "work".into(),
            8,
            3,
            TimestampValue(date()),
            TimestampValue(date())
        )
    );
    assert_eq!(store.db.query_row("SELECT root_id FROM bookmark_roots WHERE profile_id='Default' AND space_ref_kind=0",[],|r|r.get::<_,String>(0)).unwrap(),"root");
    assert_eq!(store.db.query_row("SELECT root_id FROM bookmark_roots WHERE profile_id='Default' AND space_ref_kind=1 AND space_ref_id=?",[id.as_str()],|r|r.get::<_,String>(0)).unwrap(),root.as_str());
    let root_fields:RootFields=store.db.query_row("SELECT title,url,row_kind,source_type,parent_id,sync_uuid,content_stamp,location_stamp FROM tab_rows WHERE local_id=?",[root.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).unwrap();
    assert_eq!(
        root_fields,
        (
            "书签".into(),
            "https://bookmark.phi/folder".into(),
            2,
            3,
            None,
            None,
            0,
            0
        )
    );
    assert!(store.db.query_row("SELECT content_edited_at IS NULL AND location_edited_at IS NULL AND rank IS NULL AND pin_lineage IS NULL AND split_partner IS NULL AND icon='default' AND created_by_chromium=0 AND needs_metadata=0 AND is_opened=0 FROM tab_rows WHERE local_id=?",[root.as_str()],|r|r.get::<_,bool>(0)).unwrap());
    let intent: crate::values::MetadataIntentValue = store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(intent.0.iter().count(), 7);
    assert!(intent.0.iter().all(|(_, v)| v.updated_at_ms == 1123));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let mut rename = request.clone();
    rename.operation = OperationId::from_bytes([92; 16]);
    rename.expected_revision = None;
    rename.command = Command::RenameBookmark(RenameBookmark {
        id: root.clone(),
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(id.clone()),
        title: "Oops".into(),
        empty_title: EmptyTitle::Preserve,
    });
    assert!(matches!(
        store.execute_at(store.token(), &rename, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ProtectedRoot,
            ..
        }
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn space_create_failure_never_exposes_half_root_or_half_intent() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        store.failure = Some(point);
        let request = create(91);
        assert!(store.execute_at(store.token(), &request, date()).is_err());
        if point != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::SpaceCreated { .. }
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM bookmark_roots", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}

#[test]
fn space_create_real_sql_failures_roll_back_root_and_alias_before_retry() {
    for table in ["tab_rows", "bookmark_roots", "space_local_state"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store.db.execute_batch(&format!("CREATE TEMP TRIGGER reject_create BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'create fault'); END")).unwrap();
        let before = f.scan();
        let request = create(91);
        assert!(store.execute_at(store.token(), &request, date()).is_err());
        assert_eq!(f.scan(), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::SpaceCreated { .. }
        ));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn space_create_binding_remains_local_until_a_current_profile_mapping_exists() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Outcome::SpaceCreated { id, .. } = store
        .execute_at(store.token(), &create(91), date())
        .unwrap()
    else {
        panic!()
    };
    assert!(space_content::binding_parked(&store.db, id.as_str()).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(space_content::binding_parked(&store.db, id.as_str()).unwrap());
    // A synthetic existing authorized mapping tests value translation only;
    // this does not enroll the account or authorize a publication request.
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO profile_mappings VALUES('Default',CAST('current-account-profile' AS BLOB),?,0)",[header(db)?.0+1])?;
        Ok(())
    }).unwrap();
    assert!(!space_content::binding_parked(&store.db, id.as_str()).unwrap());
    let base = wire::PhiEntity {
        kind: Some(wire::EntityKind::Space(wire::SpaceEntity {
            space_uuid: "current-account-space".into(),
            profile_uuid: Some(wire::SettingValue::string("old-account-profile", 1)),
            ..Default::default()
        })),
        ..Default::default()
    };
    let projected = space_content::project(&store.db, id.as_str(), &base, false).unwrap();
    let Some(wire::EntityKind::Space(s)) = projected.kind else {
        panic!()
    };
    assert_eq!(s.space_uuid, "current-account-space");
    assert_eq!(
        s.profile_uuid,
        Some(wire::SettingValue::string("current-account-profile", 1123))
    );
    assert!(
        store
            .db
            .query_row("SELECT NOT EXISTS(SELECT 1 FROM sync_state)", [], |r| r
                .get::<_, bool>(0))
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_create_refuses_missing_owner_and_never_overwrites_an_allocated_root() {
    for collision in [false, true] {
        let f = Fixture::new();
        let request = create(91);
        let db = f.connection();
        if collision {
            let root = phi_core::ids::generate_local_tab_id(request.store, request.operation, 0);
            db.execute(
                "UPDATE tab_rows SET local_id=? WHERE local_id='a'",
                [root.as_str()],
            )
            .unwrap();
            db.execute(
                "UPDATE entity_cursors SET local_claim=? WHERE local_claim='a'",
                [root.as_str()],
            )
            .unwrap();
            db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
                .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut request = request;
        if !collision {
            let Command::CreateSpace(c) = &mut request.command else {
                panic!()
            };
            c.profile = LocalProfileId::new("Absent".into()).unwrap();
        }
        let high = store.control.state().unwrap().high_water;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Rejected { .. }
        ));
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

// Insert-after placement (Mac `createSpaceBody(afterSpaceId:)`, reviewed revision).

fn create_after(op: u8, after: Option<&str>) -> Request {
    let mut request = create(op);
    request.expected_revision = None;
    let Command::CreateSpace(c) = &mut request.command else {
        panic!()
    };
    c.after = after.map(|a| LocalSpaceId::new(a.into()).unwrap());
    request
}
/// Rows `(local_id, profile_id, sort_order, display_order, visibility)`; every
/// row starts at revision 0.
fn seed_strip(f: &Fixture, rows: &[(&str, &str, i64, i64, i64)]) {
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    for (local, profile, order, display, visibility) in rows {
        db.execute(
            "INSERT INTO spaces VALUES(?,?,'Name','#123456','icon',?,?,?,?,?,0)",
            params![
                local,
                profile,
                order,
                display,
                TimestampValue(date()),
                TimestampValue(date()),
                visibility
            ],
        )
        .unwrap();
    }
    bump(&db);
}
fn bump(db: &Connection) {
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
}
/// `(local_id, sort_order, display_order, revision)` in strip order, all rows.
fn strip(db: &Connection) -> Vec<(String, i64, i64, i64)> {
    let mut q = db
        .prepare("SELECT local_id,sort_order,display_order,revision FROM spaces ORDER BY display_order,local_id")
        .unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn execute(f: &Fixture, request: &Request) -> (Outcome, Vec<(String, i64, i64, i64)>) {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let outcome = store.execute_at(store.token(), request, date()).unwrap();
    let Outcome::SpaceCreated { id, .. } = &outcome else {
        panic!("{outcome:?}")
    };
    let rows = strip(&store.db)
        .into_iter()
        .map(|(local, o, d, r)| {
            let local = if local == id.as_str() {
                "new".into()
            } else {
                local
            };
            (local, o, d, r)
        })
        .collect();
    (outcome, rows)
}

#[test]
fn create_space_after_anchor_matches_native_reference() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-space-insert-after.json"
    ))
    .unwrap();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let f = Fixture::new();
        // Raw sort_order is the native value; display_order is the derived
        // native strip index (`getAllSpaces` tiebreak order).
        let before = case["before"].as_array().unwrap();
        let rows: Vec<(String, String, i64, i64)> = before
            .iter()
            .enumerate()
            .map(|(i, r)| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                    r[2].as_i64().unwrap(),
                    i as i64,
                )
            })
            .collect();
        let borrowed: Vec<_> = rows
            .iter()
            .map(|(l, p, o, d)| (l.as_str(), p.as_str(), *o, *d, 0))
            .collect();
        seed_strip(&f, &borrowed);
        let (_, after) = execute(&f, &create_after(91, case["anchor"].as_str()));
        let native: Vec<(String, i64)> = case["after"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r[0].as_str().unwrap().to_owned(), r[2].as_i64().unwrap()))
            .collect();
        let rust: Vec<(String, i64)> = after.iter().map(|(l, o, ..)| (l.clone(), *o)).collect();
        assert_eq!(rust, native, "{name}");
    }
}

#[test]
fn create_space_after_anchor_renumbers_densely_in_one_revision() {
    let f = Fixture::new();
    seed_strip(
        &f,
        &[
            ("default-space", "Default", 0, 0, 0),
            ("a", "Other", 1, 1, 0),
            ("b", "Default", 5, 2, 0),
            ("c", "Other", 9, 3, 0),
        ],
    );
    let (outcome, after) = execute(&f, &create_after(91, Some("a")));
    let revision = outcome.revision().get();
    assert_eq!(
        after,
        vec![
            ("default-space".into(), 0, 0, 0),
            ("a".into(), 1, 1, 0),
            ("new".into(), 2, 2, revision),
            ("b".into(), 3, 3, revision),
            ("c".into(), 4, 4, revision),
        ]
    );
}

#[test]
fn create_space_after_unknown_hidden_incognito_or_unavailable_anchor_appends_without_touching_rows()
{
    for (anchor, unavailable) in [
        (Some("missing"), false),
        (Some("hidden"), false),
        (Some("incognito-space"), false),
        // Any visible row on an unavailable Profile, the anchor's included.
        (Some("a"), true),
        (None, false),
    ] {
        let f = Fixture::new();
        seed_strip(
            &f,
            &[
                ("a", "Default", 7, 0, 0),
                ("b", "Default", 7, 1, 0),
                ("hidden", "Default", 2, 2, 1),
                ("incognito-space", "Default", 3, 3, 0),
            ],
        );
        if unavailable {
            let db = f.connection();
            db.execute(
                "UPDATE profiles SET availability=1 WHERE local_id='Other'",
                [],
            )
            .unwrap();
            db.execute(
                "UPDATE spaces SET profile_id='Other' WHERE local_id='b'",
                [],
            )
            .unwrap();
            bump(&db);
        }
        let before = strip(&f.connection());
        let (outcome, after) = execute(&f, &create_after(91, anchor));
        let revision = outcome.revision().get();
        let mut expected = before;
        expected.push(("new".into(), 8, 4, revision));
        assert_eq!(after, expected, "{anchor:?}");
    }
}

#[test]
fn create_space_after_anchor_failure_rolls_back_the_renumber() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        seed_strip(&f, &[("a", "Default", 4, 0, 0), ("b", "Default", 9, 1, 0)]);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        store.failure = Some(point);
        let request = create_after(91, Some("a"));
        assert!(store.execute_at(store.token(), &request, date()).is_err());
        if point != Failure::Commit {
            assert_eq!(f.scan(), before, "{point:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let Outcome::SpaceCreated { id, .. } =
            store.execute_at(store.token(), &request, date()).unwrap()
        else {
            panic!()
        };
        let order: Vec<_> = strip(&store.db)
            .into_iter()
            .map(|(l, o, d, _)| (l, o, d))
            .collect();
        assert_eq!(
            order,
            vec![
                ("a".into(), 0, 0),
                (id.as_str().to_owned(), 1, 1),
                ("b".into(), 2, 2)
            ]
        );
    }
}

// The planned ID of a creation is a function of the store and the operation
// only (ABI 1.33): a host plans it before it knows the content and creates the
// Space under that operation later.
#[test]
fn space_create_planned_before_its_content_creates_that_id_and_one_space_only() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    // Planned with other content than the one sent later.
    let mut placeholder = create_after(93, Some("anchor"));
    let Command::CreateSpace(c) = &mut placeholder.command else {
        panic!()
    };
    c.name = String::new();
    c.color_hex = String::new();
    c.icon_name = String::new();
    c.root_title = String::new();
    let phi_core::commands::PlannedIds::Space {
        id: planned,
        root: planned_root,
    } = placeholder.planned_ids()
    else {
        panic!()
    };
    let request = create_after(93, None);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    let Outcome::SpaceCreated { id, root, .. } = outcome.clone() else {
        panic!("{outcome:?}")
    };
    assert_eq!(
        (id.as_str(), root.as_str()),
        (planned.as_str(), planned_root.as_str())
    );
    // A repeat with other content is refused and creates nothing; a repeat
    // with the same content answers from the receipt.
    assert!(matches!(
        store.execute_at(store.token(), &placeholder, date()),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}
