use super::*;
use crate::values::ContentIntentValue;
use phi_core::{
    bookmarks::creation::UrlInput,
    ids::Generation,
    local_intent::{Field, Intents},
    pins::{Edit, Owner, Scope},
};
#[path = "data_bookmark_wide_tests.rs"]
mod bookmark_wide;
#[path = "data_bookmark_cloning_tests.rs"]
pub(super) mod cloning;
#[path = "data_pin_conversion_tests.rs"]
pub(super) mod conversion;
#[path = "data_pin_cursor_tests.rs"]
pub(super) mod cursors;
#[path = "data_pin_dormancy_tests.rs"]
mod dormancy;
#[path = "data_pin_evidence_tests.rs"]
mod evidence;
#[path = "data_pin_icon_tests.rs"]
mod icons;
#[path = "data_images_tests.rs"]
mod images;
#[path = "data_bookmark_import_tests.rs"]
pub(super) mod import;
#[path = "data_pin_import_tests.rs"]
pub(super) mod pin_import;
#[path = "data_pin_repair_tests.rs"]
mod repairs;
#[path = "data_row_icons_tests.rs"]
mod row_icons;
#[path = "data_pin_scope_tests.rs"]
mod scope;
#[path = "data_pin_wide_tests.rs"]
mod wide;

fn owner(scope: i64) -> Owner {
    match scope {
        0 => Owner::App,
        1 => Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
        2 => Owner::Space {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
        },
        _ => Owner::Space {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
    }
}
fn fixture(scope: i64) -> Fixture {
    fixture_in(Fixture::new(), scope)
}
fn fixture_in(fixture: Fixture, scope: i64) -> Fixture {
    let db = fixture.connection();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(100));
    db.execute(
        "INSERT INTO spaces VALUES('work','Default','Work','#fff','phi:space',0,0,?,?,0,0)",
        params![date, date],
    )
    .unwrap();
    db.execute(
        "INSERT INTO data_settings VALUES(1,?,?,4,0,NULL,NULL)",
        params![scope.min(2), scope.min(2)],
    )
    .unwrap();
    let (profile, space_kind, space_id, kind, owner_id) = match scope {
        0 => (None, None, None, 0, ""),
        1 => (Some("Default"), None, None, 1, "Default"),
        2 => (Some("Default"), Some(1), Some("work"), 2, "work"),
        _ => (Some("Default"), Some(0), None, 2, "default-space"),
    };
    let mut intents = Intents::default();
    intents
        .edit(
            Field::Title,
            "é".into(),
            80,
            Some(&wire::SettingValue {
                unknown: vec![0x78, 9],
                ..Default::default()
            }),
        )
        .unwrap();
    intents
        .edit(
            Field::Url,
            "https://pin.test/".into(),
            70,
            Some(&wire::SettingValue {
                unknown: vec![0x78, 8],
                ..Default::default()
            }),
        )
        .unwrap();
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,override_title,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,secondary_url,secondary_title,layout,last_seen,pin_lineage,pin_dormant,content_edited_at,location_edited_at,content_stamp,location_stamp,pin_owner_kind,pin_owner_id,revision,content_intent) VALUES('pin-a',3,1,'é','https://pin.test/','local',0,?,?,3,'phi:pin',1,0,0,?,?,?,'https://secondary.test/','second','vertical',?,CAST('00000000-0000-0000-0000-000000000000' AS BLOB),0,?,?,80,30,?,?,0,?)",params![date,date,profile,space_kind,space_id,date,date,date,kind,owner_id,ContentIntentValue(intents)]).unwrap();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-a',0,0,x'00ff01',NULL,NULL)",
        [],
    )
    .unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    fixture
}
fn edit(scope: i64, operation: u8, title: Option<&str>, url: Option<&str>) -> Request {
    let mut request = request(operation, "unused");
    request.expected_revision = None;
    request.command = Command::EditPin(Edit {
        id: LocalTabId::new("pin-a".into()).unwrap(),
        owner: owner(scope),
        scope_generation: Generation::new(4).unwrap(),
        title: title.map(str::to_owned),
        url: url.map(|s| UrlInput::Serialized(s.into())),
    });
    request
}
fn intents(db: &Connection) -> Intents {
    db.query_row(
        "SELECT content_intent FROM tab_rows WHERE local_id='pin-a'",
        [],
        |r| r.get::<_, ContentIntentValue>(0),
    )
    .unwrap()
    .0
}
fn metadata(db: &Connection) -> Vec<rusqlite::types::Value> {
    db.query_row("SELECT pin_lineage,profile_id,space_ref_kind,space_id,created_at,override_title,source,icon,is_opened,created_by_chromium,secondary_url,secondary_title,layout,last_seen,location_edited_at,location_stamp,pin_owner_kind,pin_owner_id,(SELECT bytes FROM tab_assets WHERE tab_id='pin-a' AND pane=0) FROM tab_rows WHERE local_id='pin-a'",[],|r|(0..r.as_ref().column_count()).map(|i|r.get(i)).collect()).unwrap()
}

#[test]
fn opaque_pin_lineages_and_split_intent_keep_original_spelling_across_edit_and_restart() {
    for lineage in ["Legacy-Pin-ǅ", "ABC", "old-guid", "e\u{301}", "x:\u{301}"] {
        let fixture = fixture(1);
        let db = fixture.connection();
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [lineage.as_bytes()],
        )
        .unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) SELECT 'pin-b',3,1,'partner','https://partner.test/',1,created_at,updated_at,0,'',0,0,0,profile_id,CAST('Partner-ǅ' AS BLOB),0,pin_owner_kind,pin_owner_id,0,'pin-a' FROM tab_rows WHERE local_id='pin-a'", []).unwrap();
        let mut intent = intents(&db);
        intent
            .edit(Field::SplitPartner, "partner-ǆ".into(), 80, None)
            .unwrap();
        db.execute(
            "UPDATE tab_rows SET split_partner='pin-b',content_intent=? WHERE local_id='pin-a'",
            [ContentIntentValue(intent.clone())],
        )
        .unwrap();
        let before = metadata(&db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = edit(1, 160, Some("edited"), None);
        let outcome = store.execute_at(store.token(), &command, date()).unwrap();
        assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
        assert_eq!(
            intents(&store.db).get(Field::SplitPartner),
            intent.get(Field::SplitPartner)
        );
        assert_eq!(metadata(&store.db), before);
        let persisted = fixture.scan().digest();
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(metadata(&store.db), before);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            outcome
        );
        assert_eq!(fixture.scan().digest(), persisted);
    }
}

#[test]
fn duplicate_native_lineage_keys_refuse_mount_without_changing_data_or_control_evidence() {
    for (first, second) in [("A", "a"), ("Legacy-ǅ", "legacy-ǆ")] {
        let fixture = fixture(1);
        let db = fixture.connection();
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
            [first.as_bytes()],
        )
        .unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) SELECT 'pin-b',3,1,'other','https://other.test/',1,created_at,updated_at,0,'',0,0,0,profile_id,?,0,pin_owner_kind,pin_owner_id,0 FROM tab_rows WHERE local_id='pin-a'", [second.as_bytes()]).unwrap();
        let snapshot = fixture.scan();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let before = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(matches!(
            Store::open(&mut control, &fixture.path),
            Err(Error::UnsupportedState)
        ));
        assert_eq!(control.state().unwrap(), before);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(fixture.scan(), snapshot);
    }
}

#[test]
fn pin_independent_field_intent_and_metadata_survive_lost_result_and_bookmark_edits() {
    let fixture = fixture(1);
    let original = metadata(&fixture.connection());
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 80);
    let url = edit(1, 100, None, Some("https://changed.test/"));
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &url, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &url, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    let first = intents(&store.db);
    assert_eq!(first.get(Field::Title).unwrap().updated_at_ms, 80);
    assert_eq!(first.get(Field::Url).unwrap().updated_at_ms, 1123);
    assert_eq!(first.get(Field::Url).unwrap().unknown, vec![0x78, 8]);
    let title = edit(1, 101, Some("new title"), None);
    store.execute_at(store.token(), &title, date()).unwrap();
    let second = intents(&store.db);
    assert_eq!(second.get(Field::Url), first.get(Field::Url));
    assert_eq!(second.get(Field::Title).unwrap().updated_at_ms, 1124);
    assert_eq!(second.get(Field::Title).unwrap().unknown, vec![0x78, 9]);
    assert_eq!(metadata(&store.db), original);
    let mut bookmark = request(102, "bookmark edit");
    bookmark.expected_revision = None;
    store.execute_at(store.token(), &bookmark, date()).unwrap();
    assert_eq!(intents(&store.db), second);
    assert_eq!(metadata(&store.db), original);
    let mut changed = url.clone();
    let Command::EditPin(c) = &mut changed.command else {
        panic!()
    };
    c.title = Some("different retry".into());
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
    let persisted = fixture.scan().digest();
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(intents(&store.db), second);
    assert_eq!(fixture.scan().digest(), persisted);
}

#[test]
fn pin_precommit_failures_restore_full_state_and_reopen_retry_stamps_once() {
    for failure in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = fixture(1);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = edit(1, 103, Some("changed"), None);
        store.failure = Some(failure);
        assert_eq!(
            store.execute_at(store.token(), &command, date()),
            Err(Error::Storage(None))
        );
        assert_eq!(fixture.scan().digest(), before);
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        assert!(
            store
                .receipt(store.token(), command.operation)
                .unwrap()
                .is_none()
        );
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let result = store.execute_at(store.token(), &command, date()).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            result
        );
        let pending = intents(&store.db);
        assert_eq!(pending.get(Field::Title).unwrap().updated_at_ms, 1124);
        assert_eq!(pending.get(Field::Url).unwrap().updated_at_ms, 70);
    }
}

#[test]
fn pin_noop_local_refresh_and_scope_owner_refusals_do_not_restamp_content() {
    let fixture = fixture(1);
    let pending = intents(&fixture.connection());
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store
            .execute_at(store.token(), &edit(1, 104, Some("e\u{301}"), None), date())
            .unwrap(),
        Outcome::Unchanged(StoreRevision::new(0).unwrap())
    );
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &edit(1, 105, None, Some("https://pin.test/")),
                date()
            )
            .unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    assert_eq!(intents(&store.db), pending);
    assert_eq!(store.control.state().unwrap().high_water, 80);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT content_edited_at FROM tab_rows WHERE local_id='pin-a'",
                [],
                |r| r.get::<_, TimestampValue>(0)
            )
            .unwrap()
            .0,
        LocalTimestamp::from_unix_milliseconds(100)
    );
    for (index, reason) in [
        Rejection::StaleScope,
        Rejection::WrongOwner,
        Rejection::NotFound,
        Rejection::InvalidState,
        Rejection::InvalidUrl,
    ]
    .into_iter()
    .enumerate()
    {
        let mut command = edit(1, 110 + index as u8, Some("changed"), None);
        let Command::EditPin(c) = &mut command.command else {
            panic!()
        };
        match index {
            0 => c.scope_generation = Generation::new(3).unwrap(),
            1 => c.owner = Owner::App,
            2 => c.id = LocalTabId::new("missing".into()).unwrap(),
            3 => c.title = None,
            _ => c.url = Some(UrlInput::Serialized("https://space here.test/".into())),
        }
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(1).unwrap(),
                reason
            }
        );
    }
    assert_eq!(intents(&store.db), pending);
    assert_eq!(store.control.state().unwrap().high_water, 80);
}

#[test]
fn pin_stable_scope_owners_and_dormant_backups_preserve_separate_data() {
    for scope in 0..4 {
        let fixture = fixture(scope);
        let db = fixture.connection();
        // An inactive Profile copy remains data, including in App scope.
        db.execute(
            "INSERT INTO profiles VALUES('NoSpace','no-space-guid',NULL,NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,content_stamp,pin_owner_kind,pin_owner_id,revision) SELECT 'backup',3,1,'backup','https://backup.test/',0,created_at,updated_at,0,'',0,0,0,'NoSpace',CAST('01010101-0101-0101-0101-010101010101' AS BLOB),?,9000,1,'NoSpace',0 FROM tab_rows WHERE local_id='pin-a'",[scope>=2]).unwrap();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(store.control.state().unwrap().high_water, 9000);
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &edit(scope, 120, Some("changed"), None),
                    date()
                )
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(
            intents(&store.db).get(Field::Title).unwrap().updated_at_ms,
            9001
        );
        let state: (String, i64) = store
            .db
            .query_row(
                "SELECT title,content_stamp FROM tab_rows WHERE local_id='backup'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, ("backup".into(), 9000));
        assert_eq!(
            owner(scope).scope(),
            match scope {
                0 => Scope::App,
                1 => Scope::Profile,
                _ => Scope::Space,
            }
        );
    }
}

#[test]
fn unavailable_pin_owners_reject_even_noop_edits_before_reserving_time() {
    for scope in [1, 2, 3] {
        for hidden_space in [false, true] {
            if hidden_space && scope != 2 {
                continue;
            }
            let fixture = fixture(scope);
            let db = fixture.connection();
            db.execute(
                if hidden_space {
                    "UPDATE spaces SET visibility=1 WHERE local_id='work'"
                } else {
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'"
                },
                [],
            )
            .unwrap();
            let pending = intents(&db);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let command = edit(scope, 125, Some("é"), None);
            assert_eq!(
                store.execute_at(store.token(), &command, date()).unwrap(),
                Outcome::Rejected {
                    revision: StoreRevision::new(0).unwrap(),
                    reason: Rejection::UnavailableOwner
                }
            );
            assert_eq!(store.control.state().unwrap().high_water, 80);
            assert_eq!(intents(&store.db), pending);
        }
    }
}

#[test]
fn inconsistent_pin_ownership_scope_and_intent_block_mount_without_mutation() {
    for fault in 0..14 {
        let fixture = fixture(1);
        let db = fixture.connection();
        match fault {
            0 => {
                db.execute("DELETE FROM data_settings", []).unwrap();
            }
            1 => {
                db.execute("UPDATE data_settings SET desired_pin_scope=2", [])
                    .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE data_settings SET pending_scope_operation=zeroblob(16)",
                    [],
                )
                .unwrap();
            }
            3 => {
                db.execute("UPDATE data_settings SET desired_revision=1", [])
                    .unwrap();
            }
            4 => {
                db.execute(
                    "UPDATE data_settings SET default_space_uuid=zeroblob(16)",
                    [],
                )
                .unwrap();
            }
            5 => {
                db.execute(
                    "UPDATE tab_rows SET pin_owner_id='wrong' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            6 => {
                db.execute(
                    "UPDATE tab_rows SET profile_id=NULL WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            7 => {
                db.execute(
                    "UPDATE tab_rows SET parent_id='root' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            8 => {
                db.execute(
                    "UPDATE tab_rows SET pin_dormant=1 WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            9 => {
                db.execute(
                    "UPDATE tab_rows SET split_partner='pin-a' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            10 => {
                db.execute(
                    "UPDATE tab_rows SET split_partner='a' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            11 => {
                db.execute(
                    "UPDATE tab_rows SET split_partner='pin-a' WHERE local_id='a'",
                    [],
                )
                .unwrap();
            }
            12 => {
                let mut value = intents(&db);
                value
                    .edit(Field::Title, "unapplied".into(), 81, None)
                    .unwrap();
                db.execute(
                    "UPDATE tab_rows SET content_intent=?,content_stamp=81 WHERE local_id='pin-a'",
                    [ContentIntentValue(value)],
                )
                .unwrap();
            }
            _ => {
                db.execute(
                    "UPDATE tab_rows SET content_stamp=70 WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
        }
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &fixture.path),
                Err(Error::InvalidData | Error::UnsupportedState)
            ),
            "fault {fault}"
        );
        assert_eq!(fixture.scan().digest(), before);
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

fn create(scope: i64, operation: u8, pair: bool) -> Request {
    let mut request = edit(scope, operation, None, None);
    request.command = Command::CreatePins(phi_core::pins::Create {
        owner: owner(scope),
        scope_generation: Generation::new(4).unwrap(),
        index: Some(0),
        entries: (0..if pair { 2 } else { 1 })
            .map(|i| phi_core::pins::NewPin {
                panes: Vec::new(),
                title: if i == 0 { "".into() } else { "second".into() },
                url: UrlInput::Serialized(format!("https://new-{i}.test/")),
                partner: pair.then_some(1 - i),
                layout: pair.then(|| "vertical".into()),
            })
            .collect(),
    });
    request
}
fn created(result: Outcome) -> Vec<LocalTabId> {
    let Outcome::Created { ids, .. } = result else {
        panic!("{result:?}")
    };
    ids
}
fn pin_intent(db: &Connection, id: &LocalTabId) -> Intents {
    db.query_row(
        "SELECT content_intent FROM tab_rows WHERE local_id=?",
        [id.as_str()],
        |r| r.get::<_, ContentIntentValue>(0),
    )
    .unwrap()
    .0
}

#[test]
fn pin_batch_creates_atomic_pairs_preserves_neighbors_and_recovers_lost_results() {
    use crate::values::RankValue;
    type CreatedFields = (
        i64,
        String,
        String,
        i64,
        Option<String>,
        Option<String>,
        Vec<u8>,
        RankValue,
        TimestampValue,
        TimestampValue,
    );
    for scope in 0..4 {
        for pair in [false, true] {
            let fixture = fixture(scope);
            let original = metadata(&fixture.connection());
            let previous = intents(&fixture.connection());
            let command = create(scope, 130, pair);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &command, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let result = store.execute_at(store.token(), &command, date()).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &command, date()).unwrap(),
                result
            );
            let ids = created(result);
            assert_eq!(ids.len(), if pair { 2 } else { 1 });
            assert_eq!(store.control.state().unwrap().high_water, 1123);
            for (i, id) in ids.iter().enumerate() {
                let owner = owner(scope);
                let (kind, key) = owner.canonical_key();
                let values:CreatedFields=store.db.query_row("SELECT pin_owner_kind,pin_owner_id,title,local_index,split_partner,layout,pin_lineage,rank,created_at,content_edited_at FROM tab_rows WHERE local_id=?",[id.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
                assert_eq!((values.0, values.1), (i64::from(kind), key.to_owned()));
                assert_eq!(values.2, if i == 0 { "" } else { "second" });
                assert_eq!(values.3, i as i64);
                assert_eq!(values.4, pair.then(|| ids[1 - i].as_str().to_owned()));
                assert_eq!(values.5, pair.then(|| "vertical".into()));
                assert_eq!(
                    values.6,
                    phi_core::ids::generate_pin_lineage(command.store, command.operation, i as u64)
                        .as_bytes()
                );
                assert_eq!(values.7.0.stamp(), 0);
                assert_eq!(values.8.0, date());
                assert_eq!(values.9.0, date());
                let intent = pin_intent(&store.db, id);
                assert_eq!(intent.get(Field::Title).unwrap().updated_at_ms, 1123);
                assert_eq!(intent.get(Field::Url).unwrap().updated_at_ms, 1123);
                assert_eq!(
                    intent.get(Field::SplitPartner).unwrap().str(),
                    if pair {
                        phi_core::ids::generate_pin_lineage(
                            command.store,
                            command.operation,
                            (1 - i) as u64,
                        )
                        .as_str()
                        .to_owned()
                    } else {
                        String::new()
                    }
                );
                let defaults:bool=store.db.query_row("SELECT source_type=1 AND source=0 AND icon='default' AND is_opened=0 AND created_by_chromium=0 AND needs_metadata=0 AND secondary_url IS NULL AND secondary_title IS NULL AND override_title IS NULL AND sync_uuid IS NULL AND pin_dormant=0 AND parent_id IS NULL AND last_seen IS NULL AND location_stamp=0 AND location_edited_at IS NULL AND NOT EXISTS(SELECT 1 FROM tab_assets WHERE tab_id=local_id) FROM tab_rows WHERE local_id=?",[id.as_str()],|r|r.get(0)).unwrap();
                assert!(defaults);
            }
            assert_eq!(metadata(&store.db), original);
            assert_eq!(intents(&store.db), previous);
            let old: (i64, TimestampValue, RankValue) = store
                .db
                .query_row(
                    "SELECT local_index,updated_at,rank FROM tab_rows WHERE local_id='pin-a'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(old.0, ids.len() as i64);
            assert_eq!(old.1.0, LocalTimestamp::from_unix_milliseconds(100));
            assert_eq!(old.2.0.stamp(), 0);
            // Editing one newly created field preserves its sibling and split intent.
            let mut edit = edit(scope, 131, Some("later"), None);
            let Command::EditPin(c) = &mut edit.command else {
                panic!()
            };
            c.id = ids[0].clone();
            let before = pin_intent(&store.db, &ids[0]);
            store.execute_at(store.token(), &edit, date()).unwrap();
            let after = pin_intent(&store.db, &ids[0]);
            assert_eq!(after.get(Field::Title).unwrap().updated_at_ms, 1124);
            assert_eq!(after.get(Field::Url), before.get(Field::Url));
            assert_eq!(
                after.get(Field::SplitPartner),
                before.get(Field::SplitPartner)
            );
            let digest = fixture.scan().digest();
            drop(store);
            drop(control);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            assert_eq!(fixture.scan().digest(), digest);
            assert_eq!(
                created(store.execute_at(store.token(), &command, date()).unwrap()),
                ids
            );
        }
    }
}

#[test]
fn every_pin_batch_write_boundary_rolls_back_the_complete_snapshot() {
    for failure in [
        Failure::Reservation,
        Failure::PinRow(0),
        Failure::PinRow(1),
        Failure::PinLink(0),
        Failure::PinLink(1),
        Failure::PinIntent(0),
        Failure::PinIntent(1),
        Failure::MoveRow(0),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = fixture(2);
        let before = fixture.scan().digest();
        let command = create(2, 132, true);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        store.failure = Some(failure);
        assert_eq!(
            store.execute_at(store.token(), &command, date()),
            Err(Error::Storage(None)),
            "{failure:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{failure:?}");
        assert!(
            store
                .receipt(store.token(), command.operation)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let ids = created(store.execute_at(store.token(), &command, date()).unwrap());
        assert_eq!(ids.len(), 2);
        assert_eq!(
            created(store.execute_at(store.token(), &command, date()).unwrap()),
            ids
        );
        assert_eq!(
            pin_intent(&store.db, &ids[0])
                .get(Field::Title)
                .unwrap()
                .updated_at_ms,
            1124
        );
    }
}

#[test]
fn invalid_pin_creation_scope_owners_pairs_and_identities_are_durable_refusals() {
    for fault in 0..11 {
        let fixture = fixture(2);
        let db = fixture.connection();
        let mut command = create(2, 133, true);
        let Command::CreatePins(c) = &mut command.command else {
            panic!()
        };
        let mut reason = Rejection::InvalidState;
        match fault {
            0 => {
                c.scope_generation = Generation::new(3).unwrap();
                reason = Rejection::StaleScope;
            }
            1 => {
                c.owner = Owner::App;
                reason = Rejection::WrongOwner;
            }
            2 => {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
                reason = Rejection::UnavailableOwner;
            }
            3 => {
                db.execute("UPDATE spaces SET visibility=1 WHERE local_id='work'", [])
                    .unwrap();
                reason = Rejection::UnavailableOwner;
            }
            4 => c.entries.clear(),
            5 => {
                c.entries[0].url = UrlInput::Serialized("https://[".into());
                reason = Rejection::InvalidUrl;
            }
            6 => c.entries[0].partner = Some(0),
            7 => c.entries[1].partner = None,
            8 => {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
                    [
                        phi_core::ids::generate_pin_lineage(command.store, command.operation, 0)
                            .as_bytes(),
                    ],
                )
                .unwrap();
            }
            9 => {
                let id = phi_core::ids::generate_local_tab_id(command.store, command.operation, 0);
                db.execute(
                    "UPDATE tab_rows SET local_id=? WHERE local_id='a'",
                    [id.as_str()],
                )
                .unwrap();
                db.execute(
                    "UPDATE entity_cursors SET local_claim=? WHERE local_claim='a'",
                    [id.as_str()],
                )
                .unwrap();
            }
            _ => {
                c.owner = Owner::Space {
                    profile: LocalProfileId::new("missing".into()).unwrap(),
                    space: SpaceRef::Default,
                };
                reason = Rejection::UnavailableOwner;
            }
        }
        let original = metadata(&db);
        let old = intents(&db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let expected = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            expected,
            "fault {fault}"
        );
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            expected
        );
        assert_eq!(store.control.state().unwrap().high_water, 80);
        assert_eq!(metadata(&store.db), original);
        assert_eq!(intents(&store.db), old);
        let mut changed = command.clone();
        let Command::CreatePins(c) = &mut changed.command else {
            panic!()
        };
        c.index = None;
        assert_eq!(
            store.execute_at(store.token(), &changed, date()),
            Err(Error::OperationIdConflict)
        );
    }
}

#[test]
fn pin_creation_rank_reassignment_preserves_unknowns_and_independent_content() {
    use crate::values::RankValue;
    use phi_core::rank::StoredRank;
    let fixture = fixture(1);
    let db = fixture.connection();
    let original = metadata(&db);
    let pending = intents(&db);
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,content_stamp,location_stamp,pin_owner_kind,pin_owner_id,revision) SELECT 'pin-b',3,1,'b','https://b.test/',1,created_at,updated_at,0,'default',0,0,0,profile_id,CAST('01010101-0101-0101-0101-010101010101' AS BLOB),0,20,20,1,pin_owner_id,0 FROM tab_rows WHERE local_id='pin-a'",[]).unwrap();
    let mut rank = wire::SettingValue::string("V", 70);
    rank.unknown = vec![0x78, 7];
    db.execute(
        "UPDATE tab_rows SET rank=? WHERE row_kind=3",
        [RankValue(StoredRank::from_wire(rank.clone()))],
    )
    .unwrap();
    // Equal ranks can legitimately retain UUID tie order. Force a genuine rank
    // inversion, rather than expecting equal values to be rewritten.
    let mut inverted = rank.clone();
    inverted.value = Some(wire::Scalar::String("z".into()));
    db.execute(
        "UPDATE tab_rows SET rank=? WHERE local_id='pin-a'",
        [RankValue(StoredRank::from_wire(inverted))],
    )
    .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store
        .execute_at(store.token(), &create(1, 134, true), date())
        .unwrap();
    assert_eq!(metadata(&store.db), original);
    assert_eq!(intents(&store.db), pending);
    let mut ranks = store
        .db
        .prepare("SELECT rank FROM tab_rows WHERE local_id IN ('pin-a','pin-b') ORDER BY local_id")
        .unwrap();
    let ranks: Vec<_> = ranks
        .query_map([], |r| r.get::<_, RankValue>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(ranks.iter().any(|r| r.0.stamp() == 1123));
    for (i, value) in ranks.into_iter().enumerate() {
        assert_eq!(value.0.as_wire().unknown, rank.unknown);
        assert_eq!(
            value.0.stamp(),
            if value.0.legal_value() == Some(if i == 0 { "z" } else { "V" }) {
                70
            } else {
                1123
            }
        );
    }
}

#[test]
fn pin_creation_actual_sqlite_readonly_refusal_leaves_no_rows_or_receipt() {
    for pair in [false, true] {
        let fixture = fixture(2);
        let before = fixture.scan().digest();
        let command = create(2, 135, pair);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        store.db.pragma_update(None, "query_only", true).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &command, date()),
            Err(Error::Storage(Some(rusqlite::ffi::SQLITE_READONLY)))
        );
        assert_eq!(fixture.scan().digest(), before);
        assert!(
            store
                .receipt(store.token(), command.operation)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let ids = created(store.execute_at(store.token(), &command, date()).unwrap());
        assert_eq!(ids.len(), if pair { 2 } else { 1 });
        assert_eq!(
            pin_intent(&store.db, &ids[0])
                .get(Field::SplitPartner)
                .unwrap()
                .updated_at_ms,
            1124
        );
    }
}

#[test]
fn unapplied_split_intent_refuses_mount_without_erasing_original_evidence() {
    let fixture = fixture(1);
    let db = fixture.connection();
    let mut pending = intents(&db);
    pending
        .edit(
            Field::SplitPartner,
            "00000000-0000-0000-0000-000000000001".into(),
            81,
            None,
        )
        .unwrap();
    db.execute(
        "UPDATE tab_rows SET content_intent=?,content_stamp=81 WHERE local_id='pin-a'",
        [ContentIntentValue(pending)],
    )
    .unwrap();
    let before = fixture.scan().digest();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &fixture.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(fixture.scan().digest(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}
