use super::*;
use phi_core::{
    settings::{ALL, Key},
    wire::{Scalar, SettingValue},
};

fn encoded(value: &SettingValue) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend(value.encode());
    bytes
}
fn insert(db: &Connection, key: &str, value: &SettingValue, adoption: i64) {
    let (kind, boolean, integer, text) = match &value.value {
        None => (0, None, None, None),
        Some(Scalar::Bool(v)) => (1, Some(*v), None, None),
        Some(Scalar::Int(v)) => (2, None, Some(*v), None),
        Some(Scalar::String(v)) => (3, None, None, Some(v.as_str())),
    };
    db.execute("INSERT INTO setting_values(key,value_kind,bool_value,integer_value,text_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES(?,?,?,?,?,?,?,0,?,0)",params![key,kind,boolean,integer,text,value.updated_at_ms,phi_core::merge::value_signature(value),adoption]).unwrap();
}
fn fixture_named(account: &str) -> Fixture {
    let fixture = Fixture::new_named(account);
    let db = fixture.connection();
    for key in ALL {
        if let Some(value) = key.default_value() {
            insert(
                &db,
                key.as_str(),
                &SettingValue {
                    value: Some(value),
                    ..Default::default()
                },
                0,
            );
        }
    }
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    fixture
}
fn fixture() -> Fixture {
    fixture_named("account")
}
fn edit(operation: u8, key: Key, value: Scalar) -> Request {
    let mut request = request(operation, "unused");
    request.command = Command::EditSetting { key, value };
    request
}
fn account(db: &Connection, key: &str) -> SettingValue {
    let (signature, stamp): (Vec<u8>, i64) = db
        .query_row(
            "SELECT stamped_signature,stamp FROM setting_values WHERE key=?",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let mut value = SettingValue::decode(&signature).unwrap();
    value.updated_at_ms = stamp;
    value
}
fn pending(db: &Connection, key: &str) -> Option<SettingValue> {
    let bytes: Option<Vec<u8>> = db
        .query_row(
            "SELECT pending_intent FROM setting_values WHERE key=?",
            [key],
            |r| r.get(0),
        )
        .unwrap();
    bytes.map(|bytes| {
        assert_eq!(bytes[0], 1);
        SettingValue::decode(&bytes[1..]).unwrap()
    })
}

#[test]
fn settings_stamp_intent_display_invalidation_and_receipt_survive_a_lost_result() {
    let fixture = fixture();
    let db = fixture.connection();
    let value = SettingValue {
        value: Some(Scalar::String("performance".into())),
        updated_at_ms: 80,
        unknown: vec![0xa0, 6, 7],
    };
    let stand_in = encoded(&SettingValue::string("balanced", 0));
    db.execute("UPDATE setting_values SET text_value='performance',stamp=80,stamped_signature=?,adoption_state=2,applicability=2,held_remote=?,stand_in=? WHERE key='layoutMode'",params![phi_core::merge::value_signature(&value),encoded(&value),stand_in]).unwrap();
    let request = edit(80, Key::LayoutMode, Scalar::String("balanced".into()));
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    let current = account(&store.db, "layoutMode");
    assert_eq!(
        current,
        SettingValue {
            value: Some(Scalar::String("balanced".into())),
            updated_at_ms: 1123,
            unknown: value.unknown
        }
    );
    assert_eq!(pending(&store.db, "layoutMode"), Some(current));
    let display: (i64, Option<Vec<u8>>, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT applicability,held_remote,stand_in FROM setting_values WHERE key='layoutMode'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(display, (0, None, Some(stand_in)));
    assert_eq!(title(&store.db), "é");
    assert_eq!(header(&store.db).unwrap(), (1, 3));
    let mut different = request.clone();
    different.command = Command::EditSetting {
        key: Key::LayoutMode,
        value: Scalar::String("comfortable".into()),
    };
    assert_eq!(
        store.execute_at(store.token(), &different, date()),
        Err(Error::OperationIdConflict)
    );
}

#[test]
fn setting_failure_boundaries_rollback_complete_data_and_retry_once() {
    for failure in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = fixture();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = edit(81, Key::Appearance, Scalar::Int(2));
        store.failure = Some(failure);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{failure:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{failure:?}");
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        assert!(
            store
                .receipt(store.token(), request.operation)
                .unwrap()
                .is_none()
        );
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(
            account(&store.db, Key::Appearance.as_str()).updated_at_ms,
            1124
        );
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome
        );
    }
}

#[test]
fn settings_noops_and_invalid_inputs_leave_clock_pending_and_render_evidence_unchanged() {
    let fixture = fixture();
    let db = fixture.connection();
    db.execute(
        "DELETE FROM setting_values WHERE key='PhiCurrentThemeId'",
        [],
    )
    .unwrap();
    // Retain noncanonical field order in a valid signature and pending value.
    let signature = vec![
        0xa0, 6, 7, 0x1a, 8, b'b', b'a', b'l', b'a', b'n', b'c', b'e', b'd',
    ];
    let mut raw = vec![1, 8, 80];
    raw.extend(&signature);
    db.execute("UPDATE setting_values SET stamp=80,stamped_signature=?,adoption_state=3,pending_intent=?,applicability=1,stand_in=? WHERE key='layoutMode'",params![signature,raw,encoded(&SettingValue::string("balanced",0))]).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let noop = edit(82, Key::LayoutMode, Scalar::String("balanced".into()));
    assert_eq!(
        store.execute_at(store.token(), &noop, date()).unwrap(),
        Outcome::Unchanged(StoreRevision::new(0).unwrap())
    );
    for (op, key, value, reason) in [
        (
            83,
            Key::Appearance,
            Scalar::Int(3),
            Rejection::InvalidSetting,
        ),
        (
            84,
            Key::LayoutMode,
            Scalar::Bool(false),
            Rejection::InvalidSetting,
        ),
        (
            85,
            Key::PinScope,
            Scalar::String("app".into()),
            Rejection::InvalidState,
        ),
        (
            89,
            Key::Theme,
            Scalar::String("new".into()),
            Rejection::NotFound,
        ),
    ] {
        assert_eq!(
            store
                .execute_at(store.token(), &edit(op, key, value), date())
                .unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason
            }
        );
    }
    let retained: (Vec<u8>, Vec<u8>) = store
        .db
        .query_row(
            "SELECT stamped_signature,pending_intent FROM setting_values WHERE key='layoutMode'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(retained, (signature, raw));
    assert_eq!(store.control.state().unwrap().high_water, 80);
    assert_eq!(header(&store.db).unwrap(), (0, 7));
}

#[test]
fn settings_account_switching_preserves_offline_edits_without_recapturing_defaults() {
    let a = fixture_named("a");
    let b = fixture_named("b");
    let mut a_lock = locking::AccountLock::acquire(&a.dir).unwrap();
    let mut b_lock = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut a_control = ControlStore::open(&mut a_lock, &a.identity).unwrap();
    let mut a_store = Store::open(&mut a_control, &a.path).unwrap();
    let stale = a_store.token();
    let change = edit(86, Key::Theme, Scalar::String("account-a-theme".into()));
    a_store.execute_at(stale, &change, date()).unwrap();
    let a_value = account(&a_store.db, Key::Theme.as_str());
    drop(a_store);
    drop(a_control);
    let mut b_control = ControlStore::open(&mut b_lock, &b.identity).unwrap();
    let mut b_store = Store::open(&mut b_control, &b.path).unwrap();
    assert_eq!(
        b_store.execute_at(stale, &change, date()),
        Err(Error::StaleSession)
    );
    assert_eq!(account(&b_store.db, Key::Theme.as_str()).str(), "default");
    let b_change = edit(86, Key::Theme, Scalar::String("account-b-theme".into()));
    b_store
        .execute_at(b_store.token(), &b_change, date())
        .unwrap();
    let mut a_control = ControlStore::open(&mut a_lock, &a.identity).unwrap();
    let mut a_store = Store::open(&mut a_control, &a.path).unwrap();
    assert_eq!(
        a_store.execute_at(stale, &change, date()),
        Err(Error::StaleSession)
    );
    assert_eq!(account(&a_store.db, Key::Theme.as_str()), a_value);
    assert_eq!(pending(&a_store.db, Key::Theme.as_str()), Some(a_value));
    assert_eq!(
        a_store
            .execute_at(a_store.token(), &change, date())
            .unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    assert_eq!(
        account(&b_store.db, Key::Theme.as_str()).str(),
        "account-b-theme"
    );
}

#[test]
fn unknown_setting_values_reseed_time_and_survive_unrelated_edits() {
    let fixture = fixture();
    let db = fixture.connection();
    let future = SettingValue {
        value: None,
        updated_at_ms: 9000,
        unknown: vec![0x2a, 3, 1, 2, 3],
    };
    insert(&db, "futureKey", &future, 2);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut request = edit(87, Key::Appearance, Scalar::Int(2));
    store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        account(&store.db, Key::Appearance.as_str()).updated_at_ms,
        9001
    );
    let first = pending(&store.db, Key::Appearance.as_str());
    request.operation = OperationId::from_bytes([88; 16]);
    request.expected_revision = None;
    request.command = Command::EditSetting {
        key: Key::LayoutMode,
        value: Scalar::String("performance".into()),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(pending(&store.db, Key::Appearance.as_str()), first);
    assert_eq!(account(&store.db, "futureKey"), future);
}

#[test]
fn unsupported_or_inconsistent_setting_records_refuse_mount_without_changing_evidence() {
    for case in 0..21 {
        let fixture = fixture();
        let db = fixture.connection();
        let current = account(&db, "layoutMode");
        let pending = encoded(&current);
        match case {
            0 => {
                db.execute("UPDATE setting_values SET adoption_state=3,pending_intent=? WHERE key='layoutMode'",[&pending]).unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE setting_values SET stamped_signature=? WHERE key='layoutMode'",
                    [SettingValue::string("balanced", 1).encode()],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "UPDATE setting_values SET stamped_signature=x'1000' WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            3 => {
                db.execute(
                    "UPDATE setting_values SET stamped_signature=x'ff' WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            4 => {
                db.execute("UPDATE setting_values SET adoption_state=3,pending_intent=x'02' WHERE key='layoutMode'",[]).unwrap();
            }
            5 => {
                db.execute("UPDATE setting_values SET adoption_state=3,pending_intent=x'011000' WHERE key='layoutMode'",[]).unwrap();
            }
            6 => {
                db.execute(
                    "UPDATE setting_values SET adoption_state=3 WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            7 => {
                db.execute(
                    "UPDATE setting_values SET pending_intent=? WHERE key='layoutMode'",
                    [&pending],
                )
                .unwrap();
            }
            8 => {
                db.execute(
                    "UPDATE setting_values SET stamp=1 WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            9 => {
                db.execute("UPDATE setting_values SET adoption_state=2,pending_intent=? WHERE key='layoutMode'",[&pending]).unwrap();
            }
            10 => {
                db.execute(
                    "UPDATE setting_values SET adoption_state=1 WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            11 => {
                insert(
                    &db,
                    "PhiPinnedTabScope",
                    &SettingValue::string("profile", 0),
                    0,
                );
            }
            12 => {
                db.execute(
                    "UPDATE setting_values SET applicability=1 WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            13 => {
                db.execute(
                    "UPDATE setting_values SET stand_in=? WHERE key='layoutMode'",
                    [encoded(&SettingValue::string("balanced", 1))],
                )
                .unwrap();
            }
            14 => {
                db.execute(
                    "UPDATE setting_values SET stand_in=x'011000' WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            15 => {
                db.execute("UPDATE setting_values SET applicability=2,held_remote=?,stand_in=? WHERE key='layoutMode'",params![encoded(&SettingValue::string("performance",0)),&pending]).unwrap();
            }
            16 => {
                db.execute(
                    "UPDATE setting_values SET applicability=2,stand_in=? WHERE key='layoutMode'",
                    [&pending],
                )
                .unwrap();
            }
            17 => {
                db.execute(
                    "UPDATE setting_values SET held_remote=? WHERE key='layoutMode'",
                    [&pending],
                )
                .unwrap();
            }
            18 => {
                db.execute(
                    "UPDATE setting_values SET revision=1 WHERE key='layoutMode'",
                    [],
                )
                .unwrap();
            }
            19 => {
                for key in ["é", "e\u{301}"] {
                    insert(&db, key, &SettingValue::default(), 2);
                }
            }
            20 => {
                db.execute("UPDATE setting_values SET value_kind=5,text_value=NULL,raw_value=x'ff' WHERE key='layoutMode'",[]).unwrap();
            }
            _ => unreachable!(),
        }
        drop(db);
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
            "case {case}"
        );
        assert_eq!(fixture.scan().digest(), before, "case {case}");
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

/// The eleventh synced setting (Mac `newTabsAtTop`, owner's decision of
/// 2026-11-22; slice 6). A store whose first rows predate the key holds no
/// register for it: the read shows the default, an edit to the default changes
/// nothing, and the first real edit creates the register as an account edit
/// (adoption 3, pending intent, a reserved stamp). Every other missing ordinary
/// register stays `NotFound` (`settings_noops_and_invalid_inputs_...`).
#[test]
fn a_store_made_before_the_eleventh_setting_shows_its_default_and_creates_it_on_edit() {
    use crate::data::read::{Content, Family};
    let fixture = fixture();
    let db = fixture.connection();
    db.execute("DELETE FROM setting_values WHERE key='newTabsAtTop'", [])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let shown = |store: &Store<'_, '_>| match store
        .read(store.token(), Family::Settings)
        .unwrap()
        .content
    {
        Content::Settings(settings) => settings
            .into_iter()
            .map(|s| (s.key, s.value))
            .collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    let listed = shown(&store);
    assert_eq!(listed.len(), 11);
    assert_eq!(
        listed.last(),
        Some(&(Key::NewTabsAtTop, Some(Scalar::Bool(false))))
    );
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &edit(90, Key::NewTabsAtTop, Scalar::Bool(false)),
                date()
            )
            .unwrap(),
        Outcome::Unchanged(StoreRevision::new(0).unwrap())
    );
    let absent: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM setting_values WHERE key='newTabsAtTop'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(absent, 0, "a no-op writes no register");
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &edit(91, Key::NewTabsAtTop, Scalar::Bool(true)),
                date()
            )
            .unwrap(),
        Outcome::Changed(_)
    ));
    let value = account(&store.db, "newTabsAtTop");
    assert_eq!(value.value, Some(Scalar::Bool(true)));
    assert!(value.updated_at_ms > 0);
    let (adoption, pending): (i64, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT adoption_state,pending_intent FROM setting_values WHERE key='newTabsAtTop'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((adoption, pending), (3, Some(encoded(&value))));
    assert_eq!(
        shown(&store).last(),
        Some(&(Key::NewTabsAtTop, Some(Scalar::Bool(true))))
    );
}
