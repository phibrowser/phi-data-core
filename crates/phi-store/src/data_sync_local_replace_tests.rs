//! PHI-1716 "Use your account's data": unpaired purge before pairing.
//! Owner decisions 2026-10-31 (owner may override).
use super::bookmark_replica_tests::tree;
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use crate::data::local_replace::{LocalReplace, ReplaceRefusal};
use crate::data::tests::cleanup_tests::reenrollment_tests::{self as fresh_account, FRESH};
use phi_core::{
    pins,
    settings::Key,
    wire::{Scalar, commits},
};
use rusqlite::types::Value;
use std::collections::BTreeSet;

fn replace_op() -> OperationId {
    OperationId::from_bytes([0x16; 16])
}
fn work() -> LocalProfileId {
    LocalProfileId::new("Work".into()).unwrap()
}
fn deleting() -> BTreeSet<LocalProfileId> {
    [work()].into_iter().collect()
}
/// A never-enrolled store: the Default Profile and its root, the Pin scope
/// register, one setting register at its seed, and optionally an extra Profile.
fn store_fixture(seed: u8, extra: bool) -> Fixture {
    let f = Fixture::new_replica("account", [seed; 16]);
    let db = f.connection();
    db.execute_batch(
        "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
    )
    .unwrap();
    fixture_pin_scope(&db, 0).unwrap();
    let v = phi_core::wire::SettingValue {
        value: Some(Scalar::Bool(false)),
        ..Default::default()
    };
    db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
    if extra {
        db.execute_batch("INSERT INTO profiles VALUES('Work','work-guid','Work',NULL,NULL,0,0,0);")
            .unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,pin_dormant,parent_id,revision) SELECT 'work-root',2,0,title,url,0,created_at,updated_at,0,'',0,0,0,'Work',0,0,NULL,0 FROM tab_rows WHERE local_id='root'", []).unwrap();
        db.execute_batch("INSERT INTO bookmark_roots VALUES('Work',0,'','work-root')")
            .unwrap();
    }
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    f
}
fn command(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(2_000_000),
        )
        .unwrap()
}
/// Local content of every replaced family, with distinctive titles.
fn populate(store: &mut Store<'_, '_>, ops: &mut Operations, settings: bool) {
    tree(store, ops);
    for profile in ["Default", "Work"] {
        let Outcome::SpaceCreated { id, .. } = command(
            store,
            ops,
            Command::CreateSpace(phi_core::commands::CreateSpace {
                profile: LocalProfileId::new(profile.into()).unwrap(),
                name: format!("old {profile} space"),
                color_hex: "#123".into(),
                icon_name: "work".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        ) else {
            panic!()
        };
        // A local linked palette is purged with every other preference.
        let real = |v| phi_core::numeric::FiniteReal::new(v).unwrap();
        command(
            store,
            ops,
            Command::SetSpacePresentation(phi_core::commands::SetSpacePresentation {
                id,
                value: phi_core::commands::SpacePresentation::ThemePalette(
                    phi_core::commands::ThemePalette {
                        hue: real(0.3),
                        saturation: real(0.5),
                        brightness: real(0.6),
                        harmony: phi_core::commands::PaletteHarmony::Analogous,
                    },
                ),
            }),
        );
    }
    command(
        store,
        ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "old-local.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    );
    command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "old local pin".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://old-local.test/pin".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: Some(0),
        }),
    );
    // A local setting value survives a replace (native: keys the account lacks
    // keep their local value), so replica witnesses leave settings alone.
    if settings {
        command(
            store,
            ops,
            Command::EditSetting {
                key: Key::SelectionTint,
                value: Scalar::Bool(true),
            },
        );
    }
}
const DATA_TABLES: &[&str] = &[
    "profiles",
    "spaces",
    "tab_rows",
    "tab_assets",
    "bookmark_roots",
    "url_rules",
    "data_settings",
    "setting_values",
    "space_preferences",
    "profile_mappings",
    "space_mappings",
    "entity_cursors",
    "live_rejections",
    "pin_identity_repairs",
    "pin_repair_candidates",
    "pin_repair_references",
    "sync_state",
    "kind_sync_state",
    "unreadable_arrivals",
    "unmatched_tombstones",
    "prepared_batches",
    "prepared_commits",
    "prepared_dependencies",
    "host_effects",
    "import_staging",
    "import_chunks",
    "legacy_extensions",
    "profile_local_state",
    "space_local_state",
];
/// Every data table, rows in key order, without revision and wall-date
/// columns. Local IDs of kept rows are identical by construction.
fn data(db: &Connection) -> Vec<(String, Vec<Vec<Value>>)> {
    DATA_TABLES
        .iter()
        .map(|table| {
            let mut stmt = db
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
                .unwrap();
            let keep: Vec<usize> = (0..stmt.column_count())
                .filter(|&i| {
                    !matches!(
                        stmt.column_name(i).unwrap(),
                        "revision" | "created_at" | "updated_at"
                    )
                })
                .collect();
            let rows = stmt
                .query_map([], |r| {
                    keep.iter()
                        .map(|&i| r.get::<_, Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            (table.to_string(), rows)
        })
        .collect()
}

/// The default Space of a new device, as `InitializeAccount` writes it for
/// the Default Profile (`data_first_rows.rs`): the reference for what a
/// replace leaves since the owner's decision of 2026-11-22. The native test
/// module compares the replace with a real first-rows store as well.
fn new_device_space(db: &Connection) {
    use phi_core::commands::InitializeAccount;
    db.execute("INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,'Default',?,?,?,0,0,?,?,0,0)",params![InitializeAccount::SPACE_ID,InitializeAccount::SPACE_NAME,InitializeAccount::SPACE_COLOR_HEX,InitializeAccount::SPACE_ICON_NAME,TimestampValue(LocalTimestamp::from_unix_milliseconds(2_000_000)),TimestampValue(LocalTimestamp::from_unix_milliseconds(2_000_000))]).unwrap();
    db.execute(
        "INSERT INTO space_local_state VALUES(?,NULL,?,0)",
        params![
            InitializeAccount::SPACE_ID,
            crate::values::MetadataSeedValue(super::super::super::first_rows::seed().unwrap())
        ],
    )
    .unwrap();
}

#[test]
fn replace_leaves_exactly_a_fresh_store_and_one_receipt() {
    let fx = store_fixture(201, true);
    let fresh = store_fixture(202, false);
    {
        // The fresh reference keeps the same local setting value, at its seed.
        let db = fresh.connection();
        let v = phi_core::wire::SettingValue {
            value: Some(Scalar::Bool(true)),
            ..Default::default()
        };
        db.execute("UPDATE setting_values SET bool_value=1,stamped_signature=? WHERE key='PhiSelectionTintEnabled'", [phi_core::merge::value_signature(&v)]).unwrap();
        new_device_space(&db);
    }
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut store, &mut ops, true);
    assert!(matches!(
        store.replace_local_data(
            store.token(),
            replace_op(),
            &[LocalProfileId::new("Default".into()).unwrap()]
                .into_iter()
                .collect()
        ),
        Err(Error::LocalReplaceRefused(
            ReplaceRefusal::ProfileNotDeletable(_)
        ))
    ));
    let receipt: LocalReplace = store
        .replace_local_data(store.token(), replace_op(), &deleting())
        .unwrap();
    let p = &receipt.purged;
    assert_eq!(p.profiles, vec!["Work".to_string()]);
    assert_eq!(
        (
            p.spaces.len(),
            p.pins.len(),
            p.rules.len(),
            p.settings.len()
        ),
        (2, 1, 1, 1)
    );
    // Two tree rows, two Space roots and the Work Profile's root.
    assert_eq!(p.bookmarks.len(), 5);
    // Exact retry returns the receipt and changes nothing; another request conflicts.
    let scan = fx.scan();
    assert_eq!(
        store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap(),
        receipt
    );
    assert_eq!(fx.scan(), scan);
    assert!(matches!(
        store.replace_local_data(store.token(), replace_op(), &BTreeSet::new()),
        Err(Error::OperationIdConflict)
    ));
    drop(store);
    let store = Store::open(&mut control, &fx.path).unwrap();
    assert_eq!(
        store
            .inspect_local_replace(store.token(), replace_op())
            .unwrap(),
        Some(receipt)
    );
    // Byte-for-byte equal to the data tables of a freshly created store with
    // the default Space of a new device.
    assert_eq!(data(&store.db), data(&fresh.connection()));
}

#[test]
fn inventory_counts_exactly_what_the_replace_purges_and_a_fresh_store_is_empty() {
    use crate::data::local_replace::Inventory;
    let fresh = store_fixture(221, false);
    {
        let mut lock = locking::AccountLock::acquire(&fresh.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fresh.identity).unwrap();
        let store = Store::open(&mut control, &fresh.path).unwrap();
        let counts = store.local_replace_inventory(store.token()).unwrap();
        assert_eq!(
            counts,
            Inventory {
                profiles: 1,
                ..Default::default()
            }
        );
        assert!(counts.is_empty());
    }
    let fx = store_fixture(222, true);
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut store, &mut ops, true);
    // A second rule, soft-deleted: purged, but not shown and not data.
    command(
        &mut store,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "old-deleted.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Incognito,
                index: None,
            }],
            ..Default::default()
        }),
    );
    let deleted: String = store
        .db
        .query_row(
            "SELECT local_id FROM url_rules WHERE host='old-deleted.test'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    command(
        &mut store,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            deletes: vec![phi_core::ids::LocalRuleId::new(deleted).unwrap()],
            ..Default::default()
        }),
    );
    let scan = fx.scan();
    let counts = store.local_replace_inventory(store.token()).unwrap();
    assert_eq!(fx.scan(), scan, "the inventory is read-only");
    assert!(!counts.is_empty());
    let receipt = store
        .replace_local_data(store.token(), replace_op(), &deleting())
        .unwrap();
    let p = &receipt.purged;
    assert_eq!((counts.profiles, p.profiles.len()), (2, 1));
    assert_eq!(counts.spaces, p.spaces.len());
    assert_eq!(counts.non_default_spaces, p.spaces.len());
    assert_eq!(counts.pins, p.pins.len());
    assert_eq!(counts.rules + counts.deleted_rules, p.rules.len());
    assert!(counts.deleted_rules > 0);
    // The receipt's bookmark list also holds the canonical roots that go with
    // their Spaces (one each) and with the deleted Work Profile.
    assert_eq!(
        counts.bookmarks + counts.folders + counts.spaces + 1,
        p.bookmarks.len()
    );
    assert!(counts.bookmarks > 0 && counts.folders > 0 && counts.pins > 0);
    // What is left is what a new device holds: the Default Profile and the
    // fresh default Space (owner decision of 2026-11-22).
    let after = store.local_replace_inventory(store.token()).unwrap();
    assert_eq!(
        after,
        Inventory {
            profiles: 1,
            spaces: 1,
            ..Default::default()
        }
    );
    assert!(after.is_empty());
}

/// M5 slice K3, D(2) (2026-11-19). Old rule: any Profile with
/// `availability<>0` refused the replace with `PendingWork`, so a Profile that
/// left the device outside the core blocked "Use your account's data" for
/// good. New rule: only a Profile under a deletion (`availability=1`) does.
/// The replace purges an absent Profile's Spaces, Pins, bookmarks and rules
/// as it purges every local row, and keeps its row and default root as it
/// keeps every Profile that it does not remove; an absent Profile cannot be
/// named for removal (the host has no native Profile of it to remove).
#[test]
fn replace_purges_an_absent_profiles_data_and_keeps_its_row() {
    use crate::data::{pairing_review::NativeProfile, profile_reconcile::Reconciliation};
    let fx = store_fixture(205, true);
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut store, &mut ops, true);
    let work_rows = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT (SELECT count(*) FROM tab_rows WHERE profile_id='Work')+(SELECT count(*) FROM spaces WHERE profile_id='Work')",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert!(work_rows(&store) > 1, "Work holds a Space and its root");
    let listed = [NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }];
    assert!(matches!(
        store
            .reconcile_native_profiles(store.token(), &listed)
            .unwrap(),
        Reconciliation::Changed { ref changed, .. } if changed.absent == [work()]
    ));
    assert!(matches!(
        store.replace_local_data(store.token(), replace_op(), &deleting()),
        Err(Error::LocalReplaceRefused(
            ReplaceRefusal::ProfileNotDeletable(_)
        ))
    ));
    let receipt = store
        .replace_local_data(store.token(), replace_op(), &BTreeSet::new())
        .unwrap();
    let p = &receipt.purged;
    assert!(p.profiles.is_empty());
    assert_eq!((p.spaces.len(), p.pins.len(), p.rules.len()), (2, 1, 1));
    // Only the Work Profile's row and its default root are left of it.
    let (availability, root): (i64, String) = store
        .db
        .query_row(
            "SELECT p.availability,r.root_id FROM profiles p JOIN bookmark_roots r ON r.profile_id=p.local_id AND r.space_ref_kind=0 WHERE p.local_id='Work'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((availability, root.as_str()), (2, "work-root"));
    assert_eq!(work_rows(&store), 1);
    drop(store);
    let store = Store::open(&mut control, &fx.path).unwrap();
    assert_eq!(
        store
            .inspect_local_replace(store.token(), replace_op())
            .unwrap(),
        Some(receipt)
    );
}

#[test]
fn replace_is_refused_once_any_enrollment_history_or_pending_work_exists() {
    for case in 0..5 {
        // Pairing fixtures inventory only the Default Profile.
        let extra = case >= 3;
        let request: BTreeSet<LocalProfileId> = if extra { deleting() } else { BTreeSet::new() };
        let fx = store_fixture(203, extra);
        {
            let db = fx.connection();
            match case {
                3 => {
                    db.execute(
                        "INSERT INTO legacy_extensions VALUES('mac',x'01','field',1,0,0,NULL)",
                        [],
                    )
                    .unwrap();
                }
                4 => {
                    db.execute(
                        "UPDATE profiles SET availability=1 WHERE local_id='Work'",
                        [],
                    )
                    .unwrap();
                }
                _ => {}
            }
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        let expected = match case {
            0 => {
                // Joined and pairing begun: its Profile key children exist.
                pairing_completion_tests::prepared(&mut store);
                ReplaceRefusal::LifecycleHistory
            }
            1 => {
                // Paired: mappings and sync state.
                let private = pairing_completion_tests::prepared(&mut store);
                store
                    .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
                    .unwrap();
                ReplaceRefusal::SyncHistory
            }
            2 => {
                store
                    .db
                    .execute("INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,NULL,0,0,NULL,0,0,0,0,0,NULL,1)", [])
                    .unwrap();
                ReplaceRefusal::SyncHistory
            }
            3 => ReplaceRefusal::ImportedLegacyData,
            _ => ReplaceRefusal::PendingWork,
        };
        let before = fx.scan();
        assert_eq!(
            store
                .replace_local_data(store.token(), replace_op(), &request)
                .unwrap_err()
                .to_string(),
            Error::LocalReplaceRefused(expected).to_string(),
            "case {case}"
        );
        assert_eq!(fx.scan(), before, "case {case}");
    }
    // A store sealed for account deletion refuses with the deletion gate.
    let fx = store_fixture(203, false);
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    store
        .seal_account_deletion(store.token(), OperationId::from_bytes([0x37; 16]))
        .unwrap();
    let before = fx.scan();
    assert!(matches!(
        store.replace_local_data(store.token(), replace_op(), &BTreeSet::new()),
        Err(Error::AccountDeleted)
    ));
    assert_eq!(fx.scan(), before);
}

#[test]
fn replace_write_faults_roll_back_or_recover_one_receipt() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let fx = store_fixture(204, true);
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        let mut ops = Operations::default();
        populate(&mut store, &mut ops, true);
        let before = fx.scan();
        store.failure = Some(failure);
        assert!(
            store
                .replace_local_data(store.token(), replace_op(), &deleting())
                .is_err()
        );
        store.failure = None;
        if failure == Failure::Commit {
            drop(store);
            store = Store::open(&mut control, &fx.path).unwrap();
            assert!(
                store
                    .inspect_local_replace(store.token(), replace_op())
                    .unwrap()
                    .is_some()
            );
        } else {
            assert_eq!(fx.scan(), before);
        }
        let receipt = store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap();
        assert_eq!(receipt.purged.profiles, vec!["Work".to_string()]);
    }
}

fn device_key() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[101; 32]).unwrap()
}
#[test]
fn replace_crash_child() {
    let Ok(path) = std::env::var("PHI_REPLACE_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_REPLACE_STEP").unwrap();
    let draft = std::env::var("PHI_REPLACE_DRAFT").ok().map(|hex| {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        phi_core::keys::bootstrap::Draft::decode(&bytes).unwrap()
    });
    if std::env::var("PHI_REPLACE_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    if step == "purge" {
        store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap();
    } else {
        // The first durable step of the setup that follows the purge.
        store
            .stage_bootstrap(store.token(), FRESH.bootstrap, &draft.unwrap())
            .unwrap();
    }
    std::process::exit(82);
}

#[test]
fn replace_process_exit_around_the_purge_and_the_setup_that_follows() {
    for step in ["purge", "setup"] {
        for when in ["before_commit", "before_ack"] {
            let fx = store_fixture(205, true);
            let (draft, code) =
                phi_core::keys::bootstrap::Draft::generate(device_key().public_key().unwrap())
                    .unwrap();
            let before = {
                let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
                let mut store = Store::open(&mut control, &fx.path).unwrap();
                let mut ops = Operations::default();
                populate(&mut store, &mut ops, true);
                if step == "setup" {
                    store
                        .replace_local_data(store.token(), replace_op(), &deleting())
                        .unwrap();
                }
                fx.scan()
            };
            let encoded: String = draft.encode().iter().map(|b| format!("{b:02x}")).collect();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::sync_tests::local_replace_tests::replace_crash_child",
                    "--nocapture",
                ])
                .env("PHI_REPLACE_DATA", &fx.path)
                .env("PHI_REPLACE_STEP", step)
                .env("PHI_REPLACE_WHEN", when)
                .env("PHI_REPLACE_DRAFT", encoded)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if when == "before_commit" { 81 } else { 82 }),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
            let mut store = Store::open(&mut control, &fx.path).unwrap();
            if step == "purge" {
                let seen = store
                    .inspect_local_replace(store.token(), replace_op())
                    .unwrap();
                assert_eq!(seen.is_some(), when == "before_ack");
                if when == "before_commit" {
                    assert_eq!(fx.scan(), before);
                }
                store
                    .replace_local_data(store.token(), replace_op(), &deleting())
                    .unwrap();
            } else {
                let seen = store
                    .inspect_bootstrap(store.token(), FRESH.bootstrap)
                    .unwrap();
                assert_eq!(seen.is_some(), when == "before_ack");
                if when == "before_commit" {
                    assert_eq!(fx.scan(), before);
                }
            }
            // Exact replay of the bootstrap, then the whole enrollment and pairing.
            fresh_account::bootstrap_again(&mut store, &draft);
            fresh_account::enroll_again(&mut store, &device_key(), &draft, code.expose());
            // Paired after the purge: the receipt still validates, no old row
            // came back, and another replace is refused.
            drop(store);
            let mut store = Store::open(&mut control, &fx.path).unwrap();
            assert!(
                store
                    .inspect_local_replace(store.token(), replace_op())
                    .unwrap()
                    .is_some()
            );
            for sql in [
                "SELECT count(*) FROM spaces WHERE local_id<>'default-space' OR name<>'Default'",
                "SELECT count(*) FROM url_rules",
                "SELECT count(*) FROM tab_rows WHERE row_kind=3",
                "SELECT count(*) FROM profiles WHERE local_id='Work'",
                "SELECT count(*) FROM tab_rows WHERE title LIKE 'old %'",
            ] {
                assert_eq!(
                    store.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(),
                    0,
                    "{sql}"
                );
            }
            assert!(store.require_sync_available().is_ok());
            assert!(matches!(
                store.replace_local_data(
                    store.token(),
                    OperationId::from_bytes([0x17; 16]),
                    &BTreeSet::new()
                ),
                Err(Error::LocalReplaceRefused(ReplaceRefusal::SyncHistory))
            ));
        }
    }
}

#[test]
fn replace_contradictory_receipts_refuse_mount_without_erasing_history() {
    for case in 0..4 {
        let fx = store_fixture(206, true);
        {
            let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
            let mut store = Store::open(&mut control, &fx.path).unwrap();
            let mut ops = Operations::default();
            populate(&mut store, &mut ops, true);
            store
                .replace_local_data(store.token(), replace_op(), &deleting())
                .unwrap();
        }
        let db = fx.connection();
        let change = [
            "", // control
            "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=38",
            "UPDATE lifecycle_journals SET stage=2 WHERE kind=38",
            "UPDATE lifecycle_journals SET outcome=NULL WHERE kind=38",
        ][case];
        db.execute_batch(&format!(
            "{change}; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1"
        ))
        .unwrap();
        drop(db);
        let before = fx.scan();
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let opened = Store::open(&mut control, &fx.path);
        assert_eq!(opened.is_ok(), case == 0, "case {case}");
        drop(opened);
        if case != 0 {
            assert_eq!(fx.scan(), before);
        }
    }
}

/// The replace deletes every Space row, `default-space` included; the account's
/// default Space lands as `default-space` at the first pull. After settling the
/// replaced store holds exactly that row, bound to Default, with no Space
/// mapping, as the other replica does.
fn assert_only_the_account_default_space(replaced: &Store<'_, '_>, other: &Store<'_, '_>) {
    let spaces = |db: &Connection| -> (Vec<(String, String)>, i64) {
        let rows = db
            .prepare("SELECT local_id,profile_id FROM spaces ORDER BY local_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mapped = db
            .query_row(
                "SELECT count(*) FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id='default-space'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (rows, mapped)
    };
    let replaced = spaces(&replaced.db);
    assert_eq!(
        replaced,
        (
            vec![("default-space".to_string(), "Default".to_string())],
            0
        )
    );
    assert_eq!(replaced, spaces(&other.db));
}
/// The account's bookmarks, rules and Pins as tag:version:deleted, and its
/// Space entities by Space ID.
type Published = (
    Vec<String>,
    std::collections::BTreeMap<String, phi_core::wire::SpaceEntity>,
);
fn published(server: &Service) -> Published {
    use phi_core::wire::EntityKind;
    let others = server
        .rows
        .values()
        .filter(|r| {
            matches!(
                r.kind,
                commits::Kind::Bookmark | commits::Kind::UrlRule | commits::Kind::Pin
            )
        })
        .map(|r| format!("{}:{}:{}", r.tag, r.version, r.deleted))
        .collect();
    let spaces = server
        .entities(commits::Kind::Space)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::Space(s)) => Some((s.space_uuid.clone(), s)),
            _ => None,
        })
        .collect();
    (others, spaces)
}
/// What a replaced device published after its pairing: nothing of its old
/// rows. Every bookmark, rule and Pin of the account and every Space other
/// than the default one are as they were. The account's default Space keeps
/// every field it had; a field that its entity lacked is filled at the fresh
/// seed's value (stamp zero), as by any new device that joins: the fresh
/// default Space is a new device's, not the old one.
fn assert_published_nothing_old(before: &Published, after: &Published) {
    assert_eq!(after.0, before.0);
    let (mut old, mut new) = (before.1.clone(), after.1.clone());
    let old_default = old.remove("default-space").unwrap();
    let new_default = new.remove("default-space").unwrap();
    assert_eq!(new, old);
    let seed = phi_core::wire::SettingValue {
        value: Some(Scalar::Int(-1)),
        ..Default::default()
    };
    let mut expected = old_default.clone();
    for field in [
        &mut expected.overlay_opacity_light,
        &mut expected.overlay_opacity_dark,
    ] {
        field.get_or_insert(seed.clone());
    }
    assert_eq!(new_default, expected);
}

#[test]
fn replace_then_pair_lands_only_the_account_data_on_every_replica() {
    for limit in [1, 25] {
        let fa = store_fixture(211, true);
        let fb = store_fixture(212, false);
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let mut ops = Operations::default();
        // A holds local data before it ever enrolls: the default Space of its
        // first rows, which the user renamed and recoloured, and more.
        a.commit_lifecycle(|db| {
            new_device_space(db);
            Ok(())
        })
        .unwrap();
        populate(&mut a, &mut ops, false);
        command(
            &mut a,
            &mut ops,
            Command::EditSpace(phi_core::commands::EditSpace {
                id: phi_core::ids::LocalSpaceId::new("default-space".into()).unwrap(),
                name: Some("old default name".into()),
                color_hex: Some("#111111".into()),
                icon_name: None,
            }),
        );
        // B is the account's existing device with its own data.
        let kb = replica::initialize(&mut b, 222);
        let mut server = Service::default();
        server.seed_profile(&b);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        tree(&mut b, &mut ops);
        replica::settle_all(&mut [&mut b], &[&kb], &[0], &mut server, &mut ops, limit);
        let account = published(&server);
        // "Use your account's data" on A, then pairing.
        let receipt = a
            .replace_local_data(a.token(), replace_op(), &deleting())
            .unwrap();
        // Between the replace and the first pull A holds the fresh default
        // Space of a new device, not its old one.
        assert_eq!(
            a.db.query_row(
                "SELECT group_concat(local_id||'|'||name||'|'||color_hex) FROM spaces",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "default-space|Default|#3A6FF8"
        );
        let ka = replica::initialize(&mut a, 221);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        // A published no content of its own: the account's bookmarks, Spaces,
        // rules and pins are B's, unchanged; A pulled them all. The account's
        // default Space overwrote the fresh one.
        assert_published_nothing_old(&account, &published(&server));
        assert_eq!(
            a.db.query_row(
                "SELECT name||'|'||color_hex||'|'||icon_name FROM spaces WHERE local_id='default-space'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "Default|#123456|circle"
        );
        assert_eq!(
            replica::projection(&a),
            replica::projection(&b),
            "A converged on the account's data"
        );
        assert_only_the_account_default_space(&a, &b);
        // No trace of A's old rows on any replica or in the account.
        for store in [&a, &b] {
            for (sql, n) in [
                (
                    "SELECT count(*) FROM tab_rows WHERE title LIKE 'old %' OR url LIKE '%old-local%'",
                    0,
                ),
                (
                    "SELECT count(*) FROM spaces WHERE name LIKE 'old %' OR color_hex='#111111'",
                    0,
                ),
                (
                    "SELECT count(*) FROM url_rules WHERE host='old-local.test'",
                    0,
                ),
                ("SELECT count(*) FROM profiles WHERE local_id='Work'", 0),
            ] {
                assert_eq!(
                    store.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(),
                    n,
                    "{sql}"
                );
            }
        }
        for kind in [commits::Kind::UrlRule, commits::Kind::Pin] {
            assert!(server.entities(kind).is_empty());
        }
        for local in receipt.purged.bookmarks.iter().chain(&receipt.purged.pins) {
            for store in [&a, &b] {
                assert!(
                    !store
                        .db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                            [local],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap()
                );
            }
        }
    }
}

// Revised decision 2 (2026-10-31, native ordering): the replace runs after the
// device joined the account and before pairing.

fn journals(db: &Connection) -> Vec<Vec<Value>> {
    let mut stmt = db
        .prepare(
            "SELECT * FROM lifecycle_journals WHERE kind NOT IN (38,40) ORDER BY operation_uuid",
        )
        .unwrap();
    let n = stmt.column_count();
    stmt.query_map([], |r| (0..n).map(|i| r.get::<_, Value>(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
/// Join the account (bootstrap, registration, authorization, domain key).
fn join(
    store: &mut Store<'_, '_>,
    key: u8,
) -> (DevicePrivateKey, DeviceAuthorization, SymmetricKey) {
    let (private, _, proof, ark) = pairing_preview_tests::setup_with_key(
        store,
        DevicePrivateKey::from_bytes(&[key; 32]).unwrap(),
    );
    (private, proof, ark)
}

#[test]
fn replace_after_joining_keeps_the_enrollment_and_pairing_completes() {
    let fx = store_fixture(207, true);
    let fresh_store = store_fixture(208, false);
    {
        let db = fresh_store.connection();
        let v = phi_core::wire::SettingValue {
            value: Some(Scalar::Bool(true)),
            ..Default::default()
        };
        db.execute("UPDATE setting_values SET bool_value=1,stamped_signature=? WHERE key='PhiSelectionTintEnabled'", [phi_core::merge::value_signature(&v)]).unwrap();
        new_device_space(&db);
    }
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut store, &mut ops, true);
    let (private, proof, ark) = join(&mut store, 101);
    let enrolled = journals(&store.db);
    let receipt = store
        .replace_local_data(store.token(), replace_op(), &deleting())
        .unwrap();
    // The enrollment belongs to the new account: recorded and untouched.
    assert_eq!(receipt.enrollment_epoch, 1);
    assert_eq!(receipt.device, Some(private.public_key().unwrap()));
    assert_eq!(journals(&store.db), enrolled);
    assert_eq!(receipt.purged.profiles, vec!["Work".to_string()]);
    assert_eq!(data(&store.db), data(&fresh_store.connection()));
    let private = pairing_completion_tests::prepare_joined(
        &mut store,
        Default::default(),
        private,
        &proof,
        &ark,
    );
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &fx.path).unwrap();
    assert_eq!(
        store
            .inspect_local_replace(store.token(), replace_op())
            .unwrap(),
        Some(receipt.clone())
    );
    assert!(store.require_sync_available().is_ok());
    drop(store);
    // Mount binds the recorded enrollment to the store's history.
    let other = DevicePrivateKey::from_bytes(&[7; 32])
        .unwrap()
        .public_key()
        .unwrap();
    for (index, (epoch, device)) in [
        (1, receipt.device.clone()),
        (2, receipt.device.clone()),
        (1, Some(other)),
    ]
    .into_iter()
    .enumerate()
    {
        let db = fx.connection();
        local_replace::forge_enrollment(&db, replace_op(), epoch, device);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = fx.scan();
        let opened = Store::open(&mut control, &fx.path);
        assert_eq!(opened.is_ok(), index == 0, "case {index}");
        drop(opened);
        if index != 0 {
            assert_eq!(fx.scan(), before, "case {index}");
            let db = fx.connection();
            local_replace::forge_enrollment(&db, replace_op(), 1, receipt.device.clone());
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
    }
}

#[test]
fn replace_process_exit_after_joining_keeps_the_enrollment_intact() {
    for when in ["before_commit", "before_ack"] {
        let fx = store_fixture(209, true);
        let (enrolled, before) = {
            let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
            let mut store = Store::open(&mut control, &fx.path).unwrap();
            let mut ops = Operations::default();
            populate(&mut store, &mut ops, true);
            join(&mut store, 101);
            (journals(&store.db), fx.scan())
        };
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::local_replace_tests::replace_crash_child",
                "--nocapture",
            ])
            .env("PHI_REPLACE_DATA", &fx.path)
            .env("PHI_REPLACE_STEP", "purge")
            .env("PHI_REPLACE_WHEN", when)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if when == "before_commit" { 81 } else { 82 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
        let mut store = Store::open(&mut control, &fx.path).unwrap();
        assert_eq!(journals(&store.db), enrolled);
        let seen = store
            .inspect_local_replace(store.token(), replace_op())
            .unwrap();
        assert_eq!(seen.is_some(), when == "before_ack");
        if when == "before_commit" {
            assert_eq!(fx.scan(), before);
        }
        let receipt = store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap();
        assert_eq!(receipt.enrollment_epoch, 1);
        assert_eq!(journals(&store.db), enrolled);
        // Fresh authorization in the new session, then pairing completes.
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let draft = store
            .inspect_bootstrap(store.token(), registration_tests::bootstrap())
            .unwrap()
            .unwrap()
            .draft;
        let (_, ark) = registration_tests::authorize(&mut store, &draft, &private);
        let proof = fresh(&mut store, &private);
        let private = pairing_completion_tests::prepare_joined(
            &mut store,
            Default::default(),
            private,
            &proof,
            &ark,
        );
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap();
        assert!(matches!(
            store.replace_local_data(store.token(), replace_op(), &deleting()),
            Ok(r) if r == receipt
        ));
        assert!(matches!(
            store.replace_local_data(
                store.token(),
                OperationId::from_bytes([0x17; 16]),
                &BTreeSet::new()
            ),
            Err(Error::LocalReplaceRefused(ReplaceRefusal::SyncHistory))
        ));
    }
}

#[test]
fn replace_after_joining_then_three_replicas_settle_with_no_old_row_anywhere() {
    let fa = store_fixture(213, true);
    let fb = store_fixture(214, false);
    let fc = store_fixture(215, false);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut lc = locking::AccountLock::acquire(&fc.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut cc = ControlStore::open(&mut lc, &fc.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut c = Store::open(&mut cc, &fc.path).unwrap();
    let mut ops = Operations::default();
    let mut server = Service::default();
    // B and C are the account's devices with data; one page has landed on each.
    let kb = replica::initialize(&mut b, 232);
    let kc = replica::initialize(&mut c, 233);
    server.seed_profile(&b);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    tree(&mut b, &mut ops);
    tree(&mut c, &mut ops);
    replica::settle_all(
        &mut [&mut b, &mut c],
        &[&kb, &kc],
        &[0, 1],
        &mut server,
        &mut ops,
        1,
    );
    // A landed page refuses the replace with its typed reason.
    assert!(matches!(
        b.replace_local_data(b.token(), replace_op(), &BTreeSet::new()),
        Err(Error::LocalReplaceRefused(ReplaceRefusal::SyncHistory))
    ));
    // A has local data, joins, replaces, then pairs (native ordering).
    populate(&mut a, &mut ops, false);
    let (ka, proof, ark) = join(&mut a, 231);
    let receipt = a
        .replace_local_data(a.token(), replace_op(), &deleting())
        .unwrap();
    assert_eq!(receipt.device, Some(ka.public_key().unwrap()));
    let ka = pairing_completion_tests::prepare_joined(&mut a, Default::default(), ka, &proof, &ark);
    a.complete_pairing(a.token(), OperationId::from_bytes([229; 16]), &ka)
        .unwrap();
    let account = published(&server);
    replica::settle_all(
        &mut [&mut a, &mut b, &mut c],
        &[&ka, &kb, &kc],
        &[0, 1, 2],
        &mut server,
        &mut ops,
        25,
    );
    // A published none of its pre-replace rows.
    assert_published_nothing_old(&account, &published(&server));
    assert_only_the_account_default_space(&a, &b);
    assert_only_the_account_default_space(&a, &c);
    for store in [&a, &b, &c] {
        for sql in [
            "SELECT count(*) FROM tab_rows WHERE title LIKE 'old %' OR url LIKE '%old-local%'",
            "SELECT count(*) FROM spaces WHERE name LIKE 'old %'",
            "SELECT count(*) FROM url_rules WHERE host='old-local.test'",
            "SELECT count(*) FROM profiles WHERE local_id='Work'",
        ] {
            assert_eq!(
                store.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(),
                0,
                "{sql}"
            );
        }
        for local in receipt.purged.bookmarks.iter().chain(&receipt.purged.pins) {
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                        [local],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
    }
}

#[path = "data_sync_accept_g7_replica_tests.rs"]
mod accept_g7_replica;
#[path = "data_sync_local_replace_history_tests.rs"]
mod history;
#[path = "data_sync_local_replace_native_tests.rs"]
mod native;
#[path = "data_sync_local_replace_seed_tests.rs"]
mod seed_authority;

/// A device-only Profile (`docs/sync-design.md`, "Device-only Profiles") is
/// kept by the replace with everything it owns: its Spaces with their
/// preferences, local states, bookmarks and rules, and its own bookmark root.
/// It is not counted, and its removal is refused.
#[test]
fn replace_keeps_a_device_only_profile_with_everything_it_owns() {
    use crate::data::{pairing_review::NativeProfile, profile_reconcile::Reconciliation};
    use phi_core::bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    };
    let fx = store_fixture(207, true);
    let mut lock = locking::AccountLock::acquire(&fx.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fx.identity).unwrap();
    let mut store = Store::open(&mut control, &fx.path).unwrap();
    let mut ops = Operations::default();
    let listed = [
        NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        NativeProfile {
            id: work(),
            name: "Work".into(),
            device_only: true,
        },
    ];
    assert!(matches!(
        store.reconcile_native_profiles(store.token(), &listed).unwrap(),
        Reconciliation::Changed { ref changed, .. } if changed.marked == [work()]
    ));
    let counted = store.local_replace_inventory(store.token()).unwrap();
    populate(&mut store, &mut ops, true);
    let space: String = store
        .db
        .query_row(
            "SELECT local_id FROM spaces WHERE profile_id='Work'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let space = LocalSpaceId::new(space).unwrap();
    for (owner, url) in [
        (SpaceRef::Space(space.clone()), "https://work-space.test/"),
        (SpaceRef::Default, "https://work-root.test/"),
    ] {
        let outcome = command(
            &mut store,
            &mut ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized(url.into()),
                title: Some("Work".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: None,
                assets: [None, None],
                destination: Destination {
                    owner: Owner {
                        profile: work(),
                        space: owner,
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        );
        assert!(matches!(outcome, Outcome::Created { .. }), "{outcome:?}");
    }
    command(
        &mut store,
        &mut ops,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: "work.test".into(),
                    path: None,
                    ask: false,
                },
                target: phi_core::rules::Target::Space(space.clone()),
                index: None,
            }],
            ..Default::default()
        }),
    );
    let work_rows = |db: &Connection| -> Vec<Vec<Value>> {
        let mut out = Vec::new();
        for sql in [
            "SELECT * FROM profiles WHERE local_id='Work'",
            "SELECT * FROM spaces WHERE profile_id='Work'",
            "SELECT * FROM space_preferences WHERE space_id IN (SELECT local_id FROM spaces WHERE profile_id='Work')",
            "SELECT * FROM space_local_state WHERE local_id IN (SELECT local_id FROM spaces WHERE profile_id='Work')",
            "SELECT * FROM tab_rows WHERE profile_id='Work' ORDER BY local_id",
            "SELECT * FROM bookmark_roots WHERE profile_id='Work'",
            "SELECT * FROM url_rules WHERE space_id IN (SELECT local_id FROM spaces WHERE profile_id='Work')",
        ] {
            let mut q = db.prepare(sql).unwrap();
            let n = q.column_count();
            out.extend(
                q.query_map([], |r| (0..n).map(|i| r.get::<_, Value>(i)).collect())
                    .unwrap()
                    .collect::<Result<Vec<Vec<Value>>, _>>()
                    .unwrap(),
            );
        }
        out
    };
    let before = work_rows(&store.db);
    assert!(before.len() >= 7, "Work owns a Space, bookmarks and a rule");
    // Not counted: what Work owns adds nothing to the counts.
    let after_fill = store.local_replace_inventory(store.token()).unwrap();
    assert_eq!(counted.profiles, 1);
    assert_eq!(after_fill.profiles, 1);
    assert_eq!(after_fill.spaces, 1, "only Default's new Space");
    // Its removal is refused, and nothing changes.
    assert!(matches!(
        store.replace_local_data(store.token(), replace_op(), &deleting()),
        Err(Error::LocalReplaceRefused(
            ReplaceRefusal::ProfileNotDeletable(_)
        ))
    ));
    let receipt = store
        .replace_local_data(store.token(), replace_op(), &BTreeSet::new())
        .unwrap();
    assert_eq!(work_rows(&store.db), before);
    let p = &receipt.purged;
    assert!(p.profiles.is_empty());
    assert!(!p.spaces.contains(&space.as_str().to_owned()));
    assert_eq!(p.rules.len(), 1, "only the Incognito rule");
    drop(store);
    Store::open(&mut control, &fx.path).unwrap();
}
