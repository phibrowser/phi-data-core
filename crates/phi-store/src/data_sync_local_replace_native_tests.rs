//! The replace of a device's data at the pairing, as M5 builds it
//! (2026-11-22). Point 1 is the owner's decision ("替换后放一个全新的空默认空间"):
//! the replace ends with one freshly seeded, empty default Space, as a new
//! device has it, and keeps the agent Spaces of the Profiles that stay.
//! Points 2 and 3 are the coordinator's choices, not the owner's: a purged
//! native Profile is not taken in again until a native list without it was
//! seen, and its deletion runs through `DeleteProfile` with the incarnation
//! that the host observed (`local_replace::native`).
use super::*;
use crate::data::local_replace::native::{RemovalObservation, RemovalStep, Removals};
use crate::data::pairing_review::NativeProfile;
use crate::data::profile_reconcile::{Reconciled, Reconciliation};
use crate::data::tests::first_rows::{Empty, STORE, initialize, native};
use phi_core::{
    commands::{CreateSpace, EditSpace, InitializeAccount},
    ids::LocalSpaceId,
    sync::profile_deletion::NativeResult,
};

const AGENT_NAME: &str = "R1";
const AGENT_COLOR: &str = "#5856D6";
const AGENT_ICON: &str = "emoji:1F916";

fn profile(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}
fn list(ids: &[&str]) -> Vec<NativeProfile> {
    ids.iter()
        .map(|id| NativeProfile {
            id: profile(id),
            name: format!("{id} name"),
            device_only: false,
        })
        .collect()
}
fn at() -> LocalTimestamp {
    LocalTimestamp::from_unix_milliseconds(2_000_000)
}
fn exec(store: &mut Store<'_, '_>, op: u8, command: Command) -> Outcome {
    let request = Request {
        store: StoreId::from_bytes(STORE),
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, at()).unwrap()
}
fn space(
    store: &mut Store<'_, '_>,
    op: u8,
    owner: &str,
    name: &str,
    color: &str,
    icon: &str,
) -> LocalSpaceId {
    match exec(
        store,
        op,
        Command::CreateSpace(CreateSpace {
            profile: profile(owner),
            name: name.into(),
            color_hex: color.into(),
            icon_name: icon.into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) {
        Outcome::SpaceCreated { id, .. } => id,
        other => panic!("{other:?}"),
    }
}
fn palette() -> phi_core::commands::SpacePresentation {
    let real = |v| phi_core::numeric::FiniteReal::new(v).unwrap();
    phi_core::commands::SpacePresentation::ThemePalette(phi_core::commands::ThemePalette {
        hue: real(0.3),
        saturation: real(0.5),
        brightness: real(0.6),
        harmony: phi_core::commands::PaletteHarmony::Analogous,
    })
}

/// The first rows of a new device with two Profiles: the Default Profile
/// owns the default Space.
fn first_rows(store: &mut Store<'_, '_>) {
    store
        .execute_at(
            store.token(),
            &initialize(
                1,
                vec![
                    native("Default", "Default name"),
                    native("Work", "Work name"),
                ],
                "Default",
                "Bookmarks",
            ),
            at(),
        )
        .unwrap();
}

/// What the device holds before the replace: its default Space renamed,
/// recoloured and themed by the user, a Space of each Profile, an agent
/// Space of each Profile (the Default one themed), a folder in the kept
/// agent Space.
struct Before {
    kept_agent: LocalSpaceId,
    gone_agent: LocalSpaceId,
}
fn used_device(store: &mut Store<'_, '_>) -> Before {
    first_rows(store);
    let default = LocalSpaceId::new("default-space".into()).unwrap();
    exec(
        store,
        2,
        Command::EditSpace(EditSpace {
            id: default.clone(),
            name: Some("old default name".into()),
            color_hex: Some("#111111".into()),
            icon_name: Some("old-icon".into()),
        }),
    );
    exec(
        store,
        3,
        Command::SetSpacePresentation(phi_core::commands::SetSpacePresentation {
            id: default,
            value: palette(),
        }),
    );
    space(store, 4, "Default", "old own space", "#123", "work");
    space(store, 5, "Work", "old work space", "#123", "work");
    let kept_agent = space(store, 6, "Default", AGENT_NAME, AGENT_COLOR, AGENT_ICON);
    let gone_agent = space(store, 7, "Work", "R2", AGENT_COLOR, AGENT_ICON);
    exec(
        store,
        8,
        Command::SetSpacePresentation(phi_core::commands::SetSpacePresentation {
            id: kept_agent.clone(),
            value: palette(),
        }),
    );
    Before {
        kept_agent,
        gone_agent,
    }
}

/// The default Space row and its provenance, without dates and revisions.
fn default_space(db: &Connection) -> (Vec<Value>, Vec<Value>) {
    let space = db
        .query_row(
            "SELECT local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,visibility FROM spaces WHERE local_id='default-space'",
            [],
            |r| (0..8).map(|i| r.get::<_, Value>(i)).collect(),
        )
        .unwrap();
    let state = db
        .query_row(
            "SELECT local_id,intent,projection_seed FROM space_local_state WHERE local_id='default-space'",
            [],
            |r| (0..3).map(|i| r.get::<_, Value>(i)).collect(),
        )
        .unwrap();
    (space, state)
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn replace(store: &mut Store<'_, '_>, op: u8, profiles: &[&str]) -> LocalReplace {
    store
        .replace_local_data(
            store.token(),
            OperationId::from_bytes([op; 16]),
            &profiles.iter().map(|id| profile(id)).collect(),
        )
        .unwrap()
}

#[test]
fn the_replace_leaves_a_fresh_default_space_and_the_agent_spaces_of_the_profiles_that_stay() {
    // The reference: the first rows of a new device.
    let fresh = Empty::new();
    let reference = {
        let mut lock = locking::AccountLock::acquire(&fresh.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fresh.identity).unwrap();
        let mut store = Store::open(&mut control, &fresh.path).unwrap();
        first_rows(&mut store);
        default_space(&store.db)
    };
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let before = used_device(&mut store);
    assert_ne!(default_space(&store.db), reference);
    let agent_root: String = store
        .db
        .query_row(
            "SELECT root_id FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=?",
            [before.kept_agent.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let agent_preferences = store
        .db
        .prepare("SELECT * FROM space_preferences WHERE space_id=? ORDER BY key")
        .unwrap()
        .query_map([before.kept_agent.as_str()], |r| {
            (0..4)
                .map(|i| r.get::<_, Value>(i))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert!(!agent_preferences.is_empty());
    // The inventory counts no agent Space: the Default, the two Spaces of
    // their own, and the default Space.
    let inventory = store.local_replace_inventory(store.token()).unwrap();
    assert_eq!((inventory.spaces, inventory.non_default_spaces), (3, 2));

    let receipt = replace(&mut store, 0x31, &["Work"]);

    // Exactly the fresh default Space of a new device, and the agent Space
    // of the Profile that stays with its root (emptied, as every root) and
    // its preferences.
    assert_eq!(default_space(&store.db), reference);
    let spaces: Vec<String> = store
        .db
        .prepare("SELECT local_id FROM spaces ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut expected = vec![
        "default-space".to_string(),
        before.kept_agent.as_str().to_owned(),
    ];
    expected.sort();
    assert_eq!(spaces, expected);
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM space_preferences WHERE space_id='default-space'"
        ),
        0
    );
    let kept_preferences = store
        .db
        .prepare("SELECT * FROM space_preferences WHERE space_id=? ORDER BY key")
        .unwrap()
        .query_map([before.kept_agent.as_str()], |r| {
            (0..4)
                .map(|i| r.get::<_, Value>(i))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert_eq!(kept_preferences, agent_preferences);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT root_id FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=?",
                [before.kept_agent.as_str()],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
        agent_root
    );
    // Nothing of the old default Space's metadata is left anywhere.
    for sql in [
        "SELECT count(*) FROM spaces WHERE name LIKE 'old %' OR color_hex='#111111' OR icon_name='old-icon'",
        "SELECT count(*) FROM spaces WHERE local_id=?1",
    ] {
        let n: i64 = store
            .db
            .query_row(sql, [before.gone_agent.as_str()], |r| r.get(0))
            .unwrap_or_else(|_| count(&store.db, sql));
        assert_eq!(n, 0, "{sql}");
    }
    // The initial projection of the fresh default Space is the derived
    // stamp-zero one: an account edit always wins over it.
    let entity = space_content::initial_projection(
        &store.db,
        "default-space",
        "default-space",
        phi_core::wire::SettingValue::string("V", 0),
    )
    .unwrap()
    .expect("the default Space can publish");
    let Some(phi_core::wire::EntityKind::Space(space)) = entity.kind else {
        panic!()
    };
    for (value, expected) in [
        (&space.name, InitializeAccount::SPACE_NAME),
        (&space.color_hex, InitializeAccount::SPACE_COLOR_HEX),
        (&space.icon_name, InitializeAccount::SPACE_ICON_NAME),
    ] {
        assert_eq!(
            value,
            &Some(phi_core::wire::SettingValue::string(expected, 0))
        );
    }
    assert!(space.theme_id.is_none());
    // The receipt lists the old default Space and the agent Space of the
    // removed Profile as purged, and not the kept agent Space.
    assert!(receipt.purged.spaces.contains(&"default-space".to_string()));
    assert!(
        receipt
            .purged
            .spaces
            .contains(&before.gone_agent.as_str().to_owned())
    );
    assert!(
        !receipt
            .purged
            .spaces
            .contains(&before.kept_agent.as_str().to_owned())
    );
    assert_eq!(receipt.purged.spaces.len(), 4);
    assert_eq!(receipt.purged.profiles, ["Work"]);
    // The store mounts again with the same rows.
    drop(store);
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(default_space(&store.db), reference);
    assert_eq!(
        store
            .inspect_local_replace(store.token(), OperationId::from_bytes([0x31; 16]))
            .unwrap(),
        Some(receipt)
    );
}

/// A replaced store whose one purged Profile, `Work`, is still listed.
fn replaced(store: &mut Store<'_, '_>) -> OperationId {
    used_device(store);
    replace(store, 0x32, &["Work"]);
    OperationId::from_bytes([0x32; 16])
}

#[test]
fn a_purged_profile_is_not_taken_in_until_a_native_list_without_it_was_seen() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    replaced(&mut store);
    let work = "SELECT count(*) FROM profiles WHERE local_id='Work'";
    // A list that still names it takes it in neither now nor after a
    // remount, and a new Profile beside it is taken in as before.
    assert_eq!(
        store
            .reconcile_native_profiles(store.token(), &list(&["Default", "Work"]))
            .unwrap(),
        Reconciliation::Unchanged
    );
    assert_eq!(count(&store.db, work), 0);
    drop(store);
    let mut store = Store::open(&mut control, &e.path).unwrap();
    assert!(matches!(
        store
            .reconcile_native_profiles(store.token(), &list(&["Default", "New", "Work"]))
            .unwrap(),
        Reconciliation::Changed { changed: Reconciled { ref taken_in, ref released, .. }, .. }
            if taken_in == &[profile("New")] && released.is_empty()
    ));
    assert_eq!(count(&store.db, work), 0);
    // A list without it ends the hold, and nothing else changes.
    assert!(matches!(
        store
            .reconcile_native_profiles(store.token(), &list(&["Default", "New"]))
            .unwrap(),
        Reconciliation::Changed { changed: ref c, .. }
            if c.released == [profile("Work")] && !c.rows_changed()
    ));
    // A Profile of that ID that the device lists later is taken in.
    assert!(matches!(
        store
            .reconcile_native_profiles(store.token(), &list(&["Default", "New", "Work"]))
            .unwrap(),
        Reconciliation::Changed { changed: Reconciled { ref taken_in, .. }, .. }
            if taken_in == &[profile("Work")]
    ));
    assert_eq!(count(&store.db, work), 1);
    // The record says that nothing of it is left to delete.
    assert_eq!(
        store
            .local_replace_removals(store.token(), OperationId::from_bytes([0x32; 16]))
            .unwrap(),
        Removals {
            removed: vec![profile("Work")],
            pending: Vec::new(),
        }
    );
}

#[test]
fn a_removal_deletes_only_the_incarnation_it_observed_and_resumes_a_lost_answer() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let op = replaced(&mut store);
    let work = profile("Work");
    let token = store.token();
    let next =
        |store: &mut Store<'_, '_>| store.next_local_replace_removal(token, op, &work).unwrap();
    // Not observed: observe. Unavailable changes nothing.
    assert_eq!(next(&mut store), RemovalStep::Observe);
    assert!(
        !store
            .observed_local_replace_removal(token, op, &work, RemovalObservation::Unavailable)
            .unwrap()
    );
    assert_eq!(next(&mut store), RemovalStep::Observe);
    let first = [0xA1; 32];
    assert!(
        store
            .observed_local_replace_removal(
                token,
                op,
                &work,
                RemovalObservation::Present { incarnation: first }
            )
            .unwrap()
    );
    // The dispatch is durable before the host is asked: a remount asks
    // about the same operation as a lookup.
    let RemovalStep::Delete {
        operation,
        incarnation,
        lookup: false,
    } = next(&mut store)
    else {
        panic!()
    };
    assert_eq!(incarnation, first);
    drop(store);
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let token = store.token();
    assert_eq!(
        store.next_local_replace_removal(token, op, &work).unwrap(),
        RemovalStep::Delete {
            operation,
            incarnation: first,
            lookup: true
        }
    );
    // An answer that says nothing keeps the dispatch.
    assert!(
        !store
            .finish_local_replace_removal(token, op, &work, NativeResult::Unknown)
            .unwrap()
    );
    // A refusal: the next step observes afresh. The same incarnation is
    // deleted under a new operation.
    assert!(
        store
            .finish_local_replace_removal(token, op, &work, NativeResult::NotDeleted)
            .unwrap()
    );
    assert_eq!(
        store.next_local_replace_removal(token, op, &work).unwrap(),
        RemovalStep::Observe
    );
    store
        .observed_local_replace_removal(
            token,
            op,
            &work,
            RemovalObservation::Present { incarnation: first },
        )
        .unwrap();
    let RemovalStep::Delete {
        operation: second,
        lookup: false,
        ..
    } = store.next_local_replace_removal(token, op, &work).unwrap()
    else {
        panic!()
    };
    assert_ne!(second, operation);
    store
        .finish_local_replace_removal(token, op, &work, NativeResult::NotDeleted)
        .unwrap();
    // Another physical Profile under that ID now: the observed one is gone
    // and nothing is deleted.
    assert!(
        store
            .observed_local_replace_removal(
                token,
                op,
                &work,
                RemovalObservation::Present {
                    incarnation: [0xB2; 32]
                }
            )
            .unwrap()
    );
    assert_eq!(
        store.next_local_replace_removal(token, op, &work).unwrap(),
        RemovalStep::Done
    );
    assert_eq!(
        store.local_replace_removals(token, op).unwrap(),
        Removals {
            removed: vec![work.clone()],
            pending: Vec::new()
        }
    );
    // The hold still stands: that Profile is listed.
    assert_eq!(
        store
            .reconcile_native_profiles(token, &list(&["Default", "Work"]))
            .unwrap(),
        Reconciliation::Unchanged
    );
}

#[test]
fn contradictory_removal_records_refuse_the_mount() {
    for case in 0..6 {
        let e = Empty::new();
        {
            let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
            let mut store = Store::open(&mut control, &e.path).unwrap();
            replaced(&mut store);
        }
        let db = rusqlite::Connection::open(&e.path).unwrap();
        let change = [
            "", // control
            "UPDATE lifecycle_journals SET stage=3 WHERE kind=40",
            "UPDATE lifecycle_journals SET outcome=1 WHERE kind=40",
            "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=40",
            "UPDATE lifecycle_journals SET target_identity=zeroblob(32) WHERE kind=40",
            "DELETE FROM lifecycle_journals WHERE kind=38",
        ][case];
        db.execute_batch(&format!(
            "{change}; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1"
        ))
        .unwrap();
        drop(db);
        let before = e.scan();
        let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
        let opened = Store::open(&mut control, &e.path);
        assert_eq!(opened.is_ok(), case == 0, "case {case}");
        drop(opened);
        if case != 0 {
            assert_eq!(e.scan(), before, "case {case}");
        }
    }
}

/// The durable steps of a replace and of its removal, in order.
const STEPS: [&str; 5] = ["purge", "observe", "dispatch", "finish", "release"];
/// Runs the steps from `from` on, as the work and the next native list do.
fn drive(store: &mut Store<'_, '_>, from: usize) {
    for step in from..STEPS.len() {
        drive_one(store, step);
    }
}
/// Every data table and every lifecycle journal, without dates and
/// revisions.
/// The data tables, and the journals.
type EndState = (Vec<(String, Vec<Vec<Value>>)>, Vec<Vec<Value>>);
fn end_state(db: &Connection) -> EndState {
    let journals = db
        .prepare("SELECT * FROM lifecycle_journals ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| (0..15).map(|i| r.get::<_, Value>(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (data(db), journals)
}

#[test]
fn removal_crash_child() {
    let Ok(path) = std::env::var("PHI_REMOVAL_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step: usize = std::env::var("PHI_REMOVAL_STEP").unwrap().parse().unwrap();
    for earlier in 0..step {
        drive_one(&mut store, earlier);
    }
    if std::env::var("PHI_REMOVAL_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    drive_one(&mut store, step);
    std::process::exit(82);
}
fn drive_one(store: &mut Store<'_, '_>, step: usize) {
    let op = OperationId::from_bytes([0x32; 16]);
    let work = profile("Work");
    let token = store.token();
    match STEPS[step] {
        "purge" => {
            replace(store, 0x32, &["Work"]);
        }
        "observe" => {
            store
                .observed_local_replace_removal(
                    token,
                    op,
                    &work,
                    RemovalObservation::Present {
                        incarnation: [0xA1; 32],
                    },
                )
                .unwrap();
        }
        "dispatch" => {
            assert!(matches!(
                store.next_local_replace_removal(token, op, &work).unwrap(),
                RemovalStep::Delete { .. }
            ));
        }
        "finish" => {
            store
                .finish_local_replace_removal(token, op, &work, NativeResult::Deleted)
                .unwrap();
        }
        _ => {
            store
                .reconcile_native_profiles(token, &list(&["Default"]))
                .unwrap();
        }
    }
}

#[test]
fn an_interruption_at_each_durable_step_resumes_to_the_same_end_state() {
    // The uninterrupted run.
    let reference = {
        let e = Empty::new();
        let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
        let mut store = Store::open(&mut control, &e.path).unwrap();
        used_device(&mut store);
        drive(&mut store, 0);
        end_state(&store.db)
    };
    for (step, name) in STEPS.iter().enumerate() {
        for when in ["before_commit", "before_ack"] {
            let e = Empty::new();
            {
                let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
                let mut store = Store::open(&mut control, &e.path).unwrap();
                used_device(&mut store);
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::sync_tests::local_replace_tests::native::removal_crash_child",
                    "--nocapture",
                ])
                .env("PHI_REMOVAL_DATA", &e.path)
                .env("PHI_REMOVAL_STEP", step.to_string())
                .env("PHI_REMOVAL_WHEN", when)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if when == "before_commit" { 81 } else { 82 }),
                "{name} {when}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
            let mut store = Store::open(&mut control, &e.path).unwrap();
            // A step that never committed runs again; one that committed is
            // not repeated. The purge is an exact retry either way.
            let resume = if when == "before_commit" || step == 0 {
                step
            } else {
                step + 1
            };
            drive(&mut store, resume);
            assert_eq!(end_state(&store.db), reference, "{name} {when}");
        }
    }
}
