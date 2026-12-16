//! A Space that this device deleted stays as a hidden row for the retention
//! period. It holds no Pin row, so it must not hold a scope conversion, and it
//! gets no copies. A hidden Space that still holds a Pin row holds it as before.
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
use crate::data::space_deletion::{
    Observation, Outcome as NativeOutcome,
    local::{Decision, Start},
};
use phi_core::sync::space_deletion::RETENTION_MS;

const DOOMED: &str = "doomed";

fn second_space(f: &Fixture) {
    f.connection().execute("INSERT INTO spaces SELECT ?,profile_id,'Doomed',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[DOOMED]).unwrap();
}
/// A Space-scope Pin in the second Space, as the fixture's Pin is in `work`.
fn pin_in_second_space(f: &Fixture) {
    let db = f.connection();
    copy(&db, "pin-doomed", "doomed-lineage", 0, None);
    db.execute(
        "UPDATE tab_rows SET space_id=?1,pin_owner_id=?1 WHERE local_id='pin-doomed'",
        [DOOMED],
    )
    .unwrap();
}
fn delete_space(store: &mut Store<'_, '_>, n: u8) {
    let local = LocalSpaceId::new(DOOMED.into()).unwrap();
    let Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([n; 16]),
            local.clone(),
            0,
        )
        .unwrap()
    else {
        panic!("new review")
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            Observation::Present {
                local,
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!("eligible")
    };
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
}
fn dump(store: &Store<'_, '_>) -> Vec<(String, i64, String, Option<String>, bool)> {
    let mut q = store.db.prepare("SELECT local_id,pin_owner_kind,pin_owner_id,space_id,pin_dormant FROM tab_rows WHERE row_kind=3 ORDER BY local_id").unwrap();
    q.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}
fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
const SHELL: &str = "SELECT count(*) FROM spaces WHERE local_id='doomed' AND visibility=1";
const IN_DOOMED: &str =
    "SELECT count(*) FROM tab_rows WHERE space_id='doomed' OR pin_owner_id='doomed'";

/// The report of 2026-12-13: after any Space was deleted on the device, every
/// scope change was refused with `ScopeApplicationBlocked` until the purge.
#[test]
fn a_space_deleted_on_this_device_holds_no_scope_conversion_and_gets_no_copies() {
    for (source, target, follower) in [
        (1, Scope::App, false),
        (1, Scope::Space, false),
        (1, Scope::Space, true),
        (0, Scope::Profile, false),
        (0, Scope::Space, true),
    ] {
        let f = fixture(source);
        second_space(&f);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        delete_space(&mut store, 201);
        assert_eq!(count(&store, SHELL), 1);
        let (choice, result) = choose(&mut store, target, 111);
        if follower {
            let progress = store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            assert!(
                matches!(progress, Progress::Applied { .. }),
                "{source}/{target:?}: {progress:?}"
            );
        } else {
            let apply = application(&choice, &result, 112);
            let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(outcome, Outcome::Changed(_)),
                "{source}/{target:?}: {outcome:?}"
            );
        }
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, target);
        assert!(state.pending.is_none());
        // The deleted Space is still there, hidden, and holds nothing.
        assert_eq!(count(&store, SHELL), 1);
        assert_eq!(count(&store, IN_DOOMED), 0);
        if target == Scope::Space {
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=2 AND pin_owner_id='work'"
                ),
                1
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // The purge of the shell after the conversion, and a way back.
        assert_eq!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
                .unwrap()
                .purged,
            1
        );
        assert_eq!(count(&store, SHELL), 0);
        let back = if source == 0 {
            Scope::App
        } else {
            Scope::Profile
        };
        let (choice, result) = choose(&mut store, back, 113);
        let apply = application(&choice, &result, 114);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        // One Pin in the scope it came from; the rows of the scope in between
        // stay as its backup, none of them in the deleted Space.
        assert_eq!(
            count(
                &store,
                &format!(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind={source}"
                )
            ),
            1,
            "{:?}",
            dump(&store)
        );
        assert_eq!(count(&store, IN_DOOMED), 0);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// In the Space scope the deletion removes the Space's own Pins with it; the
/// other Spaces' Pins convert as if the deleted Space were gone already.
#[test]
fn a_space_deleted_with_its_pins_leaves_the_other_spaces_pins_to_convert() {
    for target in [Scope::Profile, Scope::App] {
        let f = fixture(2);
        second_space(&f);
        pin_in_second_space(&f);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store, IN_DOOMED), 1);
        delete_space(&mut store, 201);
        assert_eq!(count(&store, IN_DOOMED), 0);
        let (choice, result) = choose(&mut store, target, 111);
        let apply = application(&choice, &result, 112);
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "{target:?}: {outcome:?}"
        );
        assert_eq!(count(&store, IN_DOOMED), 0);
        // The Pin of `work` converted; its Space row stays as the backup.
        let kind = if target == Scope::App { 0 } else { 1 };
        assert_eq!(
            count(
                &store,
                &format!(
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind={kind}"
                )
            ),
            1,
            "{:?}",
            dump(&store)
        );
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=2 AND pin_owner_id<>'work'"
            ),
            0
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The reason for the hold stands: a hidden Space that still holds a Pin row
/// (a Space that the account deleted keeps its rows until its purge) holds
/// the conversion, so that its Pin is not copied into another scope.
#[test]
fn a_hidden_space_that_still_holds_a_pin_holds_the_conversion() {
    let f = fixture(2);
    second_space(&f);
    pin_in_second_space(&f);
    f.connection()
        .execute("UPDATE spaces SET visibility=1 WHERE local_id=?", [DOOMED])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::Profile, 111);
    let apply = application(&choice, &result, 112);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Waiting(wait) = &progress else {
        panic!("{progress:?}")
    };
    assert!(
        wait.dependencies.contains(&Dependency::SpaceAvailability),
        "{wait:?}"
    );
    assert_eq!(images(&store).len(), before.len());
    assert_eq!(count(&store, IN_DOOMED), 1);
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .actual,
        Scope::Space
    );
}
