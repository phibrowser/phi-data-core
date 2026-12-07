use super::*;
use crate::data::pin_scope::follower::{Failure as FollowFailure, Progress, Trigger};
fn follow(store: &mut Store<'_, '_>, now: u64, trigger: Trigger) -> Result<Progress, Error> {
    store.follow_pin_scope_at(store.token(), now, trigger, Some(date()))
}
fn registers(store: &Store<'_, '_>) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = store
        .db
        .prepare("SELECT * FROM setting_values ORDER BY key")
        .unwrap();
    let width = q.column_count();
    q.query_map([], |row| (0..width).map(|i| row.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
#[test]
fn follower_applies_current_choice_once_and_keeps_exact_register_and_source_images() {
    let f = split_fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = images(&store);
    choose(&mut store, Scope::Space, 191);
    let register = registers(&store);
    let Progress::Applied {
        operation,
        revision,
    } = follow(&mut store, 0, Trigger::Wake).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        store.receipt(store.token(), operation).unwrap(),
        Some(Outcome::Changed(revision))
    );
    assert_eq!(registers(&store), register);
    for (id, image) in before {
        assert_eq!(images(&store)[&id].comparable, image.comparable);
    }
    let after = f.scan();
    for now in [0, 1, 10_000] {
        assert_eq!(
            follow(&mut store, now, Trigger::Wake).unwrap(),
            Progress::Stable
        );
    }
    assert_eq!(f.scan(), after);
    let old_token = store.token();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.follow_pin_scope(old_token, 0, Trigger::Wake),
        Err(Error::StaleSession)
    );
    assert_eq!(
        follow(&mut store, 0, Trigger::Wake).unwrap(),
        Progress::Stable
    );
    assert_eq!(f.scan(), after);
}
#[test]
fn failed_follower_backoff_does_not_write_receipts_and_new_choice_bypasses_the_wait() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::Profile, 191);
    store.failure = Some(Failure::Row);
    let before = f.scan();
    let high = store.control.state().unwrap().high_water;
    let mut now = 0;
    for (index, delay) in [
        5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000,
    ]
    .into_iter()
    .enumerate()
    {
        let Progress::Waiting(waiting) = follow(&mut store, now, Trigger::Wake).unwrap() else {
            panic!()
        };
        assert_eq!(waiting.failure, FollowFailure::Storage(None));
        assert_eq!(waiting.attempts, index as u64 + 1);
        assert_eq!(waiting.retry_at_ms, now + delay);
        assert_eq!(
            follow(&mut store, waiting.retry_at_ms - 1, Trigger::Wake).unwrap(),
            Progress::Waiting(waiting.clone())
        );
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        now = waiting.retry_at_ms;
    }
    store.failure = None;
    // No target captured by an old timer may override this new durable choice.
    choose(&mut store, Scope::Space, 192);
    assert!(matches!(
        follow(&mut store, now - 1, Trigger::Wake).unwrap(),
        Progress::Applied { .. }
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
#[test]
fn failed_follower_restarts_without_old_timer_and_explicit_retry_bypasses_backoff() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::Profile, 191);
    store.failure = Some(Failure::Row);
    assert!(
        matches!(follow(&mut store,100,Trigger::Wake).unwrap(),Progress::Waiting(w) if w.attempts==1)
    );
    let before = f.scan();
    assert!(
        matches!(follow(&mut store,100,Trigger::ExplicitRetry).unwrap(),Progress::Waiting(w) if w.attempts==2 && w.retry_at_ms==10_100)
    );
    assert_eq!(follow(&mut store, 99, Trigger::Wake), Err(Error::Clock));
    assert_eq!(f.scan(), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store.failure = Some(Failure::Row);
    assert!(
        matches!(follow(&mut store,0,Trigger::Wake).unwrap(),Progress::Waiting(w) if w.attempts==1 && w.retry_at_ms==5_000)
    );
    assert_eq!(f.scan(), before);
}
#[test]
fn follower_write_failures_and_unknown_commit_recover_without_replacing_the_choice() {
    for failure in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = split_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::Space, 191);
        let before = f.scan();
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        store.failure = Some(failure);
        let result = follow(&mut store, 0, Trigger::Wake);
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
            assert_eq!(follow(&mut store, 5_000, Trigger::Wake), Err(Error::Fenced));
        } else {
            assert!(
                matches!(result,Ok(Progress::Waiting(w)) if w.failure==FollowFailure::Storage(None))
            );
            assert_eq!(f.scan(), before);
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending,
                Some(pending)
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = follow(&mut store, 0, Trigger::Wake).unwrap();
        assert_eq!(
            matches!(result, Progress::Stable),
            failure == Failure::Commit
        );
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            Scope::Space
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }
}

#[test]
fn follower_failure_count_survives_replacement_and_resets_after_conditional_cancel() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::Profile, 191);
    store.failure = Some(Failure::Row);
    assert!(
        matches!(follow(&mut store, 0, Trigger::Wake).unwrap(), Progress::Waiting(w) if w.attempts == 1)
    );
    store.failure = None;
    choose(&mut store, Scope::Space, 192);
    store.failure = Some(Failure::Row);
    assert!(
        matches!(follow(&mut store, 1, Trigger::Wake).unwrap(), Progress::Waiting(w) if w.attempts == 2 && w.retry_at_ms == 10_001 && w.failure == FollowFailure::Storage(None))
    );
    store.failure = None;
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    let cancel = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([193; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &cancel, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        follow(&mut store, 1, Trigger::Wake).unwrap(),
        Progress::Stable
    );
    choose(&mut store, Scope::Profile, 194);
    store.failure = Some(Failure::Row);
    assert!(
        matches!(follow(&mut store, 1, Trigger::Wake).unwrap(), Progress::Waiting(w) if w.attempts == 1 && w.retry_at_ms == 5_001)
    );
}
