use super::*;
use crate::data::{
    approval::{self, Phase},
    start_over::{Stage, StartOver},
};
use phi_core::keys::{DevicePrivateKey, DevicePublicKey};

fn op() -> OperationId {
    OperationId::from_bytes([211; 16])
}
fn other_op() -> OperationId {
    OperationId::from_bytes([212; 16])
}
fn device() -> DevicePublicKey {
    DevicePrivateKey::from_bytes(&[19; 32])
        .unwrap()
        .public_key()
        .unwrap()
}
fn held(store: &Store<'_, '_>) -> Option<StartOver> {
    store.start_over_request(store.token()).unwrap()
}

/// The record is written before the request is sent, counts every send
/// under the same operation and input, takes the waiting request's date and
/// join row, and survives a new mount; a refusal forgets it only when its
/// send was the first.
#[test]
fn a_request_is_journaled_before_it_is_sent_and_survives_a_mount() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let staged = store
            .stage_start_over(store.token(), op(), &device(), "Büro Mac", "macos")
            .unwrap();
        assert_eq!(staged.stage, Stage::Staged);
        assert_eq!(staged.sent, 0);
        // One request at a time.
        assert!(matches!(
            store.stage_start_over(store.token(), other_op(), &device(), "n", "macos"),
            Err(Error::RecoveryRequired)
        ));
        let first = store.issue_start_over_put(store.token(), op()).unwrap();
        assert!(first.first());
        assert_eq!(first.name, "Büro Mac");
        // A refused second send keeps the record: the first may have made it.
        let second = store.issue_start_over_put(store.token(), op()).unwrap();
        assert!(!second.first());
        assert!(!store.refuse_start_over_put(second).unwrap());
        assert_eq!(held(&store).unwrap().sent, 2);
        // A stale attempt is refused.
        assert!(matches!(
            store.refuse_start_over_put(first),
            Err(Error::StaleSession)
        ));
        let waiting = store
            .record_start_over_pending(store.token(), op(), 1_000, "join-1")
            .unwrap();
        assert_eq!(waiting.stage, Stage::Pending);
        // Another join row for the same request is refused; the same one
        // takes a new date.
        assert!(matches!(
            store.record_start_over_pending(store.token(), op(), 1_000, "join-2"),
            Err(Error::InvalidData)
        ));
        store
            .record_start_over_pending(store.token(), op(), 2_000, "join-1")
            .unwrap();
        // A waiting request is not sent again.
        assert!(matches!(
            store.issue_start_over_put(store.token(), op()),
            Err(Error::RecoveryRequired)
        ));
    }
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let record = held(&store).unwrap();
    assert_eq!(record.execute_after_ms, Some(2_000));
    assert_eq!(record.join_request_id.as_deref(), Some("join-1"));
    assert_eq!(record.device, device());
    assert!(!record.adopted);
    store.end_start_over(store.token(), op()).unwrap();
    assert!(held(&store).is_none());
    // The first refused send forgets a new record at once.
    store
        .stage_start_over(store.token(), other_op(), &device(), "n", "macos")
        .unwrap();
    let only = store
        .issue_start_over_put(store.token(), other_op())
        .unwrap();
    assert!(store.refuse_start_over_put(only).unwrap());
    assert!(held(&store).is_none());
}

/// A record of another mount is not written by a stale token, and a record
/// that does not read is refused by the mount.
#[test]
fn a_stale_mount_writes_nothing_and_a_damaged_record_is_refused() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let stale = {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .stage_start_over(store.token(), op(), &device(), "n", "macos")
            .unwrap();
        store.token()
    };
    {
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.issue_start_over_put(stale, op()),
            Err(Error::StaleSession)
        ));
        assert!(matches!(
            store.end_start_over(stale, op()),
            Err(Error::StaleSession)
        ));
        assert_eq!(held(&store).unwrap().sent, 0);
    }
    let db = Connection::open(&f.path).unwrap();
    db.execute(
        "UPDATE lifecycle_journals SET attempt_count=5 WHERE kind=42",
        [],
    )
    .unwrap();
    drop(db);
    match Store::open(&mut control, &f.path) {
        Err(error) => assert!(matches!(error, Error::RecoveryRequired), "{error:?}"),
        Ok(_) => panic!("a damaged record was admitted"),
    }
}

/// A request found at the service with this device's key is taken in as
/// waiting, sent by nobody here; nothing is taken in over another record.
#[test]
fn a_request_of_this_device_is_adopted_as_waiting() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let adopted = store
        .adopt_start_over(
            store.token(),
            op(),
            &device(),
            "Mac",
            "macos",
            5_000,
            "join-9",
        )
        .unwrap();
    assert!(adopted.adopted);
    assert_eq!(adopted.sent, 0);
    assert_eq!(adopted.stage, Stage::Pending);
    assert!(matches!(
        store.adopt_start_over(
            store.token(),
            other_op(),
            &device(),
            "Mac",
            "macos",
            5_000,
            "j"
        ),
        Err(Error::RecoveryRequired)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(held(&store).unwrap(), adopted);
}

/// An approval hands the record over, in one commit, to a join by approval
/// of the request's join row that waits for its exact read; a staged record
/// is not handed over. The approval journal is no new request: it creates,
/// lists and withdraws nothing, and a cancellation ends it at once.
#[test]
fn an_approval_hands_the_record_over_to_a_join_by_approval() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .stage_start_over(store.token(), op(), &device(), "Mac", "macos")
        .unwrap();
    assert!(matches!(
        store.approve_start_over(store.token(), op(), other_op()),
        Err(Error::RecoveryRequired)
    ));
    store.issue_start_over_put(store.token(), op()).unwrap();
    store
        .record_start_over_pending(store.token(), op(), 5_000, "join-7")
        .unwrap();
    let approval = store
        .approve_start_over(store.token(), op(), other_op())
        .unwrap();
    assert!(held(&store).is_none());
    assert_eq!(approval.protocol, approval::Protocol::StartOver);
    assert_eq!(approval.phase, Phase::Waiting);
    assert_eq!(approval.request_id.as_deref(), Some("join-7"));
    assert_eq!(approval.device, device());
    assert_eq!(approval.name, "Mac");
    // No list, create or withdrawal for it.
    assert!(
        store
            .issue_approval_list(store.token(), other_op())
            .is_err()
    );
    assert!(
        store
            .issue_approval_operation(store.token(), other_op())
            .is_err()
    );
    let poll = store
        .issue_approval_poll(store.token(), other_op())
        .unwrap();
    assert_eq!(poll.request_id(), "join-7");
    drop(poll);
    drop(store);
    // It reads back as it was written, and a new request is not admitted
    // while it goes on.
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let current = store.current_approval(store.token()).unwrap().unwrap();
    assert_eq!(current.operation, other_op());
    assert!(matches!(
        store.stage_start_over(store.token(), op(), &device(), "n", "macos"),
        Err(Error::RecoveryRequired)
    ));
    let cancelled = store.cancel_approval(store.token(), other_op()).unwrap();
    assert_eq!(cancelled.phase, Phase::Cancelled);
    assert!(cancelled.ended());
    // Once it ended, a new request may be made.
    store
        .stage_start_over(store.token(), op(), &device(), "n", "macos")
        .unwrap();
}
