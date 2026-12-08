use super::*;
use phi_core::sync::schedule::{Demand, Error as ScheduleError, Wake};

fn start_at(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    now: u64,
) -> sync::Handle {
    let a = store
        .begin_sync_round(store.token(), domain(), proof, private, now)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    h
}

#[test]
fn failed_transport_waits_for_scheduled_demand_and_hints_cannot_publish_before_a_new_pull() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = start_at(&mut store, &private, &proof, 0);
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    store.fail_sync_pull(a).unwrap();
    assert_eq!(
        store.sync_wake(store.token(), 10).unwrap(),
        Wake::At(60_000)
    );
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 10),
        Err(Error::SyncSchedule(ScheduleError::TooEarly(60_000)))
    ));
    assert_eq!(
        store
            .request_sync(store.token(), 20, Demand::Invalidation)
            .unwrap(),
        Wake::At(270)
    );
    assert_eq!(
        store
            .request_sync(store.token(), 250, Demand::Invalidation)
            .unwrap(),
        Wake::At(270)
    );
    assert!(store.issue_sync_pull(store.token(), &h).is_err());
    let h = start_at(&mut store, &private, &proof, 270);
    assert!(matches!(
        store.prepare_sync_settings(
            store.token(),
            &h,
            OperationId::from_bytes([180; 16]),
            &private
        ),
        Err(Error::SyncRound(round::Error::WrongPhase))
    ));
    // Invalid use retired the round; it did not turn the hint into a drain.
    assert_eq!(
        store.sync_wake(store.token(), 280).unwrap(),
        Wake::At(60_000)
    );
    store
        .request_sync(store.token(), 300, Demand::User)
        .unwrap();
    let h = start_at(&mut store, &private, &proof, 300);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    store.end_sync_round(store.token(), &h, 310).unwrap();
    assert_eq!(
        store.sync_wake(store.token(), 310).unwrap(),
        Wake::At(60_000)
    );
}

#[test]
fn actual_64_page_cuts_allow_only_four_automatic_followup_rounds() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    for n in 0u64..5 {
        let h = start_at(&mut store, &private, &proof, n);
        for p in 0..64 {
            let result = finish(
                &mut store,
                &h,
                &private,
                &page(format!("{n}/{p}").as_bytes(), true, &[]),
            )
            .unwrap();
            assert_eq!(
                result,
                if p == 63 {
                    sync::Progress::PageBudget
                } else {
                    sync::Progress::More
                }
            );
        }
        assert!(
            !store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .full_replay_complete
        );
        assert_eq!(
            store.sync_wake(store.token(), n + 1).unwrap(),
            Wake::At(if n < 4 { n + 1 } else { 60_000 })
        );
    }
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 5),
        Err(Error::SyncSchedule(ScheduleError::TooEarly(60_000)))
    ));
    assert_eq!(
        store.sync_wake(store.token(), 60_000).unwrap(),
        Wake::At(60_250)
    );
    let h = start_at(&mut store, &private, &proof, 60_250);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"actually-drained", false, &[]),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 60_251).unwrap();
    assert!(
        store
            .sync_state(store.token())
            .unwrap()
            .unwrap()
            .full_replay_complete
    );
}

#[test]
fn late_stream_callbacks_cannot_relax_polling_after_reconnect_or_authorization_retirement() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = start_at(&mut store, &private, &proof, 0);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let old = store.begin_sync_stream(store.token(), &proof, 1).unwrap();
    store
        .receive_sync_stream_headers(
            &old,
            200,
            &[("Content-Type", "text/event-stream")],
            ReceivedAt {
                wall_ms: 0,
                monotonic_ms: 1,
            },
        )
        .unwrap();
    assert_eq!(
        store
            .receive_sync_stream_bytes(&old, 10, b"event: ready\ndata: {}\n\n")
            .unwrap(),
        Wake::At(260)
    );
    let h = start_at(&mut store, &private, &proof, 260);
    finish(&mut store, &h, &private, &page(b"catchup", false, &[])).unwrap();
    store.end_sync_round(store.token(), &h, 270).unwrap();
    assert_eq!(
        store.sync_wake(store.token(), 270).unwrap(),
        Wake::At(300_010)
    );
    store.disconnect_sync_stream(&old, 500).unwrap();
    let current = store
        .begin_sync_stream(store.token(), &proof, 1500)
        .unwrap();
    assert_eq!(
        store.sync_wake(store.token(), 1500).unwrap(),
        Wake::At(60_500)
    );
    assert!(matches!(
        store.receive_sync_stream_bytes(&old, 1501, b"event: ready\ndata: {}\n\n"),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store.sync_wake(store.token(), 1501).unwrap(),
        Wake::At(60_500)
    );
    store.retire_device_authorization().unwrap();
    assert!(matches!(
        store.receive_sync_stream_bytes(&current, 1502, b"event: ready\ndata: {}\n\n"),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store.sync_wake(store.token(), 1502).unwrap(),
        Wake::At(60_500)
    );
}
