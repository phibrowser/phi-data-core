use super::profile_convergence::{applied, inventory, op, round};
use super::*;
use crate::data::{
    pairing::native_profiles::Names,
    sync::metadata::names::{
        self, Purpose, Stage,
        reclaim::{self, Preparation as Plan},
    },
};
use phi_core::ids::ProfileUuid;
fn setup_reclaim(
    store: &mut Store<'_, '_>,
) -> (DevicePrivateKey, DeviceAuthorization, sync::Handle) {
    let (private, proof) = paired(store);
    let h = round(
        store,
        &private,
        &proof,
        &[arrival(1, &profile("account-default", "Account", 10))],
    );
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            op(170),
            ProfileUuid::new("account-default".into()).unwrap(),
        )
        .unwrap();
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(170))
        .unwrap();
    applied(store, a, "Account (2)");
    let h = round(store, &private, &proof, &[]);
    (private, proof, h)
}
fn check(store: &mut Store<'_, '_>, h: &sync::Handle, n: u8) -> reclaim::Check {
    for _ in 0..2 {
        match store
            .prepare_sync_profile_reclaim(store.token(), h, op(n))
            .unwrap()
        {
            Plan::ObserveProfiles(a) => store
                .finish_sync_profile_inventory(a, inventory(store))
                .unwrap(),
            Plan::Check(q) => return q,
            p => panic!("{p:?}"),
        }
    }
    panic!("no reclaim query")
}
fn available(store: &mut Store<'_, '_>, q: reclaim::Check) -> names::Effect {
    let native = q.native_profiles().to_vec();
    let Plan::Effect(e) = store
        .finish_sync_profile_reclaim_check(
            q,
            Some(Names {
                native,
                unavailable: vec![false],
            }),
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(e.purpose, Purpose::Reclaim);
    assert_eq!(e.stage, Stage::Prepared);
    e
}
fn native_name(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT display_name FROM profiles WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn pending(store: &Store<'_, '_>) -> Option<Vec<u8>> {
    store.db.query_row("SELECT pending_inbound FROM entity_cursors WHERE kind=6 AND identity=CAST('account-default' AS BLOB)",[],|r|r.get(0)).unwrap()
}
#[test]
fn profile_reclaim_only_changes_native_counterpart_and_never_authors_wire_or_clock() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, _proof, h) = setup_reclaim(&mut store);
    let before = current(&store, Kind::Profile, "account-default");
    let high = store.control.state().unwrap().high_water;
    let q = check(&mut store, &h, 171);
    assert_eq!(q.name(), "Account");
    assert_eq!(q.excluding().as_str(), "Default");
    assert_eq!(q.mount_token(), store.token());
    assert_eq!(q.operation(), op(171));
    assert!(
        store
            .sync_profile_name_effect(store.token(), op(171))
            .unwrap()
            .is_none()
    );
    let e = available(&mut store, q);
    assert_eq!(e.request.name, "Account");
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Account");
    assert_eq!(native_name(&store), "Account");
    assert_eq!(current(&store, Kind::Profile, "account-default"), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert!(pending(&store).is_none());
    assert!(matches!(
        store
            .prepare_sync_profile_reclaim(store.token(), &h, op(172))
            .unwrap(),
        Plan::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM host_effects WHERE effect_uuid=?",
                [op(171).as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_reclaim_unavailable_or_failed_name_query_is_read_only_and_bounded_per_round() {
    for unavailable in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        let native = q.native_profiles().to_vec();
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        let result = unavailable.then_some(Names {
            native,
            unavailable: vec![true],
        });
        assert!(matches!(
            store.finish_sync_profile_reclaim_check(q, result).unwrap(),
            Plan::NoChange
        ));
        assert!(matches!(
            store
                .prepare_sync_profile_reclaim(store.token(), &h, op(172))
                .unwrap(),
            Plan::NoChange
        ));
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        let h = round(&mut store, &private, &proof, &[]);
        let q = check(&mut store, &h, 173);
        available(&mut store, q);
        let a = store
            .issue_sync_profile_name(store.token(), &h, op(173))
            .unwrap();
        applied(&mut store, a, "Account");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_prepared_restart_needs_new_availability_and_unknown_restart_only_looks_up() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        let e = available(&mut store, q);
        if dispatched {
            store
                .issue_sync_profile_name(store.token(), &h, op(171))
                .unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof, &[]);
        assert!(
            store
                .issue_sync_profile_name(store.token(), &h, op(171))
                .is_err()
        );
        if dispatched {
            let a = store
                .lookup_sync_profile_name(store.token(), op(171))
                .unwrap();
            assert!(a.is_lookup());
            assert_eq!(a.request(), &e.request);
            applied(&mut store, a, "Account");
        } else {
            let h = round(&mut store, &private, &proof, &[]);
            let q = check(&mut store, &h, 171);
            assert_eq!(available(&mut store, q).request, e.request);
            let a = store
                .issue_sync_profile_name(store.token(), &h, op(171))
                .unwrap();
            applied(&mut store, a, "Account");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_native_query_and_dispatch_recheck_the_exact_storage_sequence() {
    for after_confirmation in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        let q = if after_confirmation {
            available(&mut store, q);
            None
        } else {
            Some(q)
        };
        let r = Request {
            store: store.token.store,
            operation: op(175),
            expected_revision: None,
            command: Command::EditSetting {
                key: phi_core::settings::Key::SelectionTint,
                value: Scalar::Bool(true),
            },
        };
        // Even an unchanged command persists a receipt. The storage sequence,
        // not only the visible revision, fences competing operation ownership.
        let before = header(&store.db).unwrap();
        store.execute_at(store.token(), &r, date()).unwrap();
        let after = header(&store.db).unwrap();
        assert_eq!(before.0, after.0);
        assert!(after.1 > before.1);
        if let Some(q) = q {
            let native = q.native_profiles().to_vec();
            assert!(matches!(
                store.finish_sync_profile_reclaim_check(
                    q,
                    Some(Names {
                        native,
                        unavailable: vec![false]
                    })
                ),
                Err(Error::StaleSession)
            ));
        } else {
            assert!(matches!(
                store.issue_sync_profile_name(store.token(), &h, op(171)),
                Err(Error::StaleSession)
            ));
        }
        assert_eq!(native_name(&store), "Account (2)");
        let h = round(&mut store, &private, &proof, &[]);
        let q = check(&mut store, &h, 171);
        available(&mut store, q);
        let a = store
            .issue_sync_profile_name(store.token(), &h, op(171))
            .unwrap();
        applied(&mut store, a, "Account");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_late_receipt_preserves_newer_account_target_without_restamping() {
    for name in ["Newer", "Account (2)", ""] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        available(&mut store, q);
        store
            .issue_sync_profile_name(store.token(), &h, op(171))
            .unwrap();
        round(
            &mut store,
            &private,
            &proof,
            &[arrival(2, &profile("account-default", name, 9000))],
        );
        let high = store.control.state().unwrap().high_water;
        let a = store
            .lookup_sync_profile_name(store.token(), op(171))
            .unwrap();
        applied(&mut store, a, "Account");
        assert_eq!(native_name(&store), "Account");
        assert_eq!(store.control.state().unwrap().high_water, high);
        if name.is_empty() {
            assert!(pending(&store).is_none());
        } else {
            let Some(EntityKind::Profile(p)) =
                PhiEntity::decode(&pending(&store).unwrap()).unwrap().kind
            else {
                panic!()
            };
            assert_eq!(wire::value(&p.name).str(), name);
            assert_eq!(wire::value(&p.name).updated_at_ms, 9000);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_unrepresentable_native_whitespace_never_runs_an_identical_rename_each_round() {
    for account in [" Account ", "\u{200b}Account\u{200b}", "\t\n"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, _h) = setup_reclaim(&mut store);
        let h = round(
            &mut store,
            &private,
            &proof,
            &[arrival(2, &profile("account-default", account, 9000))],
        );
        store
            .prepare_sync_profile_name(
                store.token(),
                &h,
                op(172),
                ProfileUuid::new("account-default".into()).unwrap(),
            )
            .unwrap();
        let a = store
            .issue_sync_profile_name(store.token(), &h, op(172))
            .unwrap();
        applied(&mut store, a, "Native trimmed name");
        let before = current(&store, Kind::Profile, "account-default");
        let high = store.control.state().unwrap().high_water;
        for n in [173, 174] {
            let h = round(&mut store, &private, &proof, &[]);
            assert!(matches!(
                store
                    .prepare_sync_profile_reclaim(store.token(), &h, op(n))
                    .unwrap(),
                Plan::NoChange
            ));
        }
        assert_eq!(current(&store, Kind::Profile, "account-default"), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_query_cannot_take_an_operation_claimed_by_an_unchanged_command_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, h) = setup_reclaim(&mut store);
    let q = check(&mut store, &h, 171);
    let native = q.native_profiles().to_vec();
    let r = Request {
        store: store.token.store,
        operation: op(171),
        expected_revision: None,
        command: Command::EditSetting {
            key: phi_core::settings::Key::SelectionTint,
            value: Scalar::Bool(true),
        },
    };
    let revision = header(&store.db).unwrap().0;
    store.execute_at(store.token(), &r, date()).unwrap();
    assert_eq!(header(&store.db).unwrap().0, revision);
    assert!(matches!(
        store.finish_sync_profile_reclaim_check(
            q,
            Some(Names {
                native,
                unavailable: vec![false]
            })
        ),
        Err(Error::StaleSession)
    ));
    assert!(
        store
            .sync_profile_name_effect(store.token(), op(171))
            .unwrap()
            .is_none()
    );
    assert!(store.receipt(store.token(), op(171)).unwrap().is_some());
    let h = round(&mut store, &private, &proof, &[]);
    let Plan::ObserveProfiles(a) = store
        .prepare_sync_profile_reclaim(store.token(), &h, op(171))
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, inventory(&store))
        .unwrap();
    assert!(matches!(
        store.prepare_sync_profile_reclaim(store.token(), &h, op(171)),
        Err(Error::OperationIdConflict)
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_reclaim_fresh_inventory_and_query_results_cannot_be_forged_or_reused() {
    for kind in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        let mut native = q.native_profiles().to_vec();
        let mut unavailable = vec![false];
        match kind {
            0 => native.clear(),
            1 => native[0].name = "A later user rename".into(),
            2 => unavailable.clear(),
            _ => {
                let _h = round(&mut store, &private, &proof, &[]);
            }
        }
        assert!(
            store
                .finish_sync_profile_reclaim_check(
                    q,
                    Some(Names {
                        native,
                        unavailable
                    })
                )
                .is_err()
        );
        assert!(
            store
                .sync_profile_name_effect(store.token(), op(171))
                .unwrap()
                .is_none()
        );
        assert_eq!(native_name(&store), "Account (2)");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_reclaim_preparation_dispatch_and_receipt_faults_never_stamp_or_repeat_native_work() {
    for phase in 0..3 {
        for failure in [
            Failure::SyncNative(if phase == 2 { 2 } else { 0 }),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _proof, h) = setup_reclaim(&mut store);
            let q = check(&mut store, &h, 171);
            let native = q.native_profiles().to_vec();
            let q = if phase > 0 {
                available(&mut store, q);
                None
            } else {
                Some(q)
            };
            let a = if phase == 2 {
                Some(
                    store
                        .issue_sync_profile_name(store.token(), &h, op(171))
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan();
            let high = store.control.state().unwrap().high_water;
            store.failure = Some(failure);
            let failed = match phase {
                0 => store
                    .finish_sync_profile_reclaim_check(
                        q.unwrap(),
                        Some(Names {
                            native,
                            unavailable: vec![false],
                        }),
                    )
                    .is_err(),
                1 => store
                    .issue_sync_profile_name(store.token(), &h, op(171))
                    .is_err(),
                _ => store
                    .finish_sync_profile_name(
                        a.unwrap(),
                        names::Outcome::Applied {
                            local: LocalProfileId::new("Default".into()).unwrap(),
                            name: "Account".into(),
                        },
                    )
                    .is_err(),
            };
            assert!(failed);
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            assert_eq!(store.control.state().unwrap().high_water, high);
            let stage = store
                .sync_profile_name_effect(store.token(), op(171))
                .unwrap()
                .map(|e| e.stage);
            let expected = match (phase, failure == Failure::Commit) {
                (0, false) => None,
                (0, true) | (1, false) => Some(Stage::Prepared),
                (1, true) | (2, false) => Some(Stage::Unknown),
                _ => Some(Stage::Applied),
            };
            assert_eq!(stage, expected);
            if stage == Some(Stage::Unknown) {
                let a = store
                    .lookup_sync_profile_name(store.token(), op(171))
                    .unwrap();
                applied(&mut store, a, "Account");
            }
            if stage == Some(Stage::Prepared) {
                let proof = fresh(&mut store, &private);
                let h = round(&mut store, &private, &proof, &[]);
                let q = check(&mut store, &h, 171);
                available(&mut store, q);
                let a = store
                    .issue_sync_profile_name(store.token(), &h, op(171))
                    .unwrap();
                applied(&mut store, a, "Account");
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
#[test]
fn profile_reclaim_dispatcher_queries_native_availability_and_never_builds_a_wire_rename() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _proof, h) = setup_reclaim(&mut store);
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op(171), &private)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, inventory(&store))
        .unwrap();
    let Preparation::CheckProfileName(q) = store
        .prepare_sync_next(store.token(), &h, op(171), &private)
        .unwrap()
    else {
        panic!()
    };
    available(&mut store, q);
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Account");
    for _ in 0..8 {
        match store
            .prepare_sync_next(store.token(), &h, op(172), &private)
            .unwrap()
        {
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store
                    .materialize_sync_spaces(store.token(), &h, 1000)
                    .unwrap();
            }
            Preparation::NoChange | Preparation::Blocked(_) => break,
            other => panic!("unexpected wire publication {other:?}"),
        }
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_commits WHERE kind=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_reclaim_cleanup_waits_for_exact_native_receipt_and_retains_unchanged_account_seed() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, _proof, h) = setup_reclaim(&mut store);
    let q = check(&mut store, &h, 171);
    available(&mut store, q);
    let before = current(&store, Kind::Profile, "account-default").3.unwrap();
    let late = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    store
        .stage_sync_cleanup(store.token(), op(233), op(191), cleanup::Mode::Reconfigure)
        .unwrap();
    cleanup_tests::quiesce(&mut store, op(233));
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op(233)),
        Err(Error::CleanupPendingNativeEffects)
    ));
    assert!(
        store
            .finish_sync_profile_name(late, names::Outcome::Refused)
            .is_err()
    );
    let a = store
        .lookup_sync_profile_name(store.token(), op(171))
        .unwrap();
    applied(&mut store, a, "Account");
    cleanup_tests::quiesce(&mut store, op(233));
    store
        .retire_local_sync_metadata(store.token(), op(233))
        .unwrap();
    let seed: crate::values::MetadataSeedValue = store
        .db
        .query_row(
            "SELECT projection_seed FROM profile_local_state WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seed.0.payload(), before);
    assert_eq!(native_name(&store), "Account");
    assert!(
        store
            .sync_profile_name_effect(store.token(), op(171))
            .unwrap()
            .is_none()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_reclaim_nonexact_native_result_preserves_account_bytes_and_can_be_reconsidered_later() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, h) = setup_reclaim(&mut store);
    let q = check(&mut store, &h, 171);
    available(&mut store, q);
    let before = current(&store, Kind::Profile, "account-default");
    let high = store.control.state().unwrap().high_water;
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Account (3)");
    assert_eq!(current(&store, Kind::Profile, "account-default"), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(native_name(&store), "Account (3)");
    assert!(matches!(
        store
            .prepare_sync_profile_reclaim(store.token(), &h, op(172))
            .unwrap(),
        Plan::NoChange
    ));
    let h = round(&mut store, &private, &proof, &[]);
    let q = check(&mut store, &h, 172);
    available(&mut store, q);
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(172))
        .unwrap();
    applied(&mut store, a, "Account");
    assert_eq!(current(&store, Kind::Profile, "account-default"), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_reclaim_corrupt_or_unknown_v3_records_refuse_mount_without_rewriting() {
    for sql in [
        "UPDATE host_effects SET format_version=4 WHERE format_version=3",
        "UPDATE host_effects SET format_version=2 WHERE format_version=3",
        "UPDATE host_effects SET request=substr(request,1,length(request)-1) WHERE format_version=3",
        "UPDATE host_effects SET stage=3 WHERE format_version=3",
        "UPDATE host_effects SET mapping_revision=mapping_revision+1 WHERE format_version=3",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_private, _proof, h) = setup_reclaim(&mut store);
        let q = check(&mut store, &h, 171);
        available(&mut store, q);
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}
