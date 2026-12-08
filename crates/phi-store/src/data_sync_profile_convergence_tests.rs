use super::*;
use crate::data::sync::metadata::names::{self, ConvergencePreparation as Plan, Purpose, Stage};
use phi_core::ids::ProfileUuid;
pub(super) fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
pub(super) fn inventory(store: &Store<'_, '_>) -> InventoryResult {
    let mut q=store.db.prepare("SELECT local_id,coalesce(display_name,'') FROM profiles WHERE availability=0 ORDER BY local_id").unwrap();
    InventoryResult::Observed(
        q.query_map([], |r| {
            Ok(NativeProfile {
                id: LocalProfileId::new(r.get(0)?).unwrap(),
                name: r.get(1)?,
                device_only: false,
            })
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap(),
    )
}
pub(super) fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    arrivals: &[Vec<u8>],
) -> sync::Handle {
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), proof, private, now)
        .unwrap();
    let h = a.handle().clone();
    store.finish_sync_inventory(a, inventory(store)).unwrap();
    finish(store, &h, private, &page(b"names", false, arrivals)).unwrap();
    h
}
fn setup_names(store: &mut Store<'_, '_>) -> (DevicePrivateKey, DeviceAuthorization, sync::Handle) {
    let (private, proof) = paired(store);
    store.commit_lifecycle(|db|{
        let rev=header(db)?.0+1;
        db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Other','other-guid','Work',0,?,0)",[rev])?;
        db.execute("INSERT INTO profile_mappings VALUES('Other',CAST('other-account' AS BLOB),?,0)",[rev])?;
        Ok(())
    }).unwrap();
    let h = round(
        store,
        &private,
        &proof,
        &[
            arrival(1, &profile("account-default", "Work", 20)),
            arrival(1, &profile("other-account", "Work", 10)),
        ],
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
    applied(store, a, "Work (2)");
    let h = round(store, &private, &proof, &[]);
    (private, proof, h)
}
fn plan(store: &mut Store<'_, '_>, h: &sync::Handle, n: u8) -> names::Effect {
    for _ in 0..2 {
        match store
            .prepare_sync_profile_convergence_at(store.token(), h, op(n), 1000)
            .unwrap()
        {
            Plan::ObserveProfiles(a) => store
                .finish_sync_profile_inventory(a, inventory(store))
                .unwrap(),
            Plan::Effect(e) => return e,
            other => panic!("{other:?}"),
        }
    }
    panic!("no convergence effect")
}
pub(super) fn applied(store: &mut Store<'_, '_>, a: names::Attempt, name: &str) {
    let local = a.request().local.clone();
    let result = store
        .finish_sync_profile_name(
            a,
            names::Outcome::Applied {
                local,
                name: name.into(),
            },
        )
        .unwrap();
    assert_eq!(result.stage, Stage::Applied);
}
struct Cursor {
    server: Option<Vec<u8>>,
    reconciled: Option<Vec<u8>>,
    outbound: Option<Vec<u8>>,
    pending: Option<Vec<u8>>,
    local_name: Option<String>,
}
fn cursor(store: &Store<'_, '_>) -> Cursor {
    store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound,pending_inbound,baseline_local_name FROM entity_cursors WHERE kind=6 AND identity=CAST('account-default' AS BLOB)",[],|r|Ok(Cursor{server:r.get(0)?,reconciled:r.get(1)?,outbound:r.get(2)?,pending:r.get(3)?,local_name:r.get(4)?})).unwrap()
}
fn current_name(bytes: &[u8]) -> SettingValue {
    let Some(EntityKind::Profile(p)) = PhiEntity::decode(bytes).unwrap().kind else {
        panic!()
    };
    p.name.unwrap()
}
#[test]
fn profile_convergence_publishes_account_name_only_after_native_receipt_and_exact_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _proof, h) = setup_names(&mut store);
    let before = cursor(&store).reconciled.unwrap();
    let e = plan(&mut store, &h, 171);
    assert_eq!(e.purpose, Purpose::Convergence);
    assert_eq!(e.request.name, "Work (2)");
    assert_eq!(cursor(&store).reconciled.as_ref(), Some(&before));
    assert!(cursor(&store).outbound.is_none());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM host_effects WHERE effect_uuid=?",
                [op(170).as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM host_effects WHERE effect_uuid=?",
                [op(171).as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    let high = store.control.state().unwrap().high_water;
    assert!(high >= 1000);
    assert_eq!(plan(&mut store, &h, 171).request, e.request);
    assert_eq!(store.control.state().unwrap().high_water, high);
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    assert_eq!(cursor(&store).reconciled.as_ref(), Some(&before));
    assert!(cursor(&store).outbound.is_none());
    applied(&mut store, a, "Work (2) (2)");
    let c = cursor(&store);
    let bytes = c.outbound.unwrap();
    assert_eq!(c.local_name.as_deref(), Some("Work (2) (2)"));
    assert!(c.pending.is_none());
    assert_eq!(current_name(&bytes), SettingValue::string("Work (2)", high));
    let Some(EntityKind::Profile(p)) = PhiEntity::decode(&bytes).unwrap().kind else {
        panic!()
    };
    assert_eq!(p.unknown, vec![0xa0, 6, 1]);
    assert_eq!(PhiEntity::decode(&bytes).unwrap().unknown, vec![0xa8, 6, 2]);
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.projection.as_ref(),
        Some(&bytes)
    );
    complete(&mut store, a, &results(&j, 1, 2));
    assert!(cursor(&store).outbound.is_none());
    assert_eq!(cursor(&store).server, Some(bytes));
    assert!(matches!(
        store
            .prepare_sync_profile_convergence_at(store.token(), &h, op(172), 2000)
            .unwrap(),
        Plan::NoChange
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_convergence_unknown_restart_and_newer_remote_name_keep_corrective_work() {
    for later in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _proof, h) = setup_names(&mut store);
        plan(&mut store, &h, 171);
        let a = store
            .issue_sync_profile_name(store.token(), &h, op(171))
            .unwrap();
        let request = a.request().clone();
        drop(a);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let arrivals = if later {
            vec![arrival(2, &profile("account-default", "Newer", 9000))]
        } else {
            vec![]
        };
        let h = round(&mut store, &private, &proof, &arrivals);
        assert!(
            store
                .issue_sync_profile_name(store.token(), &h, op(171))
                .is_err()
        );
        let a = store
            .lookup_sync_profile_name(store.token(), op(171))
            .unwrap();
        assert!(a.is_lookup());
        assert_eq!(a.request(), &request);
        store
            .finish_sync_profile_name(a, names::Outcome::Unresolved)
            .unwrap();
        let a = store
            .lookup_sync_profile_name(store.token(), op(171))
            .unwrap();
        applied(&mut store, a, "Work (2) (2)");
        let c = cursor(&store);
        if later {
            assert_eq!(current_name(c.pending.as_deref().unwrap()).str(), "Newer");
            let h = round(&mut store, &private, &proof, &[]);
            store
                .prepare_sync_profile_name(store.token(), &h, op(172), request.profile)
                .unwrap();
            let a = store
                .issue_sync_profile_name(store.token(), &h, op(172))
                .unwrap();
            applied(&mut store, a, "Newer");
            assert!(cursor(&store).pending.is_none());
        } else {
            assert_eq!(
                current_name(c.outbound.as_deref().unwrap()).str(),
                "Work (2)"
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_convergence_reservation_dispatch_and_receipt_failures_recover_atomically() {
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
            let (private, _proof, h) = setup_names(&mut store);
            // Obtain fresh inventory before injecting a durable transition fault.
            let Plan::ObserveProfiles(a) = store
                .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_sync_profile_inventory(a, inventory(&store))
                .unwrap();
            if phase > 0 {
                plan(&mut store, &h, 171);
            }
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
            store.failure = Some(failure);
            let failed = match phase {
                0 => store
                    .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                    .is_err(),
                1 => store
                    .issue_sync_profile_name(store.token(), &h, op(171))
                    .is_err(),
                _ => store
                    .finish_sync_profile_name(
                        a.unwrap(),
                        names::Outcome::Applied {
                            local: LocalProfileId::new("Default".into()).unwrap(),
                            name: "Work (2) (2)".into(),
                        },
                    )
                    .is_err(),
            };
            assert!(failed, "{phase} {failure:?}");
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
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
                applied(&mut store, a, "Work (2) (2)");
            }
            if phase == 0 && failure != Failure::Commit {
                // The reserved control clock may advance despite data rollback.
                let proof = fresh(&mut store, &private);
                let h = round(&mut store, &private, &proof, &[]);
                plan(&mut store, &h, 171);
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
#[test]
fn profile_convergence_dispatcher_observes_then_yields_native_effect_before_publication() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _proof, h) = setup_names(&mut store);
    settle_initial_settings(&mut store, &h, &private);
    let before = header(&store.db).unwrap();
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op(171), &private)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(header(&store.db).unwrap(), before);
    store
        .finish_sync_profile_inventory(a, inventory(&store))
        .unwrap();
    let Preparation::RenameProfile(effect) = store
        .prepare_sync_next(store.token(), &h, op(171), &private)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(effect.purpose, Purpose::Convergence);
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Work (2) (2)");
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        current_name(
            j.artifact.record().entries[0]
                .snapshot
                .projection
                .as_deref()
                .unwrap()
        )
        .str(),
        "Work (2)"
    );
    complete(&mut store, a, &results(&j, 1, 2));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_convergence_fresh_name_mismatch_and_changed_peer_do_not_authorize_maintenance() {
    for mismatch in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_names(&mut store);
        if mismatch {
            let Plan::ObserveProfiles(a) = store
                .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                .unwrap()
            else {
                panic!()
            };
            let InventoryResult::Observed(mut rows) = inventory(&store) else {
                panic!()
            };
            rows.iter_mut()
                .find(|p| p.id.as_str() == "Default")
                .unwrap()
                .name = "User name not yet applied".into();
            store
                .finish_sync_profile_inventory(a, InventoryResult::Observed(rows))
                .unwrap();
            let before = f.scan();
            let high = store.control.state().unwrap().high_water;
            assert!(matches!(
                store
                    .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                    .unwrap(),
                Plan::NoChange
            ));
            assert_eq!(f.scan(), before);
            assert_eq!(store.control.state().unwrap().high_water, high);
        } else {
            plan(&mut store, &h, 171);
            let h = round(
                &mut store,
                &private,
                &proof,
                &[arrival(2, &profile("other-account", "Unique", 9000))],
            );
            // The peer has pending native work. Complete it before testing the
            // previously prepared proposal against changed completed baselines.
            store
                .prepare_sync_profile_name(
                    store.token(),
                    &h,
                    op(172),
                    ProfileUuid::new("other-account".into()).unwrap(),
                )
                .unwrap();
            let a = store
                .issue_sync_profile_name(store.token(), &h, op(172))
                .unwrap();
            applied(&mut store, a, "Unique");
            assert!(
                store
                    .issue_sync_profile_name(store.token(), &h, op(171))
                    .is_err()
            );
            assert_eq!(
                store
                    .sync_profile_name_effect(store.token(), op(171))
                    .unwrap()
                    .unwrap()
                    .stage,
                Stage::Prepared
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_convergence_cleanup_blocks_unknown_then_retains_account_projection_without_native_suffix()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_private, _proof, h) = setup_names(&mut store);
    plan(&mut store, &h, 171);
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
    applied(&mut store, a, "Work (2) (2)");
    let expected = cursor(&store).outbound.unwrap();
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
    assert_eq!(seed.0.payload(), expected);
    assert_eq!(current_name(seed.0.payload()).str(), "Work (2)");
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
fn profile_convergence_paused_recovery_round_cannot_author_or_dispatch_native_names() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_names(&mut store);
        plan(&mut store, &h, 171);
        if unknown {
            store
                .issue_sync_profile_name(store.token(), &h, op(171))
                .unwrap();
        }
        let Preparation::Ready(p) = store
            .prepare_sync_settings(store.token(), &h, op(180), &private)
            .unwrap()
        else {
            panic!()
        };
        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    status: 503,
                    body: b"",
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 0,
                        monotonic_ms: 0,
                    },
                },
            )
            .unwrap();
        store.end_sync_round(store.token(), &h, 0).unwrap();
        let a = store
            .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        let review = a.handle().clone();
        let a = store
            .finish_profile_registration_inventory(a, inventory(&store), 0)
            .unwrap();
        store
            .finish_profile_registration_list(a, 200, b"[]", 0)
            .unwrap();
        let crate::data::sync::profiles::register::Work::Read(a) = store
            .next_profile_registration_review(store.token(), &review, 0)
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_profile_registration_key(a, 404, b"", &private, 0)
            .unwrap();
        store
            .cancel_profile_discovery(store.token(), &review)
            .unwrap();
        assert!(store.profile_mapping_pause(store.token()).unwrap().paused());
        store.sync_wake(store.token(), 5000).unwrap();
        let h = round(&mut store, &private, &proof, &[]);
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        assert!(matches!(
            store.prepare_sync_profile_convergence_at(store.token(), &h, op(172), 9000),
            Err(Error::SyncGate(phi_core::sync::round::Gate::MappingPaused))
        ));
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        let h = round(&mut store, &private, &proof, &[]);
        assert!(matches!(
            store.issue_sync_profile_name(store.token(), &h, op(171)),
            Err(Error::SyncGate(phi_core::sync::round::Gate::MappingPaused))
        ));
        if unknown {
            let a = store
                .lookup_sync_profile_name(store.token(), op(171))
                .unwrap();
            assert_eq!(
                store
                    .finish_sync_profile_name(a, names::Outcome::Refused)
                    .unwrap()
                    .stage,
                Stage::Refused
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_convergence_oversized_journal_keeps_original_data_and_does_not_reserve_time() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _h) = setup_names(&mut store);
    let mut large = PhiEntity::decode(&profile("account-default", "Work", 20)).unwrap();
    large
        .unknown
        .extend(bytes(101, &vec![b'x'; wire::MAX_MESSAGE_BYTES / 2]));
    let h = round(&mut store, &private, &proof, &[arrival(2, &large.encode())]);
    let Plan::ObserveProfiles(a) = store
        .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, inventory(&store))
        .unwrap();
    let before = f.scan();
    let high = store.control.state().unwrap().high_water;
    for _ in 0..2 {
        assert!(matches!(
            store
                .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                .unwrap(),
            Plan::Oversized
        ));
    }
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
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
fn profile_convergence_unknown_v2_fields_and_modified_proofs_refuse_mount_without_rewriting() {
    for sql in [
        "UPDATE host_effects SET format_version=4 WHERE format_version=2",
        "UPDATE host_effects SET format_version=1 WHERE format_version=2",
        "UPDATE host_effects SET request=substr(request,1,length(request)-1) WHERE format_version=2",
        "UPDATE host_effects SET stage=3 WHERE format_version=2",
        "UPDATE host_effects SET mapping_revision=mapping_revision+1 WHERE format_version=2",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_private, _proof, h) = setup_names(&mut store);
        plan(&mut store, &h, 171);
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn profile_convergence_saturated_clock_does_not_dispatch_a_name_that_loses_legacy_tie_breaking() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _h) = setup_names(&mut store);
    // Protobuf length 252 -> 256 changes the low varint byte so the longer
    // suffixed name loses the frozen equal-stamp serialized-byte comparison.
    let name = "x".repeat(252);
    let h = round(
        &mut store,
        &private,
        &proof,
        &[
            arrival(2, &profile("account-default", &name, i64::MAX)),
            arrival(2, &profile("other-account", &name, i64::MAX - 1)),
        ],
    );
    for (id, n, actual) in [
        ("account-default", 173, format!("{name} (2)")),
        ("other-account", 174, name.clone()),
    ] {
        store
            .prepare_sync_profile_name(
                store.token(),
                &h,
                op(n),
                ProfileUuid::new(id.into()).unwrap(),
            )
            .unwrap();
        let a = store
            .issue_sync_profile_name(store.token(), &h, op(n))
            .unwrap();
        applied(&mut store, a, &actual);
    }
    let h = round(&mut store, &private, &proof, &[]);
    let Plan::ObserveProfiles(a) = store
        .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, inventory(&store))
        .unwrap();
    let before = f.scan();
    for _ in 0..2 {
        assert!(matches!(
            store
                .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
                .unwrap(),
            Plan::ClockExhausted
        ));
    }
    assert_eq!(f.scan(), before);
    assert_eq!(store.control.state().unwrap().high_water, i64::MAX);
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
fn profile_convergence_skips_an_oversized_loser_and_can_complete_an_independent_group() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _h) = setup_names(&mut store);
    store.commit_lifecycle(|db|{
        let rev=header(db)?.0+1;
        for (id,remote) in [("Third","z-winner"),("Fourth","z-loser")] {
            db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?,?,'Other',0,?,0)",params![id,format!("guid-{id}"),rev])?;
            db.execute("INSERT INTO profile_mappings VALUES(?,?,?,0)",params![id,remote.as_bytes(),rev])?;
        } Ok(())
    }).unwrap();
    let mut large = PhiEntity::decode(&profile("account-default", "Work", 20)).unwrap();
    large
        .unknown
        .extend(bytes(101, &vec![b'x'; wire::MAX_MESSAGE_BYTES / 2]));
    let h = round(
        &mut store,
        &private,
        &proof,
        &[
            arrival(2, &large.encode()),
            arrival(1, &profile("z-winner", "Other", 10)),
            arrival(1, &profile("z-loser", "Other", 20)),
        ],
    );
    let effect = plan(&mut store, &h, 171);
    assert_eq!(effect.request.profile.as_str(), "z-loser");
    assert_eq!(effect.request.name, "Other (2)");
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Other (2)");
    assert_eq!(
        current_name(cursor(&store).reconciled.as_deref().unwrap()).str(),
        "Work"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_convergence_invalidated_peer_identity_no_longer_owns_its_old_account_name() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, _h) = setup_names(&mut store);
    let h = round(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("other-account", "Work", 5))],
    );
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op(180), &private)
        .unwrap()
    else {
        panic!()
    };
    let InventoryResult::Observed(mut rows) = inventory(&store) else {
        panic!()
    };
    rows.iter_mut()
        .find(|p| p.id.as_str() == "Default")
        .unwrap()
        .name = "User edit not yet applied".into();
    store
        .finish_sync_profile_inventory(a, InventoryResult::Observed(rows))
        .unwrap();
    let a = issue(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"other-account"
    );
    complete(&mut store, a, &results(&j, 4, 0));
    let h = round(&mut store, &private, &proof, &[]);
    assert!(current(&store, Kind::Profile, "other-account").0.is_none());
    assert!(matches!(
        store
            .prepare_sync_profile_convergence_at(store.token(), &h, op(171), 1000)
            .unwrap(),
        Plan::NoChange
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn profile_convergence_late_satisfied_remote_names_do_not_create_unperformable_or_permanent_work() {
    for name in ["", "Work (2)", "Work (2) (2)"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = setup_names(&mut store);
        plan(&mut store, &h, 171);
        store
            .issue_sync_profile_name(store.token(), &h, op(171))
            .unwrap();
        round(
            &mut store,
            &private,
            &proof,
            &[arrival(2, &profile("account-default", name, 9000))],
        );
        let a = store
            .lookup_sync_profile_name(store.token(), op(171))
            .unwrap();
        applied(&mut store, a, "Work (2) (2)");
        let c = cursor(&store);
        assert!(c.pending.is_none());
        assert!(c.outbound.is_none());
        assert_eq!(c.reconciled, c.server);
        assert_eq!(current_name(c.reconciled.as_deref().unwrap()).str(), name);
        assert_eq!(c.local_name.as_deref(), Some("Work (2) (2)"));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_convergence_occupied_ids_cannot_reserve_a_new_name_or_clock() {
    for n in [170, 190] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_private, _proof, h) = setup_names(&mut store);
        let Plan::ObserveProfiles(a) = store
            .prepare_sync_profile_convergence_at(store.token(), &h, op(n), 1000)
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_sync_profile_inventory(a, inventory(&store))
            .unwrap();
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        assert!(matches!(
            store.prepare_sync_profile_convergence_at(store.token(), &h, op(n), 1000),
            Err(Error::OperationIdConflict)
        ));
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert_eq!(
            store
                .sync_profile_name_effect(store.token(), op(170))
                .unwrap()
                .unwrap()
                .purpose,
            Purpose::Remote
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn profile_convergence_reuses_an_undispatched_effect_and_writes_no_second_one() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof, h) = setup_names(&mut store);
    let journals = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=2 AND format_version=2",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    // The effect is prepared and never dispatched: the driver could not
    // issue it, or the mount ended first.
    let first = plan(&mut store, &h, 171);
    assert_eq!(first.stage, Stage::Prepared);
    assert_eq!(journals(&store), 1);
    let high = store.control.state().unwrap().high_water;
    // A preparation under another operation, in the same round and in a
    // later one, hands out the same effect: no second journal is written
    // and no second stamp is reserved.
    let again = plan(&mut store, &h, 172);
    assert_eq!(again.request, first.request);
    let h = round(&mut store, &private, &proof, &[]);
    let again = plan(&mut store, &h, 173);
    assert_eq!(again.request, first.request);
    assert_eq!(journals(&store), 1);
    assert_eq!(store.control.state().unwrap().high_water, high);
    // The effect that was reused is dispatched under its own operation.
    let a = store
        .issue_sync_profile_name(store.token(), &h, op(171))
        .unwrap();
    applied(&mut store, a, "Work (2)");
    assert_eq!(journals(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
