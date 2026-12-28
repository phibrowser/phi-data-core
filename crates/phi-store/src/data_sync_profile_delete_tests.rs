#[path = "data_profile_absence_tests.rs"]
mod absence_tests;
#[path = "data_profile_account_removal_tests.rs"]
mod account_removal_tests;
#[path = "data_profile_mapped_child_tests.rs"]
mod mapped_children;
#[path = "data_profile_remote_child_tests.rs"]
mod remote_children;
use super::*;
use crate::data::profile_deletion::{
    self as deletion, NativeBlockers, NativeResult, Observation, Stage, Start, Work,
};

fn local() -> LocalProfileId {
    LocalProfileId::new("Ordinary".into()).unwrap()
}
fn op() -> OperationId {
    OperationId::from_bytes([159; 16])
}
fn observed() -> Observation {
    Observation::Present {
        local: local(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    }
}
fn mapped_ordinary(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"mapped-profile",
            false,
            &[
                arrival(1, &profile("ordinary", "Work", 1)),
                arrival(1, &profile("account-default", "", 1)),
            ],
        ),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    store.commit_lifecycle(|db| {
        let rev=header(db)?.0+1;
        db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Ordinary','ordinary-guid','Work',0,?,0)",[rev])?;
        db.execute("INSERT INTO profile_mappings VALUES('Ordinary',CAST('ordinary' AS BLOB),?,0)",[rev])?;
        db.execute("UPDATE entity_cursors SET local_claim='Ordinary',baseline_local_name='Work',reconciled_payload=pending_inbound,reconciled_provenance=3,pending_inbound=NULL WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[])?;
        Ok(())
    }).unwrap();
}
fn reserve(store: &mut Store<'_, '_>) {
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op(), &local(), 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(a, observed(), 0)
        .unwrap();
}
fn dispatch(store: &mut Store<'_, '_>) -> deletion::NativeAttempt {
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!("observe")
    };
    store
        .finish_profile_deletion_check(a, observed(), 0)
        .unwrap()
}
fn state(store: &Store<'_, '_>) -> (bool, Option<i64>, i64, Option<String>) {
    store.db.query_row("SELECT pending_delete,deleted_at_ms,delete_rejections,local_claim FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
}

fn profile_pins(store: &mut Store<'_, '_>) -> Vec<Vec<u8>> {
    crate::data::tests::profile_deletion_tests::populated::pins(store, false, true);
    let mut originals = Vec::new();
    store.commit_lifecycle(|db| {
        for (id,partner) in [("target-a","target-b"),("target-b","target-a")] {
            let key=phi_core::pin_identity::Key::new(id.into(),wire::PinOwner::Profile("ordinary".into())).unwrap();
            let bytes=PhiEntity {kind:Some(EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid:id.into(),owner:key.owner().clone(),title:Some(SettingValue::string(id,1)),url:Some(SettingValue::string("https://pin.test/",1)),split_partner_uuid:Some(SettingValue::string(partner,1)),rank:Some(SettingValue::string("aV",1)),unknown:vec![0x78,8],..Default::default()
            })),unknown:vec![0x78,9]}.encode();
            db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,pending_outbound,comparison_version,local_claim,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,7,?,?,?,1,?,CAST('ordinary' AS BLOB),0,0,0,0,0,0,0,0,0)",params![key.encode(),format!("server-{id}"),bytes,bytes,bytes,id])?;
            originals.push(bytes);
        }
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
    originals
}
fn assert_profile_pin_history(store: &Store<'_, '_>, originals: &[Vec<u8>]) {
    for (index, id) in ["target-a", "target-b"].iter().enumerate() {
        let key = phi_core::pin_identity::Key::new(
            (*id).into(),
            wire::PinOwner::Profile("ordinary".into()),
        )
        .unwrap();
        let (server,version,raw,merged,released):(String,i64,Vec<u8>,Vec<u8>,bool)=store.db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,local_claim IS NULL AND pending_outbound IS NULL AND deleted_at_ms IS NULL AND pending_delete=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(server, format!("server-{id}"));
        assert_eq!(version, 7);
        assert_eq!(raw, originals[index]);
        assert_eq!(merged, raw);
        assert!(released);
    }
}

#[test]
fn profile_cascade_releases_pending_pin_waits_with_their_claims() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let originals = profile_pins(&mut store);
    store.commit_lifecycle(|db| {
        db.execute("UPDATE tab_rows SET split_partner=NULL,layout=NULL WHERE local_id IN('target-a','target-b')",[])?;
        db.execute("UPDATE entity_cursors SET pending_partner_lineage=CAST(CASE local_claim WHEN 'target-a' THEN 'target-b' ELSE 'target-a' END AS BLOB) WHERE kind=4",[])?;
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    assert_profile_pin_history(&store, &originals);
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_profile_pin_history(&store, &originals);
}

#[test]
fn profile_pin_cascade_mapped_completion_keeps_accepted_bytes_without_inventing_pin_tombstones() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let originals = profile_pins(&mut store);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    assert_profile_pin_history(&store, &originals);
    assert!(state(&store).0);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_profile_pin_history(&store, &originals);
}

#[test]
fn profile_pin_cascade_unknown_child_request_blocks_deletion_even_without_a_current_claim() {
    use phi_core::sync::prepared::{Artifact, Context, Snapshot};
    for claimed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        let originals = profile_pins(&mut store);
        let state = store.sync_state(store.token()).unwrap().unwrap();
        let batch = BatchId::from_bytes([190; 16]);
        let artifact = Artifact::prepare(
            Context {
                store: store.token().store,
                batch,
                request: OperationId::from_bytes([191; 16]),
                parent: None,
                security_generation: store.token.security,
                enrollment_epoch: state.enrollment_epoch,
            },
            vec![Snapshot {
                key: EntityKey::from_payload(&originals[0]).unwrap(),
                local_claim: Some("target-a".into()),
                projection: Some(originals[0].clone()),
                local_revision: header(&store.db).unwrap().0,
                base_server_id: Some("server-target-a".into()),
                base_server_version: 7,
                scope_generation: Some(0),
                deleted: false,
                dependencies: vec![],
            }],
            state.birthday.as_deref().unwrap(),
            "current-device",
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap();
        let mut pending = journal::Journal::new(artifact);
        pending.begin_attempt().unwrap();
        let exact = pending.artifact.record().clone();
        store
            .commit_lifecycle(|db| {
                journal::insert(db, &pending, |_| Ok(()))?;
                Ok(())
            })
            .unwrap();
        if !claimed {
            let delete = Request {
                store: store.token().store,
                operation: OperationId::from_bytes([194; 16]),
                expected_revision: None,
                command: Command::DeletePin(phi_core::pins::Delete {
                    only_this_pane: false,
                    id: LocalTabId::new("target-a".into()).unwrap(),
                    owner: phi_core::pins::Owner::Profile(local()),
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &delete, date()).unwrap(),
                Outcome::Changed(_)
            ));
        }
        let result = store.request_local_profile_deletion(store.token(), op(), &local(), 0);
        assert!(
            matches!(result, Err(Error::RecoveryRequired)),
            "claimed={claimed}: {result:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.request_local_profile_deletion(store.token(), op(), &local(), 0),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(
            journal::read(&store.db, batch)
                .unwrap()
                .unwrap()
                .artifact
                .record(),
            &exact
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }
}

fn future_profile_repair(store: &mut Store<'_, '_>) -> crate::pin_repairs::Record {
    use phi_core::pin_identity::{Key, allocation as a, components as c};
    let revision = StoreRevision::new(header(&store.db).unwrap().0).unwrap();
    let image = crate::pin_evidence::capture_in_view(
        &store.db,
        store.token().store,
        revision,
        &[LocalTabId::new("global".into()).unwrap()],
    )
    .unwrap()
    .remove(0);
    let source = Key::new("global".into(), wire::PinOwner::App).unwrap();
    let target = Key::new("global".into(), wire::PinOwner::Profile("ordinary".into())).unwrap();
    let signature = a::Signature::new("global".into(), "https://pin.test/".into(), None);
    let candidates = [a::Candidate {
        id: 1,
        row: LocalTabId::new("future-target".into()).unwrap(),
        source_row: image.row.clone(),
        source_revision: image.revision,
        source_identity: source.clone(),
        base: target,
        index: 0,
        signature: signature.clone(),
    }];
    let proposals = a::plan(
        &a::Context {
            operation: OperationId::from_bytes([193; 16]),
            generation: phi_core::ids::Generation::new(0).unwrap(),
            evidence_digest: [4; 32],
        },
        &candidates,
        &[],
        &[],
    )
    .unwrap();
    let mut component = c::plan(
        &proposals,
        &[c::Binding {
            candidate: 1,
            sources: vec![image.row.clone()],
        }],
        &[c::RowEvidence {
            row: image.row,
            revision: image.revision,
            identity: source,
            signature,
            partner: None,
            original: image.original,
            comparable: image.comparable,
        }],
        &[],
    )
    .unwrap()
    .remove(0);
    component
        .reasons
        .insert(c::Reason::Allocation(a::Reason::OccupiedIdentity));
    crate::pin_repairs::Record::new(
        store.token().store,
        OperationId::from_bytes([192; 16]),
        revision,
        component,
        vec![],
    )
    .unwrap()
}

#[test]
fn profile_pin_cascade_and_pending_repair_cannot_acquire_each_others_destination() {
    for deletion_first in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        profile_pins(&mut store);
        if deletion_first {
            reserve(&mut store);
            let _unknown = dispatch(&mut store);
        }
        let record = future_profile_repair(&mut store);
        drop(store);
        let mut db = f.connection();
        let mut tx = db.transaction().unwrap();
        let result = crate::pin_repairs::stage(&mut tx, &record);
        if deletion_first {
            assert!(matches!(
                result,
                Err(crate::pin_repairs::Error::StaleEvidence)
            ));
        } else {
            result.unwrap();
        }
        tx.commit().unwrap();
        drop(db);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if deletion_first {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .unwrap();
        } else {
            assert!(matches!(
                store.request_local_profile_deletion(store.token(), op(), &local(), 0),
                Err(Error::RecoveryRequired)
            ));
            assert!(
                store
                    .inspect_pin_repair(store.token(), record.case())
                    .unwrap()
                    .is_some()
            );
        }
    }
}

#[test]
fn mapped_deletion_reopens_reserved_history_and_atomically_publishes_one_tombstone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    reserve(&mut store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let a = dispatch(&mut store);
    let done = store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    assert_eq!(done.stage, Stage::Completed);
    assert_eq!(state(&store), (true, None, 0, None));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profiles WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profile_mappings WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"delete-pull", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 160);
    let sent = retained(&store, 160);
    assert_eq!(sent.artifact.record().entries.len(), 1);
    let snap = &sent.artifact.record().entries[0].snapshot;
    assert!(snap.deleted);
    assert_eq!(snap.key.identity, b"ordinary");
    assert!(snap.projection.is_none());
    assert_eq!(snap.base_server_version, 1);
    complete(&mut store, a, &results(&sent, 1, 2));
    assert_eq!(state(&store), (false, Some(0), 0, None));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn refused_mapped_deletion_restores_available_owner_without_changing_mapping_or_cursor() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let before = current(&store, Kind::Profile, "ordinary");
    reserve(&mut store);
    let a = dispatch(&mut store);
    let result = store
        .finish_profile_deletion_at(a, NativeResult::NotDeleted, 0, 100)
        .unwrap();
    assert_eq!(result.stage, Stage::Refused);
    assert_eq!(current(&store, Kind::Profile, "ordinary"), before);
    assert_eq!(state(&store).3, Some("Ordinary".into()));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT availability FROM profiles WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn three_tombstone_invalid_responses_keep_exact_association_and_do_not_enter_live_repair() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    let mut association = None;
    for index in 0..3 {
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"invalid-delete", false, &[]),
        )
        .unwrap();
        let a = issue(&mut store, &h, &private, 160 + index);
        let j = retained(&store, 160 + index);
        let s = &j.artifact.record().entries[0].snapshot;
        let pair = (s.base_server_id.clone(), s.base_server_version);
        if let Some(old) = &association {
            assert_eq!(old, &pair)
        } else {
            association = Some(pair)
        }
        assert_eq!(
            complete(&mut store, a, &results(&j, 4, 0)),
            publish::Progress::RetryLater
        );
        assert_eq!(state(&store).0, index < 2);
        assert_eq!(state(&store).2, i64::from(index + 1));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM live_rejections WHERE kind=6",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn newer_live_arrival_during_local_deletion_harvests_identity_without_recreating_the_native_profile()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"late-live",
            false,
            &[arrival(5, &profile("ordinary", "Later peer rename", 99))],
        ),
    )
    .unwrap();
    assert_eq!(state(&store), (true, None, 0, None));
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    let a = issue(&mut store, &h, &private, 160);
    let j = retained(&store, 160);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        5
    );
    complete(&mut store, a, &results(&j, 1, 6));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn never_published_profile_waits_for_full_replay_then_deletes_a_peers_later_first_publication() {
    for invalid in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        store
        .commit_lifecycle(|db| {
            db.execute(
                "DELETE FROM unreadable_arrivals WHERE inferred_kind=6 AND tag_hash=?",
                [EntityKey {
                    kind: Kind::Profile,
                    identity: b"ordinary".to_vec(),
                }
                .tag()
                .unwrap()],
            )?;
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
                [],
            )?;
            db.execute("UPDATE sync_state SET marker=NULL,replay_in_progress=1,full_replay_complete=0,replay_generation=replay_generation+1",[])?;
            db.execute("UPDATE kind_sync_state SET replay_required=1,replayed_for_empty=0",[])?;
            Ok(())
        })
        .unwrap();
        reserve(&mut store);
        let a = dispatch(&mut store);
        store
            .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
            .unwrap();
        assert_eq!(state(&store), (false, None, 0, None));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"absent-full", false, &[])).unwrap();
        assert_eq!(state(&store).1, Some(1000));
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"first-peer",
                false,
                &[arrival(1, &profile("ordinary", "Peer", 1))],
            ),
        )
        .unwrap();
        assert!(state(&store).0);
        let a = issue(&mut store, &h, &private, 160);
        let j = retained(&store, 160);
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        if invalid {
            complete(&mut store, a, &results(&j, 4, 0));
            assert_eq!(state(&store).2, 1);
            for index in 1..3 {
                let h = begin(&mut store, &private, &proof);
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"retry-beforepublish", false, &[]),
                )
                .unwrap();
                let a = issue(&mut store, &h, &private, 160 + index);
                let j = retained(&store, 160 + index);
                complete(&mut store, a, &results(&j, 4, 0));
            }
            assert!(!state(&store).0);
            assert_eq!(state(&store).2, 3);
        } else {
            complete(&mut store, a, &results(&j, 1, 2));
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn mapped_completion_faults_preserve_whole_mapping_profile_cursor_and_receipt_families() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        reserve(&mut store);
        let a = dispatch(&mut store);
        store.failure = Some(failure);
        assert!(
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        match store
            .issue_profile_deletion(store.token(), op(), 0)
            .unwrap()
        {
            Work::Done(r) => {
                assert_eq!(failure, Failure::Commit);
                assert_eq!(r.stage, Stage::Completed);
                assert_eq!(state(&store), (true, None, 0, None));
            }
            Work::Lookup(a) => {
                assert_ne!(failure, Failure::Commit);
                assert_eq!(state(&store).3, Some("Ordinary".into()));
                store
                    .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                    .unwrap();
            }
            _ => panic!("must never dispatch again"),
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn deleting_a_mapped_profile_does_not_consume_a_late_live_request_ack_as_a_new_local_baseline() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let sent_body = profile("ordinary", "Edited", 100);
    store.commit_lifecycle(|db|{db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[&sent_body])?;Ok(())}).unwrap();
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(
            a,
            InventoryResult::Observed(vec![
                NativeProfile {
                    id: LocalProfileId::new("Default".into()).unwrap(),
                    name: "Local".into(),
                    device_only: false,
                },
                NativeProfile {
                    id: local(),
                    name: "Work".into(),
                    device_only: false,
                },
            ]),
        )
        .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"sent-before-delete", false, &[]),
    )
    .unwrap();
    let late = issue(&mut store, &h, &private, 160);
    let sent = retained(&store, 160);
    assert!(!sent.artifact.record().entries[0].snapshot.deleted);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    complete(&mut store, late, &results(&sent, 1, 2));
    assert_eq!(state(&store), (true, None, 0, None));
    assert_eq!(current(&store, Kind::Profile, "ordinary").4, None);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"delete-after-late", false, &[]),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 161);
    let sent = retained(&store, 161);
    assert!(sent.artifact.record().entries[0].snapshot.deleted);
    assert_eq!(
        sent.artifact.record().entries[0]
            .snapshot
            .base_server_version,
        2
    );
    complete(&mut store, a, &results(&sent, 1, 3));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn a_missing_deletion_cursor_or_mutated_retained_mapping_is_not_silently_admitted() {
    for sql in [
        "DELETE FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
        "UPDATE lifecycle_journals SET evidence=substr(evidence,1,length(evidence)-1) WHERE kind=13",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        reserve(&mut store);
        let a = dispatch(&mut store);
        store
            .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
            .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn unknown_initial_publication_is_recovered_exactly_before_deleted_before_publish_can_be_decided() {
    unknown_initial_publication_schedule(false);
}
#[test]
fn profile_absence_unknown_initial_publication_keeps_exact_bytes_through_restart_and_late_ack() {
    unknown_initial_publication_schedule(true);
}
fn unknown_initial_publication_schedule(absent: bool) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "DELETE FROM unreadable_arrivals WHERE tag_hash=?",
                [EntityKey {
                    kind: Kind::Profile,
                    identity: b"ordinary".to_vec(),
                }
                .tag()
                .unwrap()],
            )?;
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let native = || {
        InventoryResult::Observed(vec![
            NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            },
            NativeProfile {
                id: local(),
                name: "Work".into(),
                device_only: false,
            },
        ])
    };
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store.finish_sync_inventory(a, native()).unwrap();
    finish(&mut store, &h, &private, &page(b"initial", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let p = loop {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([160; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::ObserveProfiles(a) => {
                store.finish_sync_profile_inventory(a, native()).unwrap()
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store.materialize_sync_spaces(store.token(), &h, 0).unwrap();
            }
            Preparation::Ready(p) => break p,
            other => panic!("initial request: {other:?}"),
        }
    };
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let exact = a.body().to_vec();
    assert_eq!(
        retained(&store, 160).artifact.record().entries[0]
            .snapshot
            .base_server_version,
        0
    );
    if absent {
        let Start::Review(a) = store
            .request_local_profile_deletion(store.token(), op(), &local(), 0)
            .unwrap()
        else {
            panic!()
        };
        store
            .finish_profile_deletion_review_at(
                a,
                Observation::Absent {
                    local: local(),
                    guid: "ordinary-guid".into(),
                    incarnation: [8; 32],
                },
                0,
                100,
            )
            .unwrap();
    } else {
        reserve(&mut store);
        let a = dispatch(&mut store);
        store
            .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
            .unwrap();
    }
    assert_eq!(state(&store), (false, None, 0, None));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unknown-replay", false, &[]),
    )
    .unwrap();
    assert_eq!(state(&store), (false, None, 0, None));
    let a = issue(&mut store, &h, &private, 161);
    assert_eq!(a.body(), exact);
    let j = retained(&store, 160);
    complete(&mut store, a, &results(&j, 1, 1));
    assert_eq!(state(&store), (true, None, 0, None));
    let a = issue(&mut store, &h, &private, 162);
    let j = retained(&store, 162);
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    complete(&mut store, a, &results(&j, 1, 2));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[path = "data_sync_profile_tombstone_tests.rs"]
mod tombstone_tests;
