//! Historical choices constrain first publication outside scope conversion too.
use super::*;
use crate::data::{
    registration::DeviceAuthorization,
    sync::{
        self, journal,
        publish::{self, Preparation},
    },
};
use phi_core::{ids::BatchId, keys::DevicePrivateKey};
use phi_core::{pin_identity::Key, projection::Kind, sync::prepared::EntityKey};

fn native() -> crate::data::pairing_review::InventoryResult {
    crate::data::pairing_review::InventoryResult::Observed(
        ["Default", "Other"]
            .into_iter()
            .map(|id| crate::data::pairing_review::NativeProfile {
                id: LocalProfileId::new(id.into()).unwrap(),
                name: id.into(),
                device_only: false,
            })
            .collect(),
    )
}

fn acknowledge(
    store: &mut Store<'_, '_>,
    prepared: publish::Prepared,
    private: &DevicePrivateKey,
) -> journal::Journal {
    use crate::data::tests::sync_tests::{bytes, int};
    let attempt = store
        .issue_sync_commit(store.token(), prepared, private)
        .unwrap();
    let batch: Vec<u8> = store
        .db
        .query_row(
            "SELECT batch_uuid FROM prepared_batches WHERE status=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
        .unwrap()
        .unwrap();
    let entries: Vec<u8> = j
        .artifact
        .record()
        .entries
        .iter()
        .flat_map(|e| {
            let id = e
                .snapshot
                .base_server_id
                .clone()
                .unwrap_or_else(|| format!("server-{}", e.snapshot.key.tag().unwrap()));
            [
                vec![11],
                int(2, 1),
                bytes(3, id.as_bytes()),
                int(6, e.snapshot.base_server_version as u64 + 1),
                vec![12],
            ]
            .concat()
        })
        .collect();
    store
        .finish_sync_commit(
            attempt,
            sync::HttpResponse {
                headers: &[],
                received: sync::ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: store.sync_session.observed_time(),
                },
                status: 200,
                body: &[bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat(),
            },
        )
        .unwrap();
    j
}

fn fresh_round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    use crate::data::tests::sync_tests::{finish, page};
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(
            store.token(),
            OperationId::from_bytes([21; 16]),
            proof,
            private,
            now,
        )
        .unwrap();
    let handle = inventory.handle().clone();
    store
        .finish_sync_inventory(
            inventory,
            crate::data::pairing_review::InventoryResult::Observed(
                ["Default", "Other"]
                    .into_iter()
                    .map(|id| crate::data::pairing_review::NativeProfile {
                        id: LocalProfileId::new(id.into()).unwrap(),
                        name: id.into(),
                        device_only: false,
                    })
                    .collect(),
            ),
        )
        .unwrap();
    finish(
        store,
        &handle,
        private,
        &page(b"scope-choice-publication", false, &[]),
    )
    .unwrap();
    handle
}

fn settle_metadata(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let handle = fresh_round(store, private, proof);
    for operation in 150..180 {
        let pending:bool = store.db.query_row("SELECT EXISTS(SELECT 1 FROM setting_values WHERE key='PhiPinnedTabScope' AND pending_intent IS NOT NULL)", [], |r|r.get(0)).unwrap();
        if !pending {
            return fresh_round(store, private, proof);
        }
        match store
            .prepare_sync_next(
                store.token(),
                &handle,
                OperationId::from_bytes([operation; 16]),
                private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => {
                let j = acknowledge(store, p, private);
                assert!(
                    j.artifact
                        .record()
                        .entries
                        .iter()
                        .all(|e| e.snapshot.key.kind != Kind::Pin)
                );
            }
            Preparation::ObserveProfiles(a) => {
                store.finish_sync_profile_inventory(a, native()).unwrap();
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store
                    .materialize_sync_spaces(store.token(), &handle, 0)
                    .unwrap();
            }
            other => panic!("metadata settlement: {other:?}"),
        }
    }
    panic!("scope setting did not settle")
}

fn completed(
    store: &mut Store<'_, '_>,
) -> (
    LocalTabId,
    EntityKey,
    Request,
    DevicePrivateKey,
    sync::Handle,
) {
    let apply = complete_choice(store, true);
    let inspection = capture(store);
    let selected = inspection.decision.unwrap().plan.created()[0].clone();
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let (private, proof) = pair_profiles(store, "account-default");
    let handle = settle_metadata(store, &private, &proof);
    let key = Key::new(
        phi_core::pin_identity::local_lineage_key(selected.identity.lineage.as_str()),
        wire::PinOwner::App,
    )
    .unwrap();
    (
        selected.row,
        EntityKey {
            kind: Kind::Pin,
            identity: key.encode(),
        },
        apply,
        private,
        handle,
    )
}

#[test]
fn completed_scope_choice_allows_only_its_own_first_publication_and_ack() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (row, entity, apply, private, handle) = completed(&mut store);
    let snapshot = crate::data::pins::publication::snapshot(&store.db, &entity)
        .unwrap()
        .expect("completed choice's own row");
    assert_eq!(snapshot.local_claim.as_deref(), Some(row.as_str()));
    let mut found = false;
    for operation in 180..200 {
        match store
            .prepare_sync_next(
                store.token(),
                &handle,
                OperationId::from_bytes([operation; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::Ready(p) => {
                let journal = acknowledge(&mut store, p, &private);
                if journal.artifact.record().entries.iter().any(|e| {
                    e.snapshot.key == entity
                        && e.snapshot.local_claim.as_deref() == Some(row.as_str())
                }) {
                    found = true;
                    break;
                }
            }
            Preparation::ObserveProfiles(a) => {
                store.finish_sync_profile_inventory(a, native()).unwrap();
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {
                store
                    .materialize_sync_spaces(store.token(), &handle, 0)
                    .unwrap();
            }
            other => panic!("first pin request: {other:?}"),
        }
    }
    assert!(found, "first pin publication did not settle");
    let receipt = store.receipt(store.token(), apply.operation).unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), apply.operation).unwrap(),
        receipt
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [&entity.identity],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        row.as_str()
    );
}

fn cancel_pending(store: &mut Store<'_, '_>) {
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([207; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn scope_choice_publication_requires_original_decision_and_completion_proofs() {
    for mutation in 0..3 {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, entity, apply, _, _) = completed(&mut store);
        assert!(
            crate::data::pins::publication::snapshot(&store.db, &entity)
                .unwrap()
                .is_some()
        );
        if mutation == 0 {
            assert_eq!(store.db.execute("DELETE FROM lifecycle_journals WHERE kind=36 AND target_identity IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=35 AND stage=2)", []).unwrap(), 1);
        } else if mutation == 2 {
            store
                .db
                .execute(
                    "DELETE FROM command_receipts WHERE operation_uuid=?",
                    [apply.operation.as_bytes().as_slice()],
                )
                .unwrap();
        } else {
            store
                .db
                .execute("DELETE FROM lifecycle_journals WHERE kind=31", [])
                .unwrap();
        }
        let before = f.scan();
        assert!(
            crate::data::pins::publication::snapshot(&store.db, &entity).is_err(),
            "{mutation}"
        );
        assert_eq!(f.scan(), before);
    }
}

fn create_pin(store: &mut Store<'_, '_>, profile: &str, operation: u8) -> LocalTabId {
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: Owner::Profile(LocalProfileId::new(profile.into()).unwrap()),
            scope_generation: generation,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "fresh".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://fresh.test/".into(),
                ),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!("created pin")
    };
    ids[0].clone()
}

#[test]
fn cancelled_scope_choice_blocks_a_transfer_before_creating_its_reserved_target() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_, _, old_case, _) = cancelled(&mut store);
    cancel_pending(&mut store);
    pair_profiles(&mut store, "app");
    store.db.execute("UPDATE tab_rows SET pin_lineage=CAST('00000000-0000-0000-0000-000000000000' AS BLOB) WHERE local_id='pin-a'", []).unwrap();
    let id = create_pin(&mut store, "Other", 208);
    let chosen = store
        .inspect_pin_scope_repair(store.token(), old_case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap()
        .plan
        .created()[0]
        .clone();
    // Synthetic lineage only. Its current Other owner does not collide, while
    // the real transfer's target aliases the cancelled App allocation.
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
            params![chosen.identity.lineage.as_str().as_bytes(), id.as_str()],
        )
        .unwrap();
    let before = images(&store);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([209; 16]),
        expected_revision: None,
        command: Command::TransferPin(phi_core::pins::TransferRequest {
            scope_generation: store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .generation,
            transfer: phi_core::pins::Transfer {
                id,
                source: Owner::Profile(LocalProfileId::new("Other".into()).unwrap()),
                target: Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
                partner_hint: None,
                index: 0,
                index_includes_source: false,
            },
        }),
    };
    let result = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(
        matches!(
            result,
            Outcome::Rejected {
                reason: Rejection::InvalidState,
                ..
            }
        ),
        "{result:?}"
    );
    assert_eq!(images(&store), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn cancelled_scope_choice_blocks_an_unrelated_first_publication_alias() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_, _, old_case, _) = cancelled(&mut store);
    cancel_pending(&mut store);
    pair_profiles(&mut store, "app");
    store.db.execute("UPDATE tab_rows SET pin_lineage=CAST('00000000-0000-0000-0000-000000000000' AS BLOB) WHERE local_id='pin-a'", []).unwrap();
    let id = create_pin(&mut store, "Default", 208);
    let fresh_lineage: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let fresh = Key::new(
        phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&fresh_lineage).unwrap()),
        wire::PinOwner::Profile("app".into()),
    )
    .unwrap();
    assert!(
        crate::data::pins::publication::snapshot(
            &store.db,
            &EntityKey {
                kind: Kind::Pin,
                identity: fresh.encode()
            }
        )
        .unwrap()
        .is_some(),
        "control pin is eligible for first publication"
    );
    let decision = store
        .inspect_pin_scope_repair(store.token(), old_case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    let key = Key::new(
        phi_core::pin_identity::local_lineage_key(
            decision.plan.created()[0].identity.lineage.as_str(),
        ),
        wire::PinOwner::Profile("app".into()),
    )
    .unwrap();
    // Synthetic identity collision after an actual core create; no other
    // publication prerequisite is changed.
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id=?",
            params![
                decision.plan.created()[0]
                    .identity
                    .lineage
                    .as_str()
                    .as_bytes(),
                id.as_str()
            ],
        )
        .unwrap();
    let entity = EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    };
    let before = f.scan();
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_some()
    );
    assert!(
        crate::data::pins::publication::snapshot(&store.db, &entity)
            .unwrap()
            .is_none(),
        "cancelled App choice must reserve its Profile(\"app\") wire alias"
    );
    assert_eq!(f.scan(), before);
}
