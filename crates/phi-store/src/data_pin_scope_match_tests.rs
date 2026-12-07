//! Offline finite conversion followed by an actual encrypted account pull.
use super::*;
use crate::data::tests::{pairing_completion_tests, sync_tests};
use phi_core::{
    keys::{DevicePrivateKey, SymmetricKey},
    pin_identity::Key,
    sync::prepared::EntityKey,
};

fn offline_app_variant(complete_projection: bool) -> Fixture {
    offline_variant(complete_projection, false)
}

#[path = "data_pin_scope_pending_match_tests.rs"]
mod pending;

fn scope_variant_fixture(complete_projection: bool, split: bool) -> Fixture {
    scope_variant_fixture_in(complete_projection, split, "work")
}
/// `pin-a`/`peer-a` live in Space `pin_space` (`work` or `home`), the other
/// Pins in the other Space.
fn scope_variant_fixture_in(complete_projection: bool, split: bool, pin_space: &str) -> Fixture {
    let other_space = if pin_space == "work" { "home" } else { "work" };
    let f = if complete_projection {
        super::seeded::seeded_fixture(split)
    } else if split {
        split_variant_fixture(false)
    } else {
        variant_fixture()
    };
    let db = f.connection();
    db.execute("INSERT INTO spaces SELECT 'home',profile_id,'Home',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    db.execute(
        "UPDATE data_settings SET actual_pin_scope=2,desired_pin_scope=2",
        [],
    )
    .unwrap();
    db.execute("UPDATE tab_rows SET pin_owner_kind=2,profile_id='Default',space_ref_kind=1,space_id=CASE WHEN local_id IN('pin-a','peer-a') THEN ?1 ELSE ?2 END,pin_owner_id=CASE WHEN local_id IN('pin-a','peer-a') THEN ?1 ELSE ?2 END WHERE row_kind=3",[pin_space, other_space]).unwrap();
    db.execute("DELETE FROM profiles WHERE local_id='Other'", [])
        .unwrap();
    drop(db);
    f
}

fn offline_variant(complete_projection: bool, split: bool) -> Fixture {
    let f = scope_variant_fixture(complete_projection, split);
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 201);
        let apply = application(&choice, &result, 202);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
    }
    f
}

fn enroll(
    store: &mut Store<'_, '_>,
) -> (
    DevicePrivateKey,
    crate::data::registration::DeviceAuthorization,
) {
    enroll_with_key(store, 101)
}

fn enroll_with_key(
    store: &mut Store<'_, '_>,
    key: u8,
) -> (
    DevicePrivateKey,
    crate::data::registration::DeviceAuthorization,
) {
    let mut choices = crate::data::pairing_review::Choices::default();
    let spaces = store
        .db
        .prepare("SELECT local_id FROM spaces ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    for id in spaces {
        choices.spaces.insert(
            SpaceRef::Space(LocalSpaceId::new(id).unwrap()),
            phi_core::pairing::spaces::Assignment::AddAsNew,
        );
    }
    let private = pairing_completion_tests::prepared_with_key(
        store,
        choices,
        DevicePrivateKey::from_bytes(&[key; 32]).unwrap(),
    );
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let proof = sync_tests::fresh(store, &private);
    (private, proof)
}

fn incoming(store: &Store<'_, '_>, origin: &crate::data::pin_allocation::ScopeOrigin) -> Vec<u8> {
    let (title, url, partner): (String, String, Option<Vec<u8>>) = store
        .db
        .query_row(
            "SELECT t.title,t.url,p.pin_lineage FROM tab_rows t LEFT JOIN tab_rows p ON p.local_id=t.split_partner WHERE t.local_id=?",
            [origin.row.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    wire::PhiEntity {
        kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
            pin_uuid: origin.target.as_str().into(),
            owner: wire::PinOwner::App,
            title: Some(wire::SettingValue::string(title, 84)),
            url: Some(wire::SettingValue::string(url, 84)),
            split_partner_uuid: Some(wire::SettingValue::string(
                partner
                    .map(|p| String::from_utf8(p).unwrap())
                    .unwrap_or_default(),
                84,
            )),
            rank: Some(wire::SettingValue::string("W", 90)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: None,
            split_layout: None,
            unknown: vec![0x78, 61],
        })),
        unknown: vec![0x78, 62],
    }
    .encode()
}

fn entry(raw: &[u8], version: u64) -> Vec<u8> {
    let tag = EntityKey::from_payload(raw).unwrap().tag().unwrap();
    let encrypted =
        phi_core::keys::seal_symmetric(raw, &SymmetricKey::from_bytes(&[34; 32]).unwrap()).unwrap();
    sync_tests::entity(&tag, version, false, &encrypted)
}

fn count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=32",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn claim(store: &Store<'_, '_>, key: &Key) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}

#[test]
fn derived_scope_arrival_matches_existing_row_and_retains_its_source_assets() {
    let f = offline_app_variant(true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let before = images(&store);
    let (private, proof) = enroll(&mut store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"before-match", false, &[]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let raw = incoming(&store, &origin);
    let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
    let entry = entry(&raw, 1);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"after-match", false, &[entry]),
    )
    .unwrap();
    let claim: Option<String> = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten();
    assert_eq!(
        claim.as_deref(),
        Some(origin.row.as_str()),
        "a validated positive-ordinal same-signature arrival must retain the local row ID"
    );
    assert!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .is_empty()
    );
    let after = images(&store);
    for source in ["pin-a", "other-pin"] {
        assert_eq!(after[source].original, before[source].original);
    }
    let assets = |id: &str| {
        store.db.prepare("SELECT pane,format,bytes,width,height FROM tab_assets WHERE tab_id=? ORDER BY pane").unwrap().query_map([id],|r|(0..5).map(|i|r.get::<_,rusqlite::types::Value>(i)).collect::<Result<Vec<_>,_>>()).unwrap().map(Result::unwrap).collect::<Vec<_>>()
    };
    assert!(!assets(origin.row.as_str()).is_empty());
    assert_eq!(assets(origin.row.as_str()), assets(origin.source.as_str()));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=32",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn derived_scope_match_first_page_and_repeated_pull_keep_one_receipt_and_claim() {
    let f = offline_app_variant(true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let raw = incoming(&store, &origin);
    let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
    let (private, proof) = enroll(&mut store);
    for version in [1, 1, 2] {
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"matched", false, &[entry(&raw, version)]),
        )
        .unwrap();
        assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
        assert_eq!(count(&store), 1);
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = sync_tests::fresh(&mut store, &private);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"replayed", false, &[entry(&raw, 2)]),
    )
    .unwrap();
    assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
    assert_eq!(count(&store), 1);
}

#[test]
fn incomplete_local_projection_cannot_be_automatically_claimed() {
    let f = offline_app_variant(false);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let before = images(&store);
    let raw = incoming(&store, &origin);
    let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
    let (private, proof) = enroll(&mut store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"held", false, &[entry(&raw, 1)]),
    )
    .unwrap();
    assert_eq!(claim(&store, &key), None);
    assert_eq!(count(&store), 0);
    assert_eq!(images(&store), before);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn every_derived_match_page_boundary_recovers_old_state_or_complete_receipt() {
    let mut pin_writes = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
        Failure::SyncPinMatch(0),
    ]
    .into_iter()
    .chain((0..40).map(Failure::SyncPin))
    {
        let f = offline_app_variant(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let origin = crate::data::pin_allocation::scope_origins(&store.db)
            .unwrap()
            .remove(0);
        let raw = incoming(&store, &origin);
        let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
        let (private, proof) = enroll(&mut store);
        let h = sync_tests::begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"match-atomic", false, &[entry(&raw, 1)]),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        if !exhausted {
            assert_eq!(
                result,
                Err(if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                }),
                "{failure:?}"
            );
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
            assert_eq!(count(&store), 1);
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"match-atomic".to_vec())
            );
        } else {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
            assert_eq!(claim(&store, &key), None);
            assert_eq!(count(&store), 0);
        }
        let proof = sync_tests::fresh(&mut store, &private);
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"match-retry", false, &[entry(&raw, 1)]),
        )
        .unwrap();
        assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
        assert_eq!(count(&store), 1);
        if exhausted {
            break;
        }
        if matches!(failure, Failure::SyncPin(_)) {
            pin_writes += 1;
        }
    }
    assert!((3..40).contains(&pin_writes), "{pin_writes}");
}

#[test]
fn derived_split_component_matches_together_or_across_pages_without_losing_links() {
    for separate in [false, true] {
        let f = offline_variant(true, true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let origins = crate::data::pin_allocation::scope_origins(&store.db).unwrap();
        assert_eq!(origins.len(), 2);
        let raw: Vec<_> = origins.iter().map(|o| incoming(&store, o)).collect();
        let before = images(&store);
        let (private, proof) = enroll(&mut store);
        for group in if separate {
            vec![vec![0], vec![1]]
        } else {
            vec![vec![0, 1]]
        } {
            let h = sync_tests::begin(&mut store, &private, &proof);
            let entries: Vec<_> = group.iter().map(|i| entry(&raw[*i], 1)).collect();
            sync_tests::finish(
                &mut store,
                &h,
                &private,
                &sync_tests::page(b"split-match", false, &entries),
            )
            .unwrap();
            for i in group {
                let key = Key::new(origins[i].target.as_str().into(), wire::PinOwner::App).unwrap();
                assert_eq!(
                    claim(&store, &key).as_deref(),
                    Some(origins[i].row.as_str())
                );
            }
            store
                .end_sync_round(store.token(), &h, store.sync_session.observed_time())
                .unwrap();
        }
        assert_eq!(count(&store), if separate { 2 } else { 1 });
        let pair: (String,String) = store.db.query_row("SELECT a.split_partner,b.split_partner FROM tab_rows a,tab_rows b WHERE a.local_id=? AND b.local_id=?",params![origins[0].row.as_str(),origins[1].row.as_str()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(
            pair,
            (
                origins[1].row.as_str().into(),
                origins[0].row.as_str().into()
            )
        );
        for id in ["pin-a", "peer-a", "other-pin", "peer-b"] {
            assert_eq!(images(&store)[id], before[id]);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn ordinary_identity_or_different_signature_stays_an_explicit_repair() {
    for ordinary in [false, true] {
        let f = offline_app_variant(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let origin = crate::data::pin_allocation::scope_origins(&store.db)
            .unwrap()
            .remove(0);
        let mut raw = wire::PhiEntity::decode(&incoming(&store, &origin)).unwrap();
        let Some(wire::EntityKind::PinTab(pin)) = &mut raw.kind else {
            panic!()
        };
        if ordinary {
            let (lineage,title,url):(Vec<u8>,String,String)=store.db.query_row("SELECT pin_lineage,title,url FROM tab_rows WHERE pin_owner_kind=0 AND local_id<>?",[origin.row.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            pin.pin_uuid = String::from_utf8(lineage).unwrap();
            pin.title = Some(wire::SettingValue::string(title, 84));
            pin.url = Some(wire::SettingValue::string(url, 84));
        } else {
            pin.title = Some(wire::SettingValue::string("conflicting title", 84));
        }
        let key = Key::from_entity(pin).unwrap();
        let (private, proof) = enroll(&mut store);
        let before = images(&store);
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"repair", false, &[entry(&raw.encode(), 1)]),
        )
        .unwrap();
        assert_eq!(claim(&store, &key), None);
        assert_eq!(count(&store), 0);
        assert_eq!(images(&store), before);
        assert_eq!(
            crate::pin_repairs::pending_in_view(&store.db)
                .unwrap()
                .len(),
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rehashed_match_history_corruption_is_rejected_without_changing_the_database() {
    use sha2::{Digest, Sha256};
    for corrupt in 0..8 {
        let f = offline_app_variant(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let origin = crate::data::pin_allocation::scope_origins(&store.db)
            .unwrap()
            .remove(0);
        let raw = incoming(&store, &origin);
        let (private, proof) = enroll(&mut store);
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"match", false, &[entry(&raw, 1)]),
        )
        .unwrap();
        let raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=32",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut completion = crate::pin_matches::Completion::decode(&raw).unwrap();
        match corrupt {
            0 => completion.record.origins[0].digest[0] ^= 1,
            1 => completion.birthday = "another account".into(),
            2 => completion.epoch += 1,
            3 => completion.wall += 1,
            4 => completion.record.origins[0].completion = OperationId::from_bytes([0; 16]),
            5 => {
                completion.rows[0] = completion.record.plan.component().sources[0]
                    .original
                    .clone()
            }
            6 => {
                store
                    .db
                    .execute(
                        "DELETE FROM command_receipts WHERE operation_uuid=?",
                        [origin.completion.as_bytes().as_slice()],
                    )
                    .unwrap();
            }
            7 => {
                // Preserve framing, valid data encoding and the new checksum,
                // but change the after-image's retained primary asset bytes.
                let mut marker = 4u32.to_be_bytes().to_vec();
                marker.push(4);
                let image = crate::pin_evidence::decode_original(&completion.rows[0]).unwrap();
                let asset = image.assets().first().unwrap();
                let rusqlite::types::ValueRef::Blob(bytes) =
                    asset.iter().find(|c| c.id() == 4).unwrap().value()
                else {
                    panic!()
                };
                marker.extend((bytes.len() as u64).to_be_bytes());
                marker.extend(bytes);
                let offset = completion.rows[0]
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .unwrap()
                    + marker.len()
                    - 1;
                completion.rows[0][offset] ^= 1;
            }
            _ => unreachable!(),
        }
        let raw = completion.encode();
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=32",
                params![raw, digest.as_slice()],
            )
            .unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&store.db).is_err(), "{corrupt}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corrupt}");
        assert_eq!(f.scan().digest(), before.digest(), "{corrupt}");
    }
}

#[test]
fn derived_match_history_remains_immutable_after_later_local_content_edits() {
    let f = offline_app_variant(true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let raw = incoming(&store, &origin);
    let (private, proof) = enroll(&mut store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"match", false, &[entry(&raw, 1)]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let evidence: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=32",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([204; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: origin.row,
            owner: Owner::App,
            scope_generation: origin.generation,
            title: Some("a later local edit".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=32",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        evidence
    );
}

#[test]
fn derived_match_process_exit_child() {
    let Ok(dir) = std::env::var("PHI_MATCH_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_MATCH_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = sync_tests::fresh(&mut store, &private);
    let h = sync_tests::begin(&mut store, &private, &proof);
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let raw = incoming(&store, &origin);
    let page = sync_tests::page(b"process-match", false, &[entry(&raw, 1)]);
    let attempt = store.issue_sync_pull(store.token(), &h).unwrap();
    let before = verification::scan(&path, &snapshot::Control::default(), |_| {}).unwrap();
    fs::write(dir.join("before-match.digest"), before.digest()).unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    let now = store.sync_session.observed_time();
    store
        .finish_sync_pull(
            attempt,
            crate::data::sync::HttpResponse {
                headers: &[],
                received: crate::data::sync::ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: now,
                },
                status: 200,
                body: &page,
            },
            &private,
        )
        .unwrap();
    std::process::exit(72);
}

#[test]
fn process_exit_recovers_matched_rows_marker_and_completion_as_one_commit() {
    for phase in ["uncommitted", "committed"] {
        let f = offline_app_variant(true);
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            enroll(&mut store);
        }
        let child=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::pins::scope::conversion::variants::page_matches::derived_match_process_exit_child","--nocapture"]).env("PHI_MATCH_CRASH_DIR",&f.dir).env("PHI_MATCH_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "uncommitted" { 71 } else { 72 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("before-match.digest")).unwrap()
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store), i64::from(phase == "committed"));
        let origin = crate::data::pin_allocation::scope_origins(&store.db)
            .unwrap()
            .remove(0);
        let raw = incoming(&store, &origin);
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let proof = sync_tests::fresh(&mut store, &private);
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"after-process", false, &[entry(&raw, 1)]),
        )
        .unwrap();
        let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
        assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
        assert_eq!(count(&store), 1);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn unmapped_inactive_profile_backup_does_not_block_a_proven_app_match() {
    let f = seeded::seeded_fixture(false);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::App, 201);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &result, 202), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let raw = incoming(&store, &origin);
    // The old local Profile is absent from the native inventory. Its inactive
    // backups remain available as evidence, without a fabricated account mapping.
    store
        .db
        .execute(
            "UPDATE profiles SET availability=1 WHERE local_id='Other'",
            [],
        )
        .unwrap();
    let (private, proof) = enroll(&mut store);
    assert!(
        store
            .db
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id='Other')",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let before = images(&store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"unmapped-backup", false, &[entry(&raw, 1)]),
    )
    .unwrap();
    let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
    assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
    assert_eq!(count(&store), 1);
    assert!(
        crate::pin_repairs::pending_in_view(&store.db)
            .unwrap()
            .is_empty()
    );
    for id in ["pin-a", "other-pin"] {
        assert_eq!(images(&store)[id], before[id]);
    }
    assert!(
        store
            .db
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id='Other')",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn two_independent_offline_replicas_match_one_derived_identity_and_keep_their_own_assets() {
    let mut projections = Vec::new();
    let mut generated = Vec::new();
    let mut remote = None;
    for replica in [121u8, 122] {
        let f = seeded::with_seeds(variant_fixture_in(fixture_in(
            Fixture::new_replica("account", [replica; 16]),
            1,
        )));
        f.connection()
            .execute(
                "UPDATE tab_assets SET bytes=? WHERE tab_id='other-pin'",
                [vec![replica, 3, 4]],
            )
            .unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 201);
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&choice, &result, 202), date())
                .unwrap(),
            Outcome::Changed(_)
        ));
        let origin = crate::data::pin_allocation::scope_origins(&store.db)
            .unwrap()
            .remove(0);
        let candidate = incoming(&store, &origin);
        if let Some(previous) = &remote {
            assert_eq!(previous, &candidate);
        } else {
            remote = Some(candidate);
        }
        generated.push(origin.row.clone());
        store
            .db
            .execute(
                "UPDATE profiles SET availability=1 WHERE local_id='Other'",
                [],
            )
            .unwrap();
        let (private, proof) = enroll_with_key(&mut store, replica);
        let before = images(&store);
        let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
        for version in if replica == 121 {
            vec![1, 2]
        } else {
            vec![1, 1, 2]
        } {
            let h = sync_tests::begin(&mut store, &private, &proof);
            sync_tests::finish(
                &mut store,
                &h,
                &private,
                &sync_tests::page(
                    b"replica-match",
                    false,
                    &[entry(remote.as_ref().unwrap(), version)],
                ),
            )
            .unwrap();
            assert_eq!(claim(&store, &key).as_deref(), Some(origin.row.as_str()));
            assert_eq!(count(&store), 1);
            store
                .end_sync_round(store.token(), &h, store.sync_session.observed_time())
                .unwrap();
        }
        projections.push(
            store
                .db
                .query_row(
                    "SELECT reconciled_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                    [key.encode()],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .unwrap(),
        );
        let asset: Vec<u8> = store
            .db
            .query_row(
                "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=1",
                [origin.row.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(asset, vec![replica, 3, 4]);
        for id in ["pin-a", "other-pin"] {
            assert_eq!(images(&store)[id], before[id]);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
    assert_ne!(generated[0], generated[1]);
    assert_eq!(projections[0], projections[1]);
}

#[test]
fn inactive_mapped_wire_alias_still_prevents_automatic_matching() {
    let f = seeded::seeded_fixture(false);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, result) = choose(&mut store, Scope::App, 201);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &result, 202), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    let origin = crate::data::pin_allocation::scope_origins(&store.db)
        .unwrap()
        .remove(0);
    let raw = incoming(&store, &origin);
    store
        .db
        .execute(
            "UPDATE profiles SET availability=1 WHERE local_id='Other'",
            [],
        )
        .unwrap();
    let (private, proof) = enroll(&mut store);
    // Synthetic later mapping: the inactive Profile's exact wire owner aliases
    // App in the legacy client tag. It remains occupied despite inactivity.
    store
        .db
        .execute(
            "INSERT INTO profile_mappings VALUES('Other',CAST('app' AS BLOB),0,0)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE profiles SET sync_uuid=CAST('app' AS BLOB) WHERE local_id='Other'",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_lineage=?,pin_projection_seed=NULL WHERE local_id='other-pin'",
            [origin.target.as_str().as_bytes()],
        )
        .unwrap();
    validate_local_subset(&store.db).unwrap();
    let before = images(&store);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"occupied-backup", false, &[entry(&raw, 1)]),
    )
    .unwrap();
    let key = Key::new(origin.target.as_str().into(), wire::PinOwner::App).unwrap();
    assert_eq!(claim(&store, &key), None);
    assert_eq!(count(&store), 0);
    assert_eq!(images(&store), before);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
