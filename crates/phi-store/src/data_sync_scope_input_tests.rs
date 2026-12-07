//! Page-owned original input for a populated pending scope conversion.
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};
#[path = "data_sync_scope_coupled_repair_tests.rs"]
mod coupled_repair;
pub(super) fn pin_snapshot(store: &Store<'_, '_>) -> Vec<crate::pin_evidence::Image> {
    let ids = store
        .db
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| phi_core::ids::LocalTabId::new(r.unwrap()).unwrap())
        .collect::<Vec<_>>();
    crate::pin_evidence::capture_in_view(
        &store.db,
        store.token.store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        &ids,
    )
    .unwrap()
}
fn held_pin(stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(wire::PinTabEntity {
            pin_uuid: "retained-scope-input".into(),
            owner: wire::PinOwner::App,
            title: Some(SettingValue::string(format!("Peer input {stamp}"), stamp)),
            url: Some(SettingValue::string("https://scope.test/retained", stamp)),
            rank: Some(SettingValue::string("V", stamp)),
            split_partner_uuid: Some(SettingValue::string("", stamp)),
            unknown: vec![0xa0, 6, 1],
            ..Default::default()
        })),
        unknown: vec![0xa8, 6, 2],
    }
    .encode()
}
pub(super) fn proofs(store: &Store<'_, '_>) -> Vec<Vec<u8>> {
    store
        .db
        .prepare("SELECT evidence FROM lifecycle_journals WHERE kind=34 ORDER BY operation_uuid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
#[test]
fn populated_scope_page_retains_original_pin_proof_once_without_releasing_input_or_actual_scope() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store
        .commit_lifecycle(|db| fixture_pin_scope(db, 1))
        .unwrap();
    let source = create_source_pin(&mut store, Scope::Profile);
    let original = pin_image(&store, &source);
    let h = begin(&mut store, &private, &proof);
    let pin = held_pin(40);
    let setting = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"populated-input",
            false,
            &[incoming(1, &setting), metadata_tests::arrival(1, &pin)],
        ),
    )
    .unwrap();
    let saved = proofs(&store);
    assert_eq!(saved.len(), 1);
    assert!(saved[0].windows(pin.len()).any(|v| v == pin));
    assert_eq!(pin_image(&store, &source), original);
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .actual,
        Scope::Profile
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE inferred_kind=4",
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
                "SELECT count(*) FROM entity_cursors WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .is_some()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"populated-input-replay", false, &[]),
    )
    .unwrap();
    assert_eq!(proofs(&store), saved);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"populated-input-newer",
            false,
            &[metadata_tests::arrival(2, &held_pin(41))],
        ),
    )
    .unwrap();
    let next = proofs(&store);
    assert_eq!(next.len(), 2);
    assert!(next.contains(&saved[0]));
    assert_eq!(pin_image(&store, &source), original);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn scope_input_capture_requires_pending_populated_scope_and_supported_payload() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| fixture_pin_scope(db, 1))
            .unwrap();
        if mode != 0 {
            create_source_pin(&mut store, Scope::Profile);
        }
        let mut pin = held_pin(40);
        if mode == 2 {
            let mut decoded = PhiEntity::decode(&pin).unwrap();
            let Some(EntityKind::PinTab(p)) = &mut decoded.kind else {
                panic!()
            };
            p.title = Some(SettingValue {
                value: Some(Scalar::Bool(true)),
                updated_at_ms: 40,
                ..Default::default()
            });
            pin = decoded.encode();
        }
        let mut entries = vec![metadata_tests::arrival(1, &pin)];
        if mode != 1 {
            entries.push(incoming(
                1,
                &payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]),
            ));
        }
        if mode == 3 {
            let mut changed = PhiEntity::decode(&pin).unwrap();
            let Some(EntityKind::PinTab(p)) = &mut changed.kind else {
                panic!()
            };
            p.title = Some(SettingValue::string("contradictory", 40));
            entries.push(metadata_tests::arrival(1, &changed.encode()));
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"input-capture-admission", false, &entries),
        )
        .unwrap();
        assert!(proofs(&store).is_empty());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

fn populated(store: &mut Store<'_, '_>) -> (DevicePrivateKey, DeviceAuthorization) {
    let result = paired(store);
    store
        .commit_lifecycle(|db| fixture_pin_scope(db, 1))
        .unwrap();
    create_source_pin(store, Scope::Profile);
    result
}
fn input_page() -> Vec<u8> {
    page(
        b"captured-scope-input",
        false,
        &[
            incoming(
                1,
                &payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]),
            ),
            metadata_tests::arrival(1, &held_pin(40)),
        ],
    )
}
#[test]
fn scope_input_capture_and_settings_marker_roll_back_or_recover_one_commit() {
    for failure in [
        Failure::SyncScopeInput(0),
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = populated(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let body = input_page();
        store.failure = Some(failure);
        assert!(finish(&mut store, &h, &private, &body).is_err());
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            proofs(&store).len(),
            usize::from(failure == Failure::Commit)
        );
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &body).unwrap();
        assert_eq!(proofs(&store).len(), 1);
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            Scope::Profile
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn scope_input_upgrade_retry_and_cleanup_keep_original_evidence_without_current_account_authority()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = populated(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &input_page()).unwrap();
    let original = proofs(&store);
    store.commit_lifecycle(|db| {
        db.execute("DELETE FROM lifecycle_journals WHERE kind=34",[])?;
        db.execute("UPDATE unreadable_arrivals SET build_discriminator='phi-sync-landing-v12' WHERE inferred_kind=4",[])?;
        Ok(())
    }).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"upgraded-input-retry", false, &[]),
    )
    .unwrap();
    let saved = proofs(&store);
    assert_eq!(saved.len(), 1);
    assert_ne!(saved, original); // New capture bounds, unchanged original payload.
    let pin = held_pin(40);
    assert!(saved[0].windows(pin.len()).any(|v| v == pin));
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(proofs(&store), saved);
}
#[test]
fn scope_input_bad_columns_and_rehashed_future_capture_refuse_mount_without_repairing_history() {
    for corruption in 0..7 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = populated(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &input_page()).unwrap();
        match corruption {
            0=>store.db.execute("UPDATE lifecycle_journals SET format_version=2 WHERE kind=34",[]).unwrap(),
            1=>store.db.execute("UPDATE lifecycle_journals SET target_identity=x'00' WHERE kind=34",[]).unwrap(),
            2=>store.db.execute("UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=34",[]).unwrap(),
            3=>store.db.execute("UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=34",[]).unwrap(),
            4=>store.db.execute("UPDATE lifecycle_journals SET request_id='invented' WHERE kind=34",[]).unwrap(),
            5=>{
                let mut raw=proofs(&store).remove(0);
                let birthday_len_at=b"phi-pin-scope-input-v1\0".len()+16;
                let length=u64::from_be_bytes(raw[birthday_len_at..birthday_len_at+8].try_into().unwrap()) as usize;
                let sequence_at=birthday_len_at+8+length+16;
                raw[sequence_at..sequence_at+8].copy_from_slice(&i64::MAX.to_be_bytes());
                let digest:[u8;32]=Sha256::digest(&raw).into();
                store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=34",params![raw,digest.as_slice()]).unwrap()
            }
            _ => {
                let mut raw = proofs(&store).remove(0);
                let at = raw.windows(b"retained-scope-input".len()).rposition(|v| v == b"retained-scope-input").unwrap();
                raw[at + b"retained-scope-input".len() - 1] = b'u';
                let store_at = b"phi-pin-scope-input-v1\0".len();
                let field = |at: usize| {
                    let length = u64::from_be_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
                    (at + 8, at + 8 + length)
                };
                let birthday = field(store_at + 16);
                let envelope = field(birthday.1 + 24);
                let plaintext = field(envelope.1);
                let mut hash = Sha256::new();
                hash.update(b"phi-pin-scope-input-id-v1\0");
                hash.update(&raw[store_at..store_at + 16]);
                hash.update(&raw[birthday.1..birthday.1 + 8]);
                for (start, end) in [birthday, envelope, plaintext] {
                    hash.update(((end - start) as u64).to_be_bytes());
                    hash.update(&raw[start..end]);
                }
                let id: [u8; 32] = hash.finalize().into();
                let envelope_digest: [u8; 32] = Sha256::digest(&raw[envelope.0..envelope.1]).into();
                let digest: [u8; 32] = Sha256::digest(&raw).into();
                store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,target_identity=?,evidence=?,decision_digest=? WHERE kind=34", params![&id[..16], envelope_digest.as_slice(), raw, digest.as_slice()]).unwrap()
            }
        };
        let before = f.scan();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "corruption {corruption}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn scope_input_proofs_bound_each_page_without_losing_unrecorded_raw_input() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = populated(&mut store);
    let mut entries = vec![incoming(
        1,
        &payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]),
    )];
    for n in 0..3 {
        let mut raw = PhiEntity::decode(&held_pin(40)).unwrap();
        let Some(EntityKind::PinTab(pin)) = &mut raw.kind else {
            panic!()
        };
        pin.pin_uuid = format!("bounded-scope-input-{n}");
        pin.title = Some(SettingValue::string("x".repeat(3 * 1024 * 1024), 40));
        entries.push(metadata_tests::arrival(1, &raw.encode()));
    }
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"bounded-scope-input", false, &entries),
    )
    .unwrap();
    let (count, bytes): (i64, i64) = store
        .db
        .query_row(
            "SELECT count(*),sum(length(evidence)) FROM lifecycle_journals WHERE kind=34",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(count > 0 && count < 3);
    assert!(bytes <= wire::MAX_MESSAGE_BYTES as i64);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"bounded-scope-input-retry", false, &[]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=34",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .actual,
        Scope::Profile
    );
    let before = f.scan();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(_)
    ));
    assert_eq!(f.scan(), before);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn scope_input_process_exit_child() {
    let Ok(dir) = std::env::var("PHI_SCOPE_INPUT_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_SCOPE_INPUT_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    fs::write(
        dir.join("scope-input-before.digest"),
        verification::scan(&path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest(),
    )
    .unwrap();
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(73) }))
            .unwrap();
    }
    finish(&mut store, &h, &private, &input_page()).unwrap();
    std::process::exit(74);
}
#[test]
fn scope_input_process_exit_preserves_atomic_capture_choice_and_marker() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            populated(&mut store);
        }
        let child=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","data::tests::sync_tests::settings_tests::publish_tests::scope_settings_tests::remote_tests::input_tests::scope_input_process_exit_child","--nocapture"]).env("PHI_SCOPE_INPUT_CRASH_DIR",&f.dir).env("PHI_SCOPE_INPUT_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "uncommitted" { 73 } else { 74 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(
                f.scan().digest().as_slice(),
                fs::read(f.dir.join("scope-input-before.digest")).unwrap()
            );
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = phase == "committed";
        assert_eq!(proofs(&store).len(), usize::from(committed));
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some(),
            committed
        );
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",[],|r|r.get::<_,i64>(0)).unwrap(),i64::from(committed));
    }
}
