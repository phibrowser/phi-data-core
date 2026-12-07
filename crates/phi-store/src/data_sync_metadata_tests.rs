use super::*;
#[path = "data_sync_profile_name_tests.rs"]
mod name_tests;
#[path = "data_sync_metadata_publish_tests.rs"]
mod publish_tests;
#[path = "data_sync_space_tests.rs"]
mod space_tests;
use phi_core::{
    sync::prepared::EntityKey,
    wire::{EntityKind, PhiEntity, ProfileEntity, Scalar, SettingValue, SpaceEntity},
};

pub(super) fn profile(id: &str, name: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Profile(ProfileEntity {
            profile_uuid: id.into(),
            name: Some(SettingValue::string(name, stamp)),
            created_at_ms: 1,
            unknown: vec![0xa0, 6, 1],
        })),
        unknown: vec![0xa8, 6, 2],
    }
    .encode()
}
fn space(id: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: id.into(),
            name: Some(SettingValue::string("Remote", 10)),
            profile_uuid: Some(SettingValue::string("unmapped-owner", 11)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
pub(super) fn arrival(version: u64, payload: &[u8]) -> Vec<u8> {
    let key = EntityKey::from_payload(payload).unwrap();
    let ciphertext =
        phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    entity(&key.tag().unwrap(), version, false, &ciphertext)
}
pub(super) fn mapped(store: &Store<'_, '_>) -> (String, String) {
    store.db.query_row("SELECT CAST(m.global_uuid AS TEXT),coalesce(p.display_name,'') FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE p.local_id='Default'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap()
}

#[test]
fn profile_metadata_merges_durably_without_claiming_an_unperformed_native_rename() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (id, name) = mapped(&store);
    let first = profile(&id, &name, 10);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"profile", false, &[arrival(1, &first)]),
    )
    .unwrap();
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=6",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        first
    );
    let rename = profile(&id, "New native name", 20);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"rename", false, &[arrival(2, &rename)]),
    )
    .unwrap();
    assert_eq!(mapped(&store).1, name);
    let pending = store.pending_sync_metadata(store.token(), None).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].projection, rename);
    assert_eq!(pending[0].local_claim.as_deref(), Some("Default"));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let older_value = profile(&id, "Stale peer name", 5);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"merge", false, &[arrival(3, &older_value)]),
    )
    .unwrap();
    let pending = store.pending_sync_metadata(store.token(), None).unwrap();
    let merged = PhiEntity::decode(&pending[0].projection).unwrap();
    let Some(EntityKind::Profile(merged)) = merged.kind else {
        panic!()
    };
    assert_eq!(wire::value(&merged.name).str(), "New native name");
    assert_eq!(pending[0].server_version, 3);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=6",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        older_value
    );
}

#[test]
fn unmapped_profiles_spaces_and_invalid_known_scalar_shapes_do_not_create_native_or_business_rows()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut invalid = PhiEntity::decode(&profile("invalid", "wrong", 40)).unwrap();
    let Some(EntityKind::Profile(ref mut p)) = invalid.kind else {
        panic!()
    };
    p.name.as_mut().unwrap().value = Some(Scalar::Bool(true));
    let counts: (i64, i64) = store
        .db
        .query_row(
            "SELECT (SELECT count(*) FROM profiles),(SELECT count(*) FROM spaces)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"parked",
                false,
                &[
                    arrival(1, &profile("remote", "Remote", 30)),
                    arrival(1, &space("space")),
                    arrival(1, &invalid.encode())
                ]
            )
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 1 }
    );
    let pending = store.pending_sync_metadata(store.token(), None).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|p| p.local_claim.is_none()));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT (SELECT count(*) FROM profiles),(SELECT count(*) FROM spaces)",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        counts
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn metadata_cursors_pending_payloads_and_marker_have_one_page_commit_boundary() {
    for failure in [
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
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"both",
                    false,
                    &[
                        arrival(1, &profile("remote", "Remote", 30)),
                        arrival(1, &space("space"))
                    ]
                )
            )
            .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .pending_sync_metadata(store.token(), None)
                .unwrap()
                .len(),
            if failure == Failure::Commit { 2 } else { 0 }
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn malformed_metadata_cursors_refuse_mount_without_rewriting_the_evidence() {
    for sql in [
        "UPDATE entity_cursors SET local_claim='wrong' WHERE kind=6",
        "UPDATE entity_cursors SET pending_inbound=NULL,reconciled_payload=NULL,reconciled_provenance=NULL WHERE kind=6",
        "UPDATE entity_cursors SET identity=CAST('other' AS BLOB) WHERE kind=6",
        "UPDATE entity_cursors SET server_provenance=2 WHERE kind=6",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"remote",
                false,
                &[arrival(1, &profile("remote", "Remote", 30))],
            ),
        )
        .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn newly_supported_metadata_replays_an_old_builds_held_record_without_a_server_change() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"old-build",
            false,
            &[arrival(1, &profile("remote", "Remote", 30))],
        ),
    )
    .unwrap();
    // Exact durable v2 shape from before Profile/Space cursor ownership existed.
    store.commit_lifecycle(|db|{db.execute("DELETE FROM entity_cursors WHERE kind=6",[])?;db.execute("UPDATE unreadable_arrivals SET disposition=0,build_discriminator='phi-sync-landing-v2' WHERE inferred_kind=6",[])?;Ok(())}).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let a = store.issue_sync_pull(store.token(), &h).unwrap();
    assert_eq!(
        a.body(),
        phi_core::wire::updates::request(b"", "birthday").unwrap()
    );
    store
        .finish_sync_pull(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &page(b"retry-old", false, &[]),
            },
            &private,
        )
        .unwrap();
    assert_eq!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}
