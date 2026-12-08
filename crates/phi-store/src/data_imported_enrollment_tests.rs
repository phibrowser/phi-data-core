//! The imported enrollment (lifecycle kind 41, M6-4; the coordinator's
//! rulings R1, R2, P2 and the inactive stage of 2026-12-02): the shape that
//! the import build writes, built here by hand with synthetic keys, its mount,
//! its unlock, the cleanups that end it and the join after them.
use super::*;
use crate::data::cleanup::{Device as CleanupDevice, Mode, Phase as CleanupPhase, RevokeOutcome};
use crate::data::registration::{
    EnvelopeResult, Stage, StatusResult,
    imported::{self, ImportedEnrollment},
    recovery::AccountResult,
};
use crate::data::sync::startup::{Status, Work};
use phi_core::keys::{
    DevicePublicKey,
    bootstrap::{AccountEnvelope, Draft, KDF_VERSION},
    devices::Device,
    registration::DeviceEnvelope,
};
use phi_core::wire::{EntityKind, Message, PhiEntity, ProfileEntity, SettingValue};

/// The migration's UUID, which is the record's operation.
const IMPORT: [u8; 16] = [77; 16];
const DOMAIN: [u8; 16] = [78; 16];
const CLEANUP: [u8; 16] = [79; 16];
const JOIN: [u8; 16] = [80; 16];
/// The account's Phi data key and its account recovery key (ARK).
const DATA_KEY: [u8; 32] = [34; 32];
const ARK: [u8; 32] = [62; 32];

fn import_op() -> OperationId {
    OperationId::from_bytes(IMPORT)
}
fn op(bytes: [u8; 16]) -> OperationId {
    OperationId::from_bytes(bytes)
}
/// The Keychain key of the legacy client.
fn device_key() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[61; 32]).unwrap()
}
/// Another key, whose ID is not the record's.
fn other_key() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[63; 32]).unwrap()
}
fn public(key: &DevicePrivateKey) -> DevicePublicKey {
    key.public_key().unwrap()
}
fn ark() -> SymmetricKey {
    SymmetricKey::from_bytes(&ARK).unwrap()
}

/// What the import carries of `sync.pairingEnrollment`: paired for the
/// active stage, the first device whose code was not confirmed for the
/// inactive one.
fn legacy(device: &DevicePublicKey, inactive: bool) -> ImportedEnrollment {
    let id = device.id();
    let record = if inactive {
        format!(
            r#"{{"version":1,"deviceKeyID":"{id}","paired":false,"recoveryConfirmationRequired":true}}"#
        )
    } else {
        format!(
            r#"{{"version":1,"deviceKeyID":"{id}","paired":true,"spaceReplayToken":"00112233-4455-6677-8899-AABBCCDDEEFF"}}"#
        )
    };
    ImportedEnrollment {
        device_key_id: id,
        replay_token: (!inactive).then_some([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]),
        legacy_record: record.into_bytes(),
        migration: IMPORT,
        export_digest: [9; 32],
    }
}

fn security(f: &Fixture) -> i64 {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let control = ControlStore::open(&mut lock, &f.identity).unwrap();
    control.state().unwrap().security_generation
}

/// The rows of the import's contract beside the record: `sync_state` with
/// the returned token and the six `kind_sync_state` rows, all from a nil
/// marker.
fn write_sync_state(tx: &Connection, token: &[u8], birthday: Option<&str>) {
    tx.execute(
        "INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,?,0,1,?,1,0,1,0,0,NULL,?)",
        params![birthday, token, phi_core::sync::INBOUND_ACCEPTANCE_VERSION],
    )
    .unwrap();
    for kind in 1..=6 {
        tx.execute(
            "INSERT INTO kind_sync_state(kind,enabled,replay_required,marker_moved_while_gated,last_enrollment_token,last_drained_birthday,had_records,replayed_for_empty,cursor_loss) VALUES(?,1,1,0,NULL,NULL,?,0,0)",
            params![kind, i64::from(kind % 2 == 0)],
        )
        .unwrap();
    }
}

/// Writes in one transaction what the import build writes, then marks the
/// store as changed after its checkpoint. Returns the token of an active
/// record.
fn plant(
    f: &Fixture,
    enrollment: &ImportedEnrollment,
    inactive: bool,
    more: impl FnOnce(&Connection),
) -> Option<Vec<u8>> {
    let security = security(f);
    let mut db = f.connection();
    let tx = db.transaction().unwrap();
    let token = if inactive {
        imported::stage_inactive(&tx, IMPORT, security, enrollment).unwrap();
        None
    } else {
        let token = imported::stage_imported(&tx, IMPORT, 1, security, enrollment).unwrap();
        write_sync_state(&tx, &token, None);
        Some(token)
    };
    more(&tx);
    tx.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    tx.commit().unwrap();
    token
}
/// Changes the closed store's rows after its checkpoint.
fn change(f: &Fixture, sql: &str) {
    f.connection()
        .execute_batch(&format!(
            "{sql}; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1"
        ))
        .unwrap();
}
fn mounts(f: &Fixture) -> Result<(), Error> {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    Store::open(&mut control, &f.path).map(drop)
}
fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn row(store: &Store<'_, '_>) -> (i64, Option<Vec<u8>>, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT stage,public_key_identity,evidence FROM lifecycle_journals WHERE operation_uuid=?",
            [&IMPORT[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
fn listed(device: &DevicePublicKey, status: &str) -> Vec<Device> {
    vec![Device {
        id: device.id(),
        public_key: device.as_bytes().to_vec(),
        status: status.into(),
    }]
}
fn service_envelope(device: &DevicePublicKey) -> Vec<u8> {
    DeviceEnvelope::seal(&ark(), device)
        .unwrap()
        .envelope()
        .to_vec()
}
fn domain_envelope() -> Vec<u8> {
    profiles::seal(
        &SymmetricKey::from_bytes(&DATA_KEY).unwrap(),
        "phi",
        None,
        &ark(),
    )
    .unwrap()
}

/// One status check and one envelope read of the record outside the
/// startup, with the service's answers; the proof of the device.
fn authorize(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    envelope: &[u8],
) -> DeviceAuthorization {
    let a = store
        .issue_startup_status(store.token(), import_op(), key)
        .unwrap()
        .unwrap();
    let r = store
        .finish_device_status(a, StatusResult::Devices(&listed(&public(key), "active")))
        .unwrap();
    assert_eq!(r.stage, Stage::NeedsEnvelope);
    let a = store
        .issue_device_envelope(store.token(), import_op())
        .unwrap();
    assert_eq!(a.device_id(), public(key).id());
    store
        .finish_device_envelope(a, EnvelopeResult::Envelope(envelope), key)
        .unwrap()
        .unwrap()
        .0
}
fn round(
    store: &mut Store<'_, '_>,
    key: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> Result<sync::Handle, Error> {
    let now = store.sync_session.observed_time();
    store.request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)?;
    let inventory = store.begin_sync_round(store.token(), op(DOMAIN), proof, key, now)?;
    let handle = inventory.handle().clone();
    store.finish_sync_inventory(
        inventory,
        InventoryResult::Observed(vec![NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        }]),
    )?;
    Ok(handle)
}
/// A join by recovery code with `key` up to its staged registration.
fn join(store: &mut Store<'_, '_>, key: &DevicePrivateKey) -> Result<(), Error> {
    let (draft, code) = Draft::generate(public(key)).unwrap();
    let account = AccountEnvelope {
        kdf_version: KDF_VERSION.into(),
        salt: draft.salt().to_vec(),
        recovery_envelope: draft.recovery_envelope().to_vec(),
    };
    let a = store.issue_recovery_account(store.token(), op(JOIN), &public(key), "device", "mac")?;
    assert!(store.finish_recovery_account(a, AccountResult::Account(&account))?);
    store.confirm_recovery_registration(store.token(), op(JOIN), code.expose(), key)?;
    Ok(())
}
fn reset_ready(store: &mut Store<'_, '_>, mode: Mode) {
    let c = store
        .inspect_sync_cleanup(store.token(), op(CLEANUP))
        .unwrap()
        .unwrap();
    let ready = if mode == Mode::ResetAccount {
        let a = store
            .issue_cleanup_reset(store.token(), op(CLEANUP))
            .unwrap();
        store
            .finish_cleanup_reset(
                a,
                &phi_core::keys::reset::Response::Reset {
                    operation: c.operation,
                    device: c.device.id(),
                },
            )
            .unwrap()
    } else {
        let a = store
            .issue_cleanup_revoke(store.token(), op(CLEANUP))
            .unwrap();
        store
            .finish_cleanup_revoke_receipt(a, c.operation, &c.device.id(), RevokeOutcome::Revoked)
            .unwrap()
    };
    assert_eq!(ready.phase, CleanupPhase::Ready);
}

#[test]
fn the_staged_record_carries_the_contract_evidence_and_refuses_misuse() {
    let f = Fixture::new();
    let security = security(&f);
    let enrollment = legacy(&public(&device_key()), false);
    let mut db = f.connection();
    let tx = db.transaction().unwrap();
    let token = imported::stage_imported(&tx, IMPORT, 1, security, &enrollment).unwrap();
    type Row = (i64, i64, i64, Vec<u8>, Option<Vec<u8>>, Vec<u8>);
    let (kind, stage, epoch, target, key, evidence): Row = tx
        .query_row(
            "SELECT kind,stage,enrollment_epoch,target_identity,public_key_identity,evidence FROM lifecycle_journals WHERE operation_uuid=?",
            [&IMPORT[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap();
    assert_eq!((kind, stage, epoch), (imported::KIND, 1, 1));
    assert_eq!(target, enrollment.device_key_id.as_bytes());
    assert_eq!(key, None);
    assert_eq!(evidence, imported::evidence(&enrollment));
    // The token names the record and its device ID, never a key.
    assert!(token.ends_with(enrollment.device_key_id.as_bytes()));
    assert!(token.windows(16).any(|w| w == IMPORT));
    // A store holds one imported enrollment; another operation or a second
    // staging is refused.
    assert_eq!(
        imported::stage_imported(&tx, [76; 16], 1, security, &enrollment),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(
        imported::stage_inactive(&tx, IMPORT, security, &enrollment),
        Err(Error::OperationIdConflict)
    );
    drop(tx);
    // A legacy record that does not say paired is not staged active; one
    // that names another device, or a device ID of another form, is refused
    // in either stage.
    let tx = db.transaction().unwrap();
    let unconfirmed = legacy(&public(&device_key()), true);
    assert_eq!(
        imported::stage_imported(&tx, IMPORT, 1, security, &unconfirmed),
        Err(Error::InvalidData)
    );
    let mut foreign = legacy(&public(&device_key()), false);
    foreign.device_key_id = public(&other_key()).id();
    assert_eq!(
        imported::stage_imported(&tx, IMPORT, 1, security, &foreign),
        Err(Error::InvalidData)
    );
    assert_eq!(
        imported::stage_inactive(&tx, IMPORT, security, &foreign),
        Err(Error::InvalidData)
    );
    let mut padded = legacy(&public(&device_key()), false);
    padded.device_key_id.push('=');
    padded.legacy_record = String::from_utf8(padded.legacy_record)
        .unwrap()
        .replace(&enrollment.device_key_id, &padded.device_key_id)
        .into_bytes();
    assert_eq!(
        imported::stage_imported(&tx, IMPORT, 1, security, &padded),
        Err(Error::InvalidData)
    );
    assert_eq!(
        imported::stage_imported(&tx, IMPORT, 0, security, &enrollment),
        Err(Error::InvalidData)
    );
    // The inactive record is staged with the same evidence form.
    imported::stage_inactive(&tx, IMPORT, security, &unconfirmed).unwrap();
    let evidence: Vec<u8> = tx
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE operation_uuid=? AND stage=9",
            [&IMPORT[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(evidence, imported::evidence(&unconfirmed));
}

/// The settings carrier, a Profile and a bookmark of the import's shape:
/// exact Mac baselines (provenance 1) and an adopted mapping.
fn mac_cursors(db: &Connection) {
    let profile = PhiEntity {
        kind: Some(EntityKind::Profile(ProfileEntity {
            profile_uuid: "account-default".into(),
            name: Some(SettingValue::string("Account", 5)),
            created_at_ms: 1,
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode();
    // The Mac keeps the bare entity; the import wraps it in the envelope's
    // one field (ruling R3).
    let mut inner = profile.as_slice();
    let mut skip = || {
        while inner[0] & 0x80 != 0 {
            inner = &inner[1..];
        }
        inner = &inner[1..];
    };
    skip();
    skip();
    let mac = phi_core::legacy_sync::envelope(6, inner);
    db.execute(
        "INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES('Default',CAST('account-default' AS BLOB),0,1)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,local_claim,baseline_local_name,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(6,CAST('account-default' AS BLOB),'server-profile',3,?1,?1,1,1,1,'Default','Local',0,0,0,0,0,0,0,0,0)",
        [&mac],
    )
    .unwrap();
    db.execute(
        "UPDATE entity_cursors SET server_provenance=1,reconciled_provenance=1 WHERE kind=3",
        [],
    )
    .unwrap();
}

#[test]
fn the_mount_admits_the_imported_shape_with_a_null_birthday() {
    let f = Fixture::new();
    let enrollment = legacy(&public(&device_key()), false);
    plant(&f, &enrollment, false, mac_cursors);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    let state = store.sync_state(store.token()).unwrap().unwrap();
    assert_eq!(state.birthday, None);
    assert!(state.replay_in_progress && !state.full_replay_complete);
    assert_eq!(count(&store, "SELECT count(*) FROM kind_sync_state"), 6);
    let (registration, id) = store.imported_enrollment(store.token()).unwrap().unwrap();
    assert_eq!(id, public(&device_key()).id());
    assert_eq!(
        (
            registration.operation,
            registration.stage,
            registration.was_registered
        ),
        (import_op(), Stage::NeedsStatus, true)
    );
    // The store is paired: a startup takes it, with no domain key yet.
    assert_eq!(
        store.unlockable_enrollment(store.token()).unwrap(),
        Some(sync::startup::Enrollment {
            registration: import_op(),
            domain: None,
        })
    );
    assert!(store.imported_key_unknown(store.token()).unwrap());
}

#[test]
fn the_mount_refuses_contradictory_imported_shapes() {
    let enrollment = legacy(&public(&device_key()), false);
    // An active record without its sync state, or with another epoch or
    // token.
    for sql in [
        "DELETE FROM kind_sync_state; DELETE FROM sync_state",
        "UPDATE sync_state SET enrollment_epoch=2",
        "UPDATE sync_state SET enrollment_token=x'00'",
        // Settings, Space and Profile cursors without a birthday outside the
        // imported shape before its first pull.
        "UPDATE sync_state SET replay_generation=2",
        // Kind rows of another shape.
        "DELETE FROM kind_sync_state WHERE kind=6",
    ] {
        let f = Fixture::new();
        plant(&f, &enrollment, false, mac_cursors);
        assert!(mounts(&f).is_ok());
        change(&f, sql);
        assert!(mounts(&f).is_err(), "{sql}");
    }
    // An inactive record beside a paired sync state.
    let f = Fixture::new();
    let inactive = legacy(&public(&device_key()), true);
    plant(&f, &inactive, true, |tx| {
        let token = imported::token(import_op(), &inactive);
        write_sync_state(tx, &token, None);
    });
    assert_eq!(mounts(&f), Err(Error::InvalidData));
    // Two records.
    let f = Fixture::new();
    plant(&f, &enrollment, false, |tx| {
        imported::forge(tx, op([75; 16]), 1, security(&f), &inactive, true);
    });
    assert!(mounts(&f).is_err());
    // An imported enrollment beside a native registration of its epoch.
    let f = Fixture::new();
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        registration_tests::prepare(&mut store);
        let security = store.token().security;
        let db = &store.db;
        imported::forge(db, import_op(), 1, security, &enrollment, false);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    }
    assert!(mounts(&f).is_err());
}

#[test]
fn the_unlock_binds_the_record_once_and_admits_rounds_after_the_service_accepts() {
    let f = Fixture::new();
    let key = device_key();
    plant(&f, &legacy(&public(&key), false), false, mac_cursors);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    // The startup checks the device with the host's key, reads its envelope
    // and binds the record, then reads the domain key.
    let h = store
        .begin_sync_startup(store.token(), import_op(), op(DOMAIN), 0)
        .unwrap();
    let Work::Status(a) = store
        .advance_sync_startup(store.token(), &h, &key, 0)
        .unwrap()
    else {
        panic!("status")
    };
    store
        .finish_sync_startup_status(
            a,
            StatusResult::Devices(&listed(&public(&key), "active")),
            0,
        )
        .unwrap();
    // Nothing is bound by the status alone.
    assert_eq!(row(&store).1, None);
    let Work::Envelope(a) = store
        .advance_sync_startup(store.token(), &h, &key, 0)
        .unwrap()
    else {
        panic!("envelope")
    };
    assert_eq!(a.device_id(), public(&key).id());
    let envelope = service_envelope(&public(&key));
    store
        .finish_sync_startup_envelope(a, EnvelopeResult::Envelope(&envelope), &key, 0)
        .unwrap();
    let (stage, bound, evidence) = row(&store);
    assert_eq!(stage, Stage::Registered as i64);
    assert_eq!(bound.as_deref(), Some(public(&key).as_bytes().as_slice()));
    assert!(evidence.ends_with(&envelope));
    assert!(!store.imported_key_unknown(store.token()).unwrap());
    let Work::DomainRead(a) = store
        .advance_sync_startup(store.token(), &h, &key, 0)
        .unwrap()
    else {
        panic!("domain read")
    };
    store
        .finish_sync_startup_domain_read(
            a,
            key_effects::ReadResult::Envelope(&domain_envelope()),
            &key,
            0,
        )
        .unwrap();
    assert_eq!(
        store.sync_startup_update(store.token(), &h).unwrap().status,
        Status::Resolving
    );
    drop(store);

    // A later mount checks the bound record against the envelope it kept:
    // the binding does not change, and another envelope does not open.
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = row(&store);
    let proof = authorize(&mut store, &key, &envelope);
    assert_eq!(row(&store).1, before.1);
    assert_eq!(row(&store).2, before.2);
    let a = store
        .issue_startup_status(store.token(), import_op(), &key)
        .unwrap()
        .unwrap();
    store
        .finish_device_status(a, StatusResult::Devices(&listed(&public(&key), "active")))
        .unwrap();
    let a = store
        .issue_device_envelope(store.token(), import_op())
        .unwrap();
    let foreign =
        DeviceEnvelope::seal(&SymmetricKey::from_bytes(&[5; 32]).unwrap(), &public(&key)).unwrap();
    assert!(
        store
            .finish_device_envelope(a, EnvelopeResult::Envelope(foreign.envelope()), &key)
            .is_err()
    );
    assert_eq!(row(&store).1, before.1);
    assert!(row(&store).2.ends_with(&envelope));

    // Rounds run under a fresh proof and the domain key; the first pull
    // learns the birthday and keeps the six imported kind rows.
    assert!(round(&mut store, &key, &proof).is_err());
    let proof = authorize(&mut store, &key, &envelope);
    let a = store
        .issue_key_read(store.token(), op(DOMAIN), &proof)
        .unwrap();
    store
        .finish_key_read(
            a,
            key_effects::ReadResult::Envelope(&domain_envelope()),
            &key,
        )
        .unwrap();
    let handle = round(&mut store, &key, &proof).unwrap();
    assert_eq!(
        finish(&mut store, &handle, &key, &page(b"m1", false, &[])).unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    let state = store.sync_state(store.token()).unwrap().unwrap();
    assert_eq!(state.birthday.as_deref(), Some("birthday"));
    assert!(state.full_replay_complete);
    assert_eq!(count(&store, "SELECT count(*) FROM kind_sync_state"), 6);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn a_host_key_of_another_id_or_a_device_the_service_does_not_accept_ends_in_a_join() {
    // Another ID: the record ends JoinRequired before any request, nothing
    // is minted and the store still mounts with its data.
    let f = Fixture::new();
    plant(&f, &legacy(&public(&device_key()), false), false, |_| {});
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let h = store
        .begin_sync_startup(store.token(), import_op(), op(DOMAIN), 0)
        .unwrap();
    let Work::Wait(update) = store
        .advance_sync_startup(store.token(), &h, &other_key(), 0)
        .unwrap()
    else {
        panic!("no request for another key")
    };
    assert_eq!(update.status, Status::NeedsJoin);
    assert_eq!(row(&store).0, Stage::JoinRequired as i64);
    assert_eq!(row(&store).1, None);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=9"
        ),
        0
    );
    assert_eq!(store.unlockable_enrollment(store.token()).unwrap(), None);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(title(&store.db), "é");
    // The store counts as paired until a cleanup: no join over it.
    assert_eq!(join(&mut store, &other_key()), Err(Error::RecoveryRequired));
    // A reconfiguration needs no key: it names the device by its ID, and
    // the record is retired with its ID only.
    store
        .stage_sync_cleanup(store.token(), op(CLEANUP), import_op(), Mode::Reconfigure)
        .unwrap();
    let c = store
        .inspect_sync_cleanup(store.token(), op(CLEANUP))
        .unwrap()
        .unwrap();
    assert_eq!(c.device, CleanupDevice::Id(public(&device_key()).id()));
    super::super::cleanup_tests::completion_tests::finish_ready_cleanup(&mut store, op(CLEANUP));
    let (stage, key, _) = row(&store);
    assert_eq!((stage, key), (100, None));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.imported_enrollment(store.token()).unwrap(), None);
    // The join with the host's key is admitted now.
    join(&mut store, &other_key()).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();

    // The service does not know the device, or revoked it.
    for (status, stage) in [
        (None, Stage::JoinRequired),
        (Some("revoked"), Stage::Revoked),
    ] {
        let f = Fixture::new();
        let key = device_key();
        plant(&f, &legacy(&public(&key), false), false, |_| {});
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let h = store
            .begin_sync_startup(store.token(), import_op(), op(DOMAIN), 0)
            .unwrap();
        let Work::Status(a) = store
            .advance_sync_startup(store.token(), &h, &key, 0)
            .unwrap()
        else {
            panic!("status")
        };
        let devices = status.map_or_else(Vec::new, |s| listed(&public(&key), s));
        let update = store
            .finish_sync_startup_status(a, StatusResult::Devices(&devices), 0)
            .unwrap();
        assert_eq!(update.status, Status::NeedsJoin);
        assert_eq!(row(&store).0, stage as i64);
        assert_eq!(row(&store).1, None);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn without_its_key_the_record_is_removed_or_reset_with_the_key_of_the_device_list() {
    for mode in [Mode::ResetAccount, Mode::RemoveDevice] {
        let f = Fixture::new();
        let key = device_key();
        plant(&f, &legacy(&public(&key), false), false, |_| {});
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // The key never reached the store: a removal or a reset first learns
        // it from the service's list.
        assert_eq!(
            store.stage_sync_cleanup(store.token(), op(CLEANUP), import_op(), mode),
            Err(Error::RecoveryRequired)
        );
        // No row with the record's ID, a row whose key has another ID, or two
        // rows: nothing is learned.
        let mut forged = listed(&public(&other_key()), "active");
        forged[0].id = public(&key).id();
        let twice = [
            listed(&public(&key), "active"),
            listed(&public(&key), "active"),
        ]
        .concat();
        for list in [listed(&public(&other_key()), "active"), forged, twice] {
            assert!(
                !store
                    .learn_imported_device_key(store.token(), &list)
                    .unwrap()
            );
            assert!(store.imported_key_unknown(store.token()).unwrap());
        }
        assert!(
            store
                .learn_imported_device_key(store.token(), &listed(&public(&key), "active"))
                .unwrap()
        );
        let (stage, learned, _) = row(&store);
        assert_eq!(stage, Stage::NeedsStatus as i64);
        assert_eq!(learned.as_deref(), Some(public(&key).as_bytes().as_slice()));
        // The learned key admits no round: the record is still unbound.
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM lifecycle_journals WHERE kind=9"
            ),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // No join over the record while it stands.
        assert_eq!(join(&mut store, &other_key()), Err(Error::RecoveryRequired));
        let staged = store
            .stage_sync_cleanup(store.token(), op(CLEANUP), import_op(), mode)
            .unwrap();
        assert_eq!(staged.device, CleanupDevice::Key(public(&key)));
        reset_ready(&mut store, mode);
        let (_, rotated) =
            super::super::cleanup_tests::completion_tests::finish_ready_cleanup_keyed(
                &mut store,
                op(CLEANUP),
            );
        let rotated = rotated.unwrap();
        // The linked rotation named the learned key as the old one and
        // minted the new key; the record is retired with the learned key.
        let expected: Vec<u8> = store
            .db
            .query_row(
                "SELECT target_identity FROM lifecycle_journals WHERE kind=9",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(expected, public(&key).id().as_bytes());
        let (stage, retired, _) = row(&store);
        assert_eq!(stage, 100);
        assert_eq!(retired.as_deref(), Some(public(&key).as_bytes().as_slice()));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // The join takes the rotated key, and no other.
        assert_eq!(join(&mut store, &other_key()), Err(Error::RecoveryRequired));
        join(&mut store, &rotated).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok(), "{mode:?}");
    }
}

#[test]
fn the_inactive_record_never_unlocks_and_admits_a_join_a_removal_and_a_reset() {
    let key = device_key();
    let inactive = legacy(&public(&key), true);
    // Never unlockable, no reconfiguration, no sync state; a join is
    // admitted over it with any key.
    let f = Fixture::new();
    plant(&f, &inactive, true, |_| {});
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.sync_state(store.token()).unwrap(), None);
    assert_eq!(store.unlockable_enrollment(store.token()).unwrap(), None);
    assert!(
        store
            .begin_sync_startup(store.token(), import_op(), op(DOMAIN), 0)
            .is_err()
    );
    assert!(
        store
            .issue_startup_status(store.token(), import_op(), &key)
            .is_err()
    );
    let (registration, _) = store.imported_enrollment(store.token()).unwrap().unwrap();
    assert_eq!(
        (registration.stage, registration.was_registered),
        (Stage::Inactive, true)
    );
    assert_eq!(
        store.stage_sync_cleanup(store.token(), op(CLEANUP), import_op(), Mode::Reconfigure),
        Err(Error::RecoveryRequired)
    );
    join(&mut store, &other_key()).unwrap();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());

    // A reset from it, then the first setup of a new account with the
    // rotated key.
    let f = Fixture::new();
    plant(&f, &inactive, true, |_| {});
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (draft, _) = Draft::generate(public(&other_key())).unwrap();
    assert_eq!(
        store
            .stage_bootstrap(store.token(), op([81; 16]), &draft)
            .map(drop),
        Err(Error::RecoveryRequired)
    );
    assert!(
        store
            .learn_imported_device_key(store.token(), &listed(&public(&key), "active"))
            .unwrap()
    );
    store
        .stage_sync_cleanup(store.token(), op(CLEANUP), import_op(), Mode::ResetAccount)
        .unwrap();
    reset_ready(&mut store, Mode::ResetAccount);
    let (_, rotated) = super::super::cleanup_tests::completion_tests::finish_ready_cleanup_keyed(
        &mut store,
        op(CLEANUP),
    );
    assert_eq!(row(&store).0, 100);
    let (draft, _) = Draft::generate(public(&rotated.unwrap())).unwrap();
    let bootstrap = store
        .stage_bootstrap(store.token(), op([81; 16]), &draft)
        .unwrap();
    assert_eq!(bootstrap.enrollment_epoch, 3);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}
