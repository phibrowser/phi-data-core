//! A store that the import made from a legacy client's synced store, with
//! the legacy enrollment (lifecycle kind 41, M6-4; the coordinator's rulings
//! R1, R2, P2 and the inactive stage of 2026-12-02), through the runtime: the
//! unlock with the legacy key, a missing key, a key of another ID, and the
//! cleanups that end the record. The record and its sync state are written as
//! the import's build writes them (`imported::stage_imported`), on the closed
//! store; the keys and the service are synthetic.
use super::*;
use phi_core::keys::{SymmetricKey, profiles, registration::DeviceEnvelope};
use phi_store::data::registration::imported::{self, ImportedEnrollment};

/// The Keychain key of the legacy client.
const LEGACY_KEY: [u8; 32] = [113; 32];
/// The migration's UUID, which is the record's operation.
const IMPORT: [u8; 16] = [77; 16];
/// The account's recovery key and its Phi data key.
const ARK: [u8; 32] = [62; 32];
const DATA_KEY: [u8; 32] = [34; 32];
const DEVICES: &str = "GET /keys/v1/devices";
const ACCOUNT: &str = "GET /keys/v1/account";

fn public(key: &[u8; 32]) -> phi_core::keys::DevicePublicKey {
    DevicePrivateKey::from_bytes(key)
        .unwrap()
        .public_key()
        .unwrap()
}

fn legacy(inactive: bool) -> ImportedEnrollment {
    let id = public(&LEGACY_KEY).id();
    let record = if inactive {
        format!(
            r#"{{"version":1,"deviceKeyID":"{id}","paired":false,"recoveryConfirmationRequired":true}}"#
        )
    } else {
        format!(r#"{{"version":1,"deviceKeyID":"{id}","paired":true}}"#)
    };
    ImportedEnrollment {
        device_key_id: id,
        replay_token: None,
        legacy_record: record.into_bytes(),
        migration: IMPORT,
        export_digest: [9; 32],
    }
}

/// The rows of the closed store: the stage and the public key of the record.
fn record(account: &Account) -> (i64, Option<Vec<u8>>) {
    rusqlite::Connection::open(account.directory.join("data.sqlite"))
        .unwrap()
        .query_row(
            "SELECT stage,public_key_identity FROM lifecycle_journals WHERE operation_uuid=?",
            [&IMPORT[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

impl Host {
    /// Closes the mount, writes in one transaction what the import's build
    /// writes for the legacy enrollment (the record, and for the active
    /// stage its sync state from a nil marker), and mounts again.
    fn imports_enrollment(&mut self, inactive: bool) {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let security = {
            let mut lock = AccountLock::acquire(&self.account.directory).unwrap();
            let control = ControlStore::open(&mut lock, &identity()).unwrap();
            control.state().unwrap().security_generation
        };
        let mut db =
            rusqlite::Connection::open(self.account.directory.join("data.sqlite")).unwrap();
        let tx = db.transaction().unwrap();
        if inactive {
            imported::stage_inactive(&tx, IMPORT, security, &legacy(true)).unwrap();
        } else {
            let token = imported::stage_imported(&tx, IMPORT, 1, security, &legacy(false)).unwrap();
            tx.execute(
                "INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,NULL,0,1,?,1,0,1,0,0,NULL,?)",
                rusqlite::params![token, phi_core::sync::INBOUND_ACCEPTANCE_VERSION],
            )
            .unwrap();
            for kind in 1..=6 {
                tx.execute(
                    "INSERT INTO kind_sync_state(kind,enabled,replay_required,marker_moved_while_gated,last_enrollment_token,last_drained_birthday,had_records,replayed_for_empty,cursor_loss) VALUES(?,1,1,0,NULL,NULL,0,0,0)",
                    [kind],
                )
                .unwrap();
            }
        }
        tx.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        drop(db);
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
    }

    /// The service of an account that the legacy client joined: its keys,
    /// the legacy device with its envelope of the account key, the Phi data
    /// key, and `others` more active devices.
    fn serves_legacy_account(&mut self, others: usize) {
        let standard = base64::engine::general_purpose::STANDARD;
        let ark = SymmetricKey::from_bytes(&ARK).unwrap();
        self.service = Service::foreign();
        let device = public(&LEGACY_KEY);
        self.service.devices.push(serde_json::json!({
            "device_key_id": device.id(),
            "public_key": standard.encode(device.as_bytes()),
            "name": "Legacy Mac",
            "platform": "macos",
            "status": "active",
            "ark_envelope": standard.encode(DeviceEnvelope::seal(&ark, &device).unwrap().envelope()),
        }));
        for other in 0..others {
            let device = public(&[120 + other as u8; 32]);
            self.service.devices.push(serde_json::json!({
                "device_key_id": device.id(),
                "public_key": standard.encode(device.as_bytes()),
                "name": "Other",
                "platform": "macos",
                "status": "active",
            }));
        }
        self.service.domain = Some(
            standard.encode(
                profiles::seal(
                    &SymmetricKey::from_bytes(&DATA_KEY).unwrap(),
                    "phi",
                    None,
                    &ark,
                )
                .unwrap(),
            ),
        );
    }

    /// Asks for the unlock and does what the startup asks for, until the
    /// worker rests (`Rest`: from the worker's own state, so a round that the
    /// first one asks for, such as the one after the local edit's window
    /// that publishes a bookmark which the replay's pull held back, is waited
    /// for; until 2026-12-03 this took 300 ms without an event for the end,
    /// which the whole run's load could exceed). The device key is the
    /// host's, or none; a creation of a key is never asked for. Returns the
    /// answer to the work and what was asked.
    pub(crate) fn unlocks_with(&mut self, key: Option<[u8; 32]>) -> (UnlockStart, Vec<String>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let mut asked = Vec::new();
        let mut start = None;
        let mut rest = Rest::default();
        loop {
            let Some(event) = rest.next(&self.runtime, self.handle, self.store) else {
                return (start.unwrap(), asked);
            };
            match event {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(answer),
                } if answered == ticket => start = Some(answer),
                Event::Effect {
                    token,
                    effect: Effect::ReadDeviceKey,
                } => {
                    asked.push("read key".to_owned());
                    match key {
                        Some(key) => self.give_key(token, key),
                        None => self.no_key(token),
                    }
                }
                Event::Effect {
                    effect: Effect::CreateDeviceKey,
                    ..
                } => panic!("a key created for an imported enrollment"),
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } | Event::PinScopeApplied { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Asks to join with a code; the outcome and what was asked.
    fn joins_over_record(&mut self, key: [u8; 32]) -> (Join, Vec<String>) {
        let ticket = self.join(foreign_code().expose());
        let mut asked = Vec::new();
        loop {
            match self.event() {
                Event::Effect {
                    token,
                    effect: Effect::CreateDeviceKey,
                } => {
                    asked.push("create key".to_owned());
                    self.give_key(token, key);
                }
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Sync(status) => self.statuses.push(status),
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Join(outcome),
                } if answered == ticket => return (outcome, asked),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn an_imported_store_unlocks_with_the_legacy_key_binds_it_and_syncs() {
    let mut host = Host::new();
    host.imports_enrollment(false);
    host.serves_legacy_account(0);
    host.key = LEGACY_KEY;
    assert_eq!(host.stage(), SetupStage::Paired);
    // The legacy record is the store's enrollment: the startup reads the
    // device key, checks the device and its envelope at the service, reads
    // the domain key and the rounds run.
    let (start, asked) = host.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    let id = public(&LEGACY_KEY).id();
    assert_eq!(
        asked[..4],
        [
            "read key".to_owned(),
            DEVICES.to_owned(),
            format!("GET /keys/v1/devices/{id}/envelope"),
            "GET /keys/v1/domains/phi".to_owned(),
        ]
    );
    assert!(asked.iter().any(|name| name == "pull"));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    // Nothing was registered or created at the service.
    assert_eq!(host.service.devices.len(), 1);
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    let (stage, key) = record(&host.account);
    assert_eq!(stage, 5);
    assert_eq!(
        key.as_deref(),
        Some(public(&LEGACY_KEY).as_bytes().as_slice())
    );
    // A later mount unlocks the bound record the same way.
    host.handle = host.runtime.open(host.account.config()).unwrap();
    host.store = match next(&host.runtime, host.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    host.revisions.clear();
    host.statuses.clear();
    let (start, _) = host.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
}

#[test]
fn without_its_key_an_imported_store_shows_its_data_and_is_removed_with_a_new_key() {
    let mut host = Host::new();
    host.imports_enrollment(false);
    host.serves_legacy_account(1);
    host.key = LEGACY_KEY;
    // The host has no key: the sync stalls with its named problem, nothing
    // reaches the service and no key is created.
    let (start, asked) = host.unlocks_with(None);
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(asked, ["read key"]);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::DeviceKeyMissing));
    assert_eq!(host.stage(), SetupStage::Paired);
    // No join and no creation of keys over the record: both answer without
    // asking the host for anything.
    let (outcome, asked) = host.joins_over_record(OTHER_DEVICE_KEY);
    assert_eq!((outcome, asked.len()), (Join::NotJoinable, 0));
    let ticket = host.create_keys();
    assert_eq!(host.account_keys(ticket), AccountKeys::JoinRequired);
    // The removal learns the device's public key from the service's list,
    // removes the device and replaces its key: the linked rotation mints the
    // new key, which the host takes.
    host.cleanup.missing_key = true;
    let (asked, answer) = host.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(asked, [vec![KEY_READ, DEVICES], removal()].concat());
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    assert_eq!(status_of(&host.service, LEGACY_KEY), "revoked");
    assert_ne!(host.key, LEGACY_KEY);
    assert_eq!(host.cleanup.taken, [hex(&host.key)]);
    assert_eq!(host.stage(), SetupStage::NotBegun);
    // A join by recovery code is admitted now, with the new key.
    let new = host.key;
    let (outcome, asked) = host.joins_over_record(new);
    assert_eq!(asked[..2], ["create key".to_owned(), ACCOUNT.to_owned()]);
    assert_ne!(outcome, Join::NotJoinable);
}

#[test]
fn a_key_of_another_id_needs_a_join_which_reconfigures_first() {
    let mut host = Host::new();
    host.imports_enrollment(false);
    host.serves_legacy_account(0);
    // The host's key is another device's: the startup asks the service
    // nothing, and the device must join again.
    let (start, asked) = host.unlocks_with(Some(DEVICE_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(asked, ["read key"]);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::NeedsJoin));
    assert_eq!(host.stage(), SetupStage::JoinRequired);
    // The join runs the reconfiguration first (the coordinator's ruling of
    // 2026-12-03): it needs no key, touches none and asks the service
    // nothing; then the join with the host's key is admitted.
    let (outcome, asked) = host.joins_over_record(DEVICE_KEY);
    assert_eq!(
        asked[..5],
        [
            "quiesce".to_owned(),
            "artifacts lookup".to_owned(),
            "artifacts remove".to_owned(),
            "create key".to_owned(),
            ACCOUNT.to_owned()
        ]
    );
    assert_ne!(outcome, Join::NotJoinable);
    assert_eq!(host.key, DEVICE_KEY);
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    assert_eq!(record(&host.account).0, 100);
}

#[test]
fn the_inactive_record_reads_no_key_and_is_reset_before_a_first_setup() {
    let mut host = Host::new();
    host.imports_enrollment(true);
    host.serves_legacy_account(0);
    host.key = LEGACY_KEY;
    // No round and no key: the unlock finds no enrollment.
    let (start, asked) = host.unlocks_with(Some(LEGACY_KEY));
    assert_eq!((start, asked.len()), (UnlockStart::NotEnrolled, 0));
    assert_eq!(host.stage(), SetupStage::NotBegun);
    // No keys are created over the record.
    let ticket = host.create_keys();
    assert_eq!(host.account_keys(ticket), AccountKeys::JoinRequired);
    // The reset learns the device's key from the list and runs the reset
    // with its linked rotation.
    let (asked, answer) = host.cleans(CleanupMode::ResetAccountSyncData);
    let mut expected = removal();
    expected[0] = RESET;
    assert_eq!(asked, [vec![KEY_READ, DEVICES], expected].concat());
    assert_eq!(answer.outcome, CleanupOutcome::AccountSyncDataDeleted);
    assert!(host.service.account.is_none());
    assert_ne!(host.key, LEGACY_KEY);
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    assert_eq!(record(&host.account).0, 100);
    host.handle = host.runtime.open(host.account.config()).unwrap();
    host.store = match next(&host.runtime, host.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    host.revisions.clear();
    // The first setup of a new account begins with the rotated key.
    let ticket = host.create_keys();
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let key = host.key_effect(true);
    host.give_key(key, host.key);
    assert_eq!(host.account_keys(ticket), AccountKeys::RecoveryCode);
}

/// The coordinator's ruling (C) of 2026-12-03: a removal or a reset of an
/// imported record (active or inactive) while the host holds a key of
/// another ID is refused with the error that the linked rotation would give,
/// before anything is learned, staged or sent: the service receives no
/// request at all, and the record and the host's key stay as they were.
#[test]
fn a_removal_or_reset_over_a_key_of_another_id_sends_nothing() {
    for inactive in [false, true] {
        for mode in [
            CleanupMode::RemoveThisDevice,
            CleanupMode::ResetAccountSyncData,
        ] {
            let case = format!("inactive {inactive}, {mode:?}");
            let mut host = Host::new();
            host.imports_enrollment(inactive);
            host.serves_legacy_account(1);
            host.key = DEVICE_KEY;
            let devices = host.service.devices.clone();
            let ticket = host.clean(mode);
            let (asked, completion) = host.runs(ticket);
            assert_eq!(asked, [KEY_READ], "{case}");
            assert!(
                matches!(
                    completion,
                    Completion::Failed(phi_store::data::Error::RecoveryRequired)
                ),
                "{case} {completion:?}"
            );
            assert!(host.service.revocations.is_empty(), "{case}");
            assert_eq!(host.service.resets, 0, "{case}");
            assert_eq!(host.service.devices, devices, "{case}");
            assert_eq!(host.key, DEVICE_KEY, "{case}");
            assert!(host.cleanup.taken.is_empty(), "{case}");
            let closed = close(&host.runtime, host.handle);
            assert_eq!(closed.report, CloseReport::Clean);
            // Nothing staged or learned: the record has no key and no
            // cleanup journal exists.
            assert_eq!(
                record(&host.account),
                (if inactive { 9 } else { 1 }, None),
                "{case}"
            );
            let journals: i64 =
                rusqlite::Connection::open(host.account.directory.join("data.sqlite"))
                    .unwrap()
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=10",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
            assert_eq!(journals, 0, "{case}");
        }
    }
}
