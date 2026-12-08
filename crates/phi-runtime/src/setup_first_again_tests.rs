//! Open point 63 of the M5 plan (the owner's decision of 2026-12-03 that the
//! refusal is a bug; the coordinator's rulings R1 to R5 of the same day): a
//! store that was enrolled once sets up a new account as its first device
//! when the account has no keys, however its earlier enrollment ended. The
//! device run of 2026-12-02: device B removed itself, the other device reset
//! the account, and B's first-time setup showed a code and then failed.
use super::*;
use phi_core::wire::commits::Kind;

/// The requests that went to the key service, in their order.
fn key_requests(asked: &[String]) -> Vec<String> {
    asked
        .iter()
        .filter(|name| name.contains(" /keys/"))
        .cloned()
        .collect()
}

/// The live rows of each kind that the sync service holds.
fn live_rows(host: &Host) -> Vec<(Kind, usize)> {
    [Kind::Bookmark, Kind::Pin, Kind::Space]
        .into_iter()
        .map(|kind| {
            let count = host
                .sync
                .rows
                .values()
                .filter(|row| row.kind == kind && !row.deleted)
                .count();
            (kind, count)
        })
        .collect()
}

/// The service's ID of the device with this private key.
fn device_id(key: &[u8; 32]) -> String {
    DevicePrivateKey::from_bytes(key)
        .unwrap()
        .public_key()
        .unwrap()
        .id()
}

impl Host {
    /// Begins a first setup and does everything that it asks for until it
    /// answers. Returns what it asked for, its answer, and the recovery code
    /// when it handed one out.
    fn creates_keys(&mut self) -> (Vec<String>, Completion, Option<String>) {
        let ticket = self.create_keys();
        let (asked, completion) = self.runs(ticket);
        let code = matches!(
            completion,
            Completion::AccountKeys(AccountKeys::RecoveryCode)
        )
        .then(|| self.take(ticket).unwrap());
        (asked, completion, code)
    }

    /// Types the code again and does everything that the confirmation asks
    /// for.
    fn confirms(&mut self, code: &str) -> (Vec<String>, Completion) {
        let ticket = self.confirm(code);
        self.runs(ticket)
    }

    /// Begins a first setup up to its code: the account is read before
    /// anything else, and nothing that the service keeps is created before
    /// the code. Returns the code and the requests to the key service.
    fn shows_code(&mut self) -> (String, Vec<String>) {
        let (asked, answer, code) = self.creates_keys();
        assert!(
            matches!(answer, Completion::AccountKeys(AccountKeys::RecoveryCode)),
            "{asked:?}"
        );
        let requests = key_requests(&asked);
        assert_eq!(
            requests.first().map(String::as_str),
            Some("GET /keys/v1/account")
        );
        assert!(
            requests.iter().all(|name| name.starts_with("GET ")),
            "{requests:?}"
        );
        // The keys are made for the device key last.
        assert_eq!(asked.last().map(String::as_str), Some(DEVICE));
        (code.unwrap(), requests)
    }

    /// The first setup of a new account by this device, to its pairing: the
    /// keys are created at the service only after the code was typed again.
    /// Returns the new recovery code and what the setup asked of the key
    /// service before the code was shown.
    fn sets_up_new_account(&mut self) -> (String, Vec<String>) {
        let (code, before) = self.shows_code();
        let (asked, answer) = self.confirms(&code);
        assert!(
            matches!(answer, Completion::Recovery(Recovery::Confirmed)),
            "{asked:?}"
        );
        // The create answered 204, and the account is read back.
        assert_eq!(
            key_requests(&asked),
            ["PUT /keys/v1/account", "GET /keys/v1/account"]
        );
        assert_eq!(self.registers_device().1, DeviceRegistration::Registered);
        self.reviews_nothing();
        assert_eq!(self.pairs(None).1, Pairing::Paired);
        (code, before)
    }

    /// Marks this device revoked at the key service, as another device's
    /// removal of it does.
    fn revoked_elsewhere(&mut self, key: &[u8; 32]) {
        let id = device_id(key);
        let held = self
            .service
            .devices
            .iter_mut()
            .find(|device| device["device_key_id"] == id.as_str())
            .unwrap();
        held["status"] = "revoked".into();
        held["revoked_at"] = "2026-12-02T18:00:00Z".into();
    }
}

/// The other device resets the account: the key service holds no keys, and
/// the sync service nothing. The services go to `device`.
fn reset_by(other: &mut Host, device: &mut Host) {
    assert_eq!(
        other.cleans_up(CleanupMode::ResetAccountSyncData),
        CleanupOutcome::AccountSyncDataDeleted
    );
    assert!(other.service.account.is_none() && other.service.devices.is_empty());
    other.sync.purge();
    other.hands_over(device);
}

/// After the device set up the new account: its kept data is in the new
/// account once, the other device joins with the new code and merges, and
/// nothing is doubled on either side. Returns the live rows.
fn kept_data_published_once(device: &mut Host, other: &mut Host, code: &str) {
    syncs_after_setup(device);
    assert_eq!(device.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(device.pin_family().2, ["PinnedOnB"]);
    let published = live_rows(device);
    assert!(published.contains(&(Kind::Pin, 1)), "{published:?}");
    assert!(published.contains(&(Kind::Space, 2)), "{published:?}");
    device.hands_over(other);
    other.sets_up_again(code, Method::Merge);
    syncs_after_setup(other);
    assert_eq!(other.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(other.pin_family().2, ["PinnedOnB"]);
    assert_eq!(live_rows(other), published);
    other.hands_over(device);
    device.syncs();
    assert_eq!(device.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(device.pin_family().2, ["PinnedOnB"]);
    assert_eq!(live_rows(device), published);
}

/// Case (a), the device run: B removed itself, then A reset the account. B
/// sets up the new account with its rotated key and publishes its kept data
/// once; A joins with the new code without doubling anything.
#[test]
fn a_removed_device_sets_up_the_account_that_another_device_reset() {
    let (mut a, mut b, _) = account(true, true);
    a.hands_over(&mut b);
    let before = b.key;
    removed(&mut b);
    assert_ne!(b.key, before);
    b.hands_over(&mut a);
    reset_by(&mut a, &mut b);
    assert_eq!(b.stage(), SetupStage::NotBegun);
    let (code, asked) = b.sets_up_new_account();
    assert_eq!(asked, ["GET /keys/v1/account"]);
    kept_data_published_once(&mut b, &mut a, &code);
}

/// The device that the account loses: another device removes it, as the
/// legacy client can, and then resets the account. The lost device learns at
/// an unlock that it was revoked (`saw_revocation`, before the reset) or that
/// the account does not know it (after the reset). Returns the lost device
/// with the services, and the other one.
fn lost(victim_created_keys: bool, saw_revocation: bool) -> (Host, Host) {
    let (a, mut b, _) = account(true, true);
    let (mut victim, mut other) = if victim_created_keys {
        let mut a = a;
        a.hands_over(&mut b);
        (a, b)
    } else {
        (b, a)
    };
    let key = victim.key;
    other.revoked_elsewhere(&key);
    if saw_revocation {
        other.hands_over(&mut victim);
        victim.unlocks_any();
        assert_eq!(victim.stage(), SetupStage::Revoked);
        victim.hands_over(&mut other);
    }
    reset_by(&mut other, &mut victim);
    if !saw_revocation {
        victim.unlocks_any();
    }
    let expected = if saw_revocation {
        SetupStage::Revoked
    } else {
        SetupStage::JoinRequired
    };
    assert_eq!(victim.stage(), expected);
    (victim, other)
}

/// Case (b) and, when the lost device created the old keys itself, case
/// (c): the first setup reads the account, runs the reconfiguration (no
/// request to the service, the device key kept) and only then makes the
/// keys. The setup no longer answers from the bootstrap of the enrollment
/// that ended. The kept data is published once, and the other device joins
/// without doubling it.
#[test]
fn a_device_that_the_account_lost_sets_up_the_reset_account() {
    for (created, saw) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut victim, mut other) = lost(created, saw);
        let key = victim.key;
        let (asked, answer, code) = victim.creates_keys();
        assert!(
            matches!(answer, Completion::AccountKeys(AccountKeys::RecoveryCode)),
            "{created} {saw} {asked:?}"
        );
        // The account first, then the reconfiguration, which asks the
        // service nothing, then the device key.
        assert_eq!(key_requests(&asked), ["GET /keys/v1/account"], "{asked:?}");
        assert!(asked.iter().any(|name| name == "quiesce"), "{asked:?}");
        assert_eq!(asked.last().map(String::as_str), Some(DEVICE));
        assert_eq!(victim.key, key);
        let code = code.unwrap();
        let (asked, answer) = victim.confirms(&code);
        assert!(
            matches!(answer, Completion::Recovery(Recovery::Confirmed)),
            "{asked:?}"
        );
        // The create answered 204, and the account is read back.
        assert_eq!(
            key_requests(&asked),
            ["PUT /keys/v1/account", "GET /keys/v1/account"]
        );
        assert_eq!(victim.registers_device().1, DeviceRegistration::Registered);
        victim.reviews_nothing();
        assert_eq!(victim.pairs(None).1, Pairing::Paired);
        kept_data_published_once(&mut victim, &mut other, &code);
    }
}

/// An account that has keys never gets a second set. A device that removed
/// itself, and a device that the account revoked, ask the account and are
/// sent to the join: no key is made, no code shown, nothing created or
/// cleaned up. The join then works.
#[test]
fn an_account_with_keys_is_never_given_a_second_set() {
    // Removed itself; the other device stays.
    let (mut a, mut b, code) = account(true, true);
    a.hands_over(&mut b);
    removed(&mut b);
    let held = b.service.account.clone();
    let (asked, answer, shown) = b.creates_keys();
    assert!(
        matches!(answer, Completion::AccountKeys(AccountKeys::JoinRequired)),
        "{answer:?}"
    );
    assert_eq!(asked, ["GET /keys/v1/account"]);
    assert!(shown.is_none());
    assert_eq!(b.service.account, held);
    assert_eq!(b.stage(), SetupStage::NotBegun);
    b.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut b);

    // Revoked by the other device, the account alive: nothing is cleaned up
    // by the setup, and the join runs its own removal first.
    let (mut a, mut b, code) = account(true, true);
    let key = b.key;
    a.revoked_elsewhere(&key);
    a.hands_over(&mut b);
    b.unlocks_any();
    assert_eq!(b.stage(), SetupStage::Revoked);
    let (asked, answer, shown) = b.creates_keys();
    assert!(
        matches!(answer, Completion::AccountKeys(AccountKeys::JoinRequired)),
        "{answer:?}"
    );
    assert_eq!(asked, ["GET /keys/v1/account"]);
    assert!(shown.is_none());
    assert_eq!(b.service.account, account_of(&b));
    assert_eq!(b.stage(), SetupStage::Revoked);
    assert_eq!(b.joins(&code).1, Join::Joined);
}

/// The account's keys as the service holds them.
fn account_of(host: &Host) -> Option<serde_json::Value> {
    host.service.account.clone()
}

/// Keys that another device creates between the read of the account and the
/// create are never overwritten: the create is refused by the service, the
/// lookup finds other keys, and the setup is sent to the join.
#[test]
fn keys_made_elsewhere_after_the_code_was_shown_are_joined() {
    let (mut a, mut b, _) = account(true, true);
    a.hands_over(&mut b);
    removed(&mut b);
    b.hands_over(&mut a);
    reset_by(&mut a, &mut b);
    let (code, _) = b.shows_code();
    let foreign = Service::foreign().account;
    b.service.account = foreign.clone();
    let (asked, answer) = b.confirms(&code);
    assert!(
        matches!(answer, Completion::Recovery(Recovery::JoinRequired)),
        "{asked:?}"
    );
    assert_eq!(
        key_requests(&asked),
        ["PUT /keys/v1/account", "GET /keys/v1/account"]
    );
    assert_eq!(b.service.account, foreign);
}

/// A device key that the store does not expect (the host's key was replaced
/// after the removal): the setup is refused before any code exists, and the
/// service is asked nothing beyond the read of the account. With the
/// expected key the setup then works.
#[test]
fn keys_that_the_store_would_refuse_get_no_code() {
    let (mut a, mut b, _) = account(true, true);
    a.hands_over(&mut b);
    removed(&mut b);
    b.hands_over(&mut a);
    reset_by(&mut a, &mut b);
    let rotated = b.key;
    b.key = [0x5e; 32];
    let (asked, answer, shown) = b.creates_keys();
    assert!(matches!(answer, Completion::Failed(_)), "{answer:?}");
    assert_eq!(asked, ["GET /keys/v1/account", DEVICE]);
    assert!(shown.is_none());
    assert!(b.service.account.is_none());
    b.key = rotated;
    let (code, _) = b.sets_up_new_account();
    kept_data_published_once(&mut b, &mut a, &code);
}

/// The coordinator's ruling R3: the reconfiguration runs before the code. A
/// user who leaves right after the code was shown leaves a store whose sync
/// setup is not active, with its data; a later join works and doubles
/// nothing, and so does a later first setup.
#[test]
fn a_setup_left_after_its_code_leaves_a_store_that_sets_up_later() {
    for join in [true, false] {
        let (mut victim, mut other) = lost(false, false);
        let (_, _) = victim.shows_code();
        victim.remount();
        assert_eq!(victim.stage(), SetupStage::NotBegun);
        assert_eq!(victim.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
        assert_eq!(victim.pin_family().2, ["PinnedOnB"]);
        assert!(victim.service.account.is_none());
        if join {
            // The other device makes the new account's keys; the lost device
            // joins with that code and merges.
            victim.hands_over(&mut other);
            let (code, _) = other.sets_up_new_account();
            kept_data_published_once(&mut other, &mut victim, &code);
        } else {
            let (code, _) = victim.sets_up_new_account();
            kept_data_published_once(&mut victim, &mut other, &code);
        }
    }
}
