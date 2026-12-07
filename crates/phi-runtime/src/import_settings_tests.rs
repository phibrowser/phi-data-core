//! The device's settings at the import (the owner's decisions of 2026-12-03
//! on questions 2 and 7, `AGENTS.md`; the reading is the coordinator's):
//! values that cannot be attributed to the account (no
//! `phi.sync.cursorAccount`, or another account's) become the store's first
//! values without a stamp, the derived seeds that a fresh store's first rows
//! hold; every ordinary key has a register, also in the proven path (the
//! coordinator's ruling of 2026-12-03). A value that the account holds wins
//! at the join, the device's value stays where the account has none, and
//! nothing of the device's values is sent. The whole path is the real one:
//! the export, the import session, the mount, the join with the recovery
//! code, the rounds against the in-process services. Keys and accounts are
//! synthetic.
use super::*;
use phi_core::settings::Key;
use phi_core::wire::Scalar;
use std::collections::BTreeMap;

impl Host {
    /// The ordinary settings of this device as the read model shows them.
    fn settings(&mut self) -> BTreeMap<Key, Option<Scalar>> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Settings))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    return match snapshot.content {
                        Content::Settings(rows) => {
                            rows.into_iter().map(|row| (row.key, row.value)).collect()
                        }
                        other => panic!("{other:?}"),
                    };
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Edits one ordinary setting; the core must take it.
    fn edits_setting(&mut self, key: Key, value: Scalar) {
        self.next_operation += 1;
        let outcome = self.commands(self.next_operation, Command::EditSetting { key, value });
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    }
}

/// The device's legacy settings: three values that the user set, a value the
/// key does not accept, a sidecar of another account's stamp, the Pin scope
/// mirror, and `phi.sync.cursorAccount` naming `owner` when there is one.
fn device_values(owner: Option<&str>) -> Vec<Record> {
    let mut out = vec![
        device_default("alwaysShowURLPath", plist_bool(true)),
        device_default("PhiCurrentThemeId", plist_string("ocean")),
        device_default("layoutMode", plist_string("comfortable")),
        device_default("autoPictureInPictureMode", plist_string("nonsense")),
        device_default("PhiCurrentThemeId.phiSyncTs", plist_int(77)),
        device_default("phi.sync.hasAdopted", plist_bool(true)),
        device_default("PhiPinnedTabScope", plist_string("app")),
    ];
    if let Some(owner) = owner {
        out.push(device_default(
            "phi.sync.cursorAccount",
            plist_string(owner),
        ));
    }
    out
}

/// What a store shows after the import of `device_values`: the device's
/// accepted values, every other key its default.
fn device_settings_shown() -> BTreeMap<Key, Option<Scalar>> {
    phi_core::settings::ALL
        .into_iter()
        .filter(|k| k.ownership() == phi_core::settings::Ownership::Preference)
        .map(|key| {
            let value = match key {
                Key::AlwaysShowURLPath => Some(Scalar::Bool(true)),
                Key::Theme => Some(Scalar::String("ocean".into())),
                Key::LayoutMode => Some(Scalar::String("comfortable".into())),
                _ => key.default_value(),
            };
            (key, value)
        })
        .collect()
}

/// A never-synced legacy store with the device's values, imported.
fn never_synced(owner: Option<&str>, legacy: &Legacy) -> Host {
    let mut records = records_of(legacy);
    records.extend(device_values(owner));
    Host::imported(records)
}

/// The settings entity's tag in the sync service.
fn settings_tag() -> String {
    tag(&entity(EntityKind::Setting(Default::default())))
}

/// The settings of the legacy-shaped account (`legacy_account`), by key,
/// with their stamps.
fn account_settings(sync: &sync_service::Service) -> BTreeMap<String, (Option<Scalar>, i64)> {
    settings_of(sync.entities(commits::Kind::Settings))
}

/// The settings of an account that a device set up (`Host::paired_with`),
/// opened with the key that its recovery code `code` reaches.
fn paired_account_settings(host: &Host, code: &str) -> BTreeMap<String, (Option<Scalar>, i64)> {
    let key = domain_key(host, code);
    settings_of(
        host.sync
            .rows
            .values()
            .filter(|row| row.kind == commits::Kind::Settings && !row.deleted)
            .map(|row| {
                let sealed = commits::encrypted_payload(&row.specifics).unwrap();
                let plain = phi_core::keys::open_symmetric(sealed, &key).unwrap();
                PhiEntity::decode(plain.expose()).unwrap()
            })
            .collect(),
    )
}

fn settings_of(entities: Vec<PhiEntity>) -> BTreeMap<String, (Option<Scalar>, i64)> {
    entities
        .into_iter()
        .flat_map(|e| match e.kind {
            Some(EntityKind::Setting(s)) => s.values,
            _ => unreachable!(),
        })
        .map(|(key, value)| (key, (value.value, value.updated_at_ms)))
        .collect()
}

/// A never-synced store, without an owner of its settings and with another
/// account's: the device's values are in effect after the import, a settings
/// edit is accepted and kept after a remount, and nothing is sent.
#[test]
fn a_never_synced_store_takes_the_device_settings_as_its_first_values() {
    for owner in [None, Some("someone-else")] {
        let mut b = never_synced(owner, &Legacy::default());
        assert_eq!(b.settings(), device_settings_shown(), "{owner:?}");
        b.edits_setting(Key::OpenNewTabPageOnCmdT, Scalar::Bool(false));
        let _ = b.remount();
        let mut shown = device_settings_shown();
        shown.insert(Key::OpenNewTabPageOnCmdT, Some(Scalar::Bool(false)));
        assert_eq!(b.settings(), shown, "{owner:?}");
        assert!(b.sync.deliveries.is_empty());
    }
}

/// The join: the account holds values of some keys (device A edited them);
/// the imported device B holds other values for two of them and values of
/// keys the account lacks, and B's user edited one key before the join.
/// After B's join the account's keys take the account's values on B, B keeps
/// its device values for the others, its edit is published once with an
/// ordinary stamp, and no device value of B reaches the account or A.
#[test]
fn after_a_join_the_account_wins_and_the_device_keeps_the_rest() {
    for owner in [None, Some("someone-else")] {
        let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
        a.edits_setting(Key::Theme, Scalar::String("dusk".into()));
        a.edits_setting(Key::LayoutMode, Scalar::String("performance".into()));
        a.unlocks();
        let a_before = a.settings();
        let mut b = never_synced(owner, &Legacy::default());
        b.edits_setting(Key::SelectionTint, Scalar::Bool(false));
        let _ = b.remount();
        a.hands_over(&mut b);
        let sent_before = committed(&b.sync)
            .get(&settings_tag())
            .copied()
            .unwrap_or(0);
        b.joins_imported(&code);
        b.syncs_cleanly();
        let mut shown = device_settings_shown();
        shown.insert(Key::Theme, Some(Scalar::String("dusk".into())));
        shown.insert(Key::LayoutMode, Some(Scalar::String("performance".into())));
        shown.insert(Key::SelectionTint, Some(Scalar::Bool(false)));
        assert_eq!(b.settings(), shown, "{owner:?}");
        // B's edit once, nothing else of B's.
        assert_eq!(
            committed(&b.sync)[&settings_tag()],
            sent_before + 1,
            "{owner:?}"
        );
        let account = paired_account_settings(&b, &code);
        assert_eq!(
            account.get("PhiCurrentThemeId").map(|v| v.0.clone()),
            Some(Some(Scalar::String("dusk".into())))
        );
        assert_eq!(
            account.get("layoutMode").map(|v| v.0.clone()),
            Some(Some(Scalar::String("performance".into())))
        );
        let (tint, stamp) = account["PhiSelectionTintEnabled"].clone();
        assert_eq!(tint, Some(Scalar::Bool(false)));
        assert!(stamp > 0, "an ordinary stamp, not a seed's: {stamp}");
        for key in [
            "alwaysShowURLPath",
            "autoPictureInPictureMode",
            "openNewTabPageOnCmdT",
        ] {
            assert!(!account.contains_key(key), "{key}: {account:?}");
        }
        // A keeps its own values and takes B's edit only.
        b.hands_over(&mut a);
        a.syncs();
        let mut expected = a_before;
        expected.insert(Key::SelectionTint, Some(Scalar::Bool(false)));
        assert_eq!(a.settings(), expected, "{owner:?}");
    }
}

/// The guest's legacy store (the owner's decision of 2026-12-03 on question
/// 7): imported as a store that never synced, under its own storage ID, with
/// its data and with the device's values as its first values; the device's
/// `phi.sync.cursorAccount` names the account that was signed in before,
/// which is not the guest's. Nothing is sent.
#[test]
fn a_guest_shaped_store_imports_with_its_data_and_its_settings() {
    let mut guest = never_synced(
        Some("signed-in"),
        &Legacy {
            bookmarks: vec![("GuestOnly", "https://guest.example/", None)],
            ..Legacy::default()
        },
    );
    assert_eq!(
        guest.leaf_titles(),
        ["AtRoot", "GuestOnly", "InFolder", "InM6"]
    );
    assert_eq!(guest.pin_family().2, ["ImportedPin"]);
    assert_eq!(guest.settings(), device_settings_shown());
    assert!(guest.sync.deliveries.is_empty());
}

/// The proven path (ruling R6, unchanged): with `phi.sync.cursorAccount`
/// naming the account, a key without a persistent value holds its default as
/// a derived seed (the coordinator's ruling of 2026-12-03), so an edit of it
/// is accepted before the first round and published once, with an ordinary
/// stamp above the account's.
#[test]
fn a_proven_key_without_a_value_is_seeded_and_its_edit_is_published_once() {
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    let mut records = synced_records(&Legacy::default(), &state);
    records.extend(device_settings("account", &sync, false));
    let mut b = imported_in(service, sync, records);
    let shown = b.settings();
    assert_eq!(shown.len(), 11, "{shown:?}");
    assert_eq!(
        shown[&Key::AlwaysShowURLPath],
        Some(Scalar::Bool(false)),
        "the attributed value"
    );
    assert_eq!(
        shown[&Key::SelectionTint],
        Key::SelectionTint.default_value()
    );
    b.edits_setting(Key::SelectionTint, Scalar::Bool(false));
    let sent_before = committed(&b.sync)
        .get(&settings_tag())
        .copied()
        .unwrap_or(0);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed(&b.sync)[&settings_tag()], sent_before + 1);
    let (tint, stamp) = account_settings(&b.sync)["PhiSelectionTintEnabled"].clone();
    assert_eq!(tint, Some(Scalar::Bool(false)));
    assert!(stamp > PUBLISHED, "{stamp}");
    assert_eq!(b.settings()[&Key::SelectionTint], Some(Scalar::Bool(false)));
}
