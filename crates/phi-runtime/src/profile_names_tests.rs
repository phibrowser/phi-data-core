//! The Profile names of a round, through the runtime: a native Profile
//! follows the name that another device gave its Profile of the account, the
//! core renames the loser of two equal names, and a Profile gets back the
//! name that it lost to a suffix of the host.
use super::*;
use phi_core::wire::{EntityKind, Message, PhiEntity, SettingValue, commits};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[path = "bookmark_cloning_round_tests.rs"]
mod bookmark_cloning_round;
#[path = "bookmark_import_round_tests.rs"]
mod bookmark_import_round;
#[path = "profile_deletions_tests.rs"]
mod deletions;
#[path = "folder_bookmarks_round_tests.rs"]
mod folder_bookmarks_round;
#[path = "last_seen_round_tests.rs"]
mod last_seen_round;
#[path = "local_profile_deletion_tests.rs"]
mod local_deletion;
#[path = "local_profile_rename_tests.rs"]
mod local_rename;
#[path = "pin_conversion_round_tests.rs"]
mod pin_conversion_round;
#[path = "pin_import_round_tests.rs"]
mod pin_import_round;
#[path = "replica_runtime_tests.rs"]
mod replicas;
#[path = "row_images_round_tests.rs"]
mod row_images_round;

/// The key of the account's sync data, as the recovery code opens it from
/// what the key service holds.
fn domain_key(host: &Host, code: &str) -> SymmetricKey {
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(host.service.domain.as_ref().unwrap())
        .unwrap();
    let payload = profiles::Payload::open(&sealed, &account_key(host, code)).unwrap();
    SymmetricKey::from_bytes(payload.key().expose()).unwrap()
}

/// The Profiles of the account that the sync service holds: each row with
/// its decoded entity.
fn account_profiles(host: &Host, code: &str) -> Vec<(sync_service::Row, PhiEntity)> {
    let key = domain_key(host, code);
    host.sync
        .rows
        .values()
        .filter(|row| row.kind == commits::Kind::Profile && !row.deleted)
        .map(|row| {
            let sealed = commits::encrypted_payload(&row.specifics).unwrap();
            let plain = phi_core::keys::open_symmetric(sealed, &key).unwrap();
            (row.clone(), PhiEntity::decode(plain.expose()).unwrap())
        })
        .collect()
}

/// The name of a Profile entity.
fn name_of(entity: &PhiEntity) -> String {
    match &entity.kind {
        Some(EntityKind::Profile(profile)) => profile.name.as_ref().unwrap().str().to_owned(),
        other => panic!("{other:?}"),
    }
}

/// The names of the Profiles of the account, sorted.
fn account_names(host: &Host, code: &str) -> Vec<String> {
    let mut names: Vec<String> = account_profiles(host, code)
        .iter()
        .map(|(_, entity)| name_of(entity))
        .collect();
    names.sort();
    names
}

/// Another device of the account renames the Profile of the account with
/// the name `from` to `to`, with an edit stamp of its own clock.
fn peer_renames(host: &mut Host, code: &str, from: &str, to: &str, stamp: i64) {
    let key = domain_key(host, code);
    let (row, mut entity) = account_profiles(host, code)
        .into_iter()
        .find(|(_, entity)| name_of(entity) == from)
        .unwrap();
    let Some(EntityKind::Profile(profile)) = &mut entity.kind else {
        panic!()
    };
    profile.name = Some(SettingValue::string(to, stamp));
    let sealed = phi_core::keys::seal_symmetric(&entity.encode(), &key).unwrap();
    let specifics = commits::specifics(&sealed).unwrap();
    let birthday = host.sync.birthday();
    let request = commits::Request::new(
        &[commits::Entry {
            kind: commits::Kind::Profile,
            tag: &row.tag,
            server_id: Some(&row.id),
            base_version: row.version as i64,
            specifics: Some(&specifics),
            deleted: false,
        }],
        &birthday,
        "peer-device",
    )
    .unwrap();
    host.sync.commit("peer-device", request.body());
    assert_eq!(host.sync.deliveries.last().unwrap().replies[0].code, 1);
}

impl Host {
    /// The names of the native Profiles, in their order.
    fn native_names(&self) -> Vec<String> {
        self.natives
            .as_deref()
            .unwrap()
            .iter()
            .map(|native| native.name.clone())
            .collect()
    }

    /// Mounts anew with a clock that only the test moves, unlocks, and
    /// returns the clock.
    fn remounts_on_test_clock(&mut self) -> Arc<AtomicU64> {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let clock = Arc::new(AtomicU64::new(0));
        let mut config = self.account.config();
        config.probe.clock = Some(clock.clone());
        self.handle = self.runtime.open(config).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        self.unlocks();
        clock
    }

    /// Asks for a round and does everything that follows until nothing more
    /// comes. Returns what the host was asked for and each change that it
    /// was told, in order: a change as `changed` and the number of the
    /// families that it names. With `hold`, the first rename that is no
    /// lookup runs on the host and gets no answer; its token is returned.
    fn round_tells(&mut self, hold: bool) -> (Vec<String>, Option<EffectToken>) {
        self.runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        let mut told = Vec::new();
        let mut held = None;
        loop {
            let event = polled(&self.runtime, self.handle, Duration::from_millis(400));
            match event {
                None => return (told, held),
                Some(Event::Completed {
                    completion: Completion::Sync(_),
                    ..
                }) => {}
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, families }) => {
                    self.revisions.push(revision.get());
                    told.push(format!("changed {}", families.len()));
                }
                Some(Event::Effect {
                    token,
                    effect:
                        Effect::RenameProfile {
                            operation,
                            profile,
                            name,
                            lookup: false,
                            incarnation: None,
                        },
                }) if hold && held.is_none() => {
                    self.renames_profile(operation, &profile, &name);
                    self.renames.push((operation, profile, name, false));
                    self.bound.push(None);
                    told.push(RENAME.to_owned());
                    held = Some(token);
                }
                Some(Event::Effect { token, effect }) => told.extend(self.does(token, effect)),
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// As `round_tells`, without holding anything.
    fn round_asks(&mut self) -> Vec<String> {
        self.round_tells(false).0
    }

    /// The renames that the host was asked for: the Profile, the name and
    /// whether it was a lookup.
    fn asked_renames(&self) -> Vec<(String, String, bool)> {
        self.renames
            .iter()
            .map(|(_, profile, name, lookup)| (profile.as_str().to_owned(), name.clone(), *lookup))
            .collect()
    }
}

/// Where `name` was told first.
fn at(told: &[String], name: &str) -> usize {
    told.iter()
        .position(|told| told == name)
        .unwrap_or_else(|| panic!("{name} in {told:?}"))
}

/// Whether a round published a Profile.
fn publishes_a_profile(told: &[String]) -> bool {
    told.iter()
        .any(|told| told.starts_with("commit") && told.contains("Profile"))
}

#[test]
fn a_profile_that_another_device_renamed_is_renamed_here() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    assert!(host.renames.is_empty());

    // Another device renames the Profile of the account. The next round
    // pulls the name and asks the host to rename the native Profile, before
    // anything is published.
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, RENAME), "{told:?}");
    assert_eq!(
        host.asked_renames(),
        [("Default".to_owned(), "Home".to_owned(), false)]
    );
    assert_eq!(host.native_names(), ["Home"]);
    // The rename changed the Profiles: the host is told before the round
    // asks for anything else.
    assert_eq!(told[at(&told, RENAME) + 1], "changed 1", "{told:?}");
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    // The device follows the account's name and publishes nothing for it.
    assert!(!publishes_a_profile(&told), "{told:?}");
    assert_eq!(account_names(&host, &code), ["Home"]);

    // The next round has nothing to rename.
    let told = host.round_asks();
    assert!(!told.contains(&RENAME.to_owned()), "{told:?}");
    assert_eq!(host.renames.len(), 1);
}

#[test]
fn two_profiles_that_another_device_renamed_are_renamed_in_one_round() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    host.unlocks();
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    peer_renames(&mut host, &code, "Work", "Play", 1);
    // One round renames both native Profiles, one after the other, and then
    // publishes.
    let told = host.round_asks();
    assert_eq!(told.iter().filter(|told| *told == RENAME).count(), 2);
    // The first rename is announced before the second one is asked for.
    assert_eq!(told[at(&told, RENAME) + 1], "changed 1", "{told:?}");
    assert_eq!(host.native_names(), ["Home", "Play"]);
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Home"), ("Profile 1", "Play")])
    );
}

#[test]
fn a_rename_whose_answer_says_nothing_is_asked_about_by_the_next_round() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    // The host renames the Profile, and its answer says nothing. The Store
    // does not take the name for done.
    host.renaming = Renaming::RenamesInSilence;
    host.round_asks();
    assert_eq!(host.native_names(), ["Home"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));

    // The next round asks what the rename did, under its operation, and
    // renames nothing anew. The host's record answers.
    host.renaming = Renaming::Renames;
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, LOOK_UP_RENAME), "{told:?}");
    assert!(!told.contains(&RENAME.to_owned()), "{told:?}");
    assert_eq!(host.renames.len(), 2);
    assert_eq!(host.renames[1].0, host.renames[0].0);
    assert!(host.renames[1].3);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
}

#[test]
fn a_rename_whose_answer_says_nothing_is_asked_about_by_the_next_mount() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    host.renaming = Renaming::RenamesInSilence;
    host.round_asks();
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));

    // The Store's record outlives the mount: the first round of the next
    // mount asks what the rename did, and renames nothing anew.
    host.renaming = Renaming::Renames;
    host.remounts_on_test_clock();
    assert_eq!(host.renames.len(), 2);
    assert_eq!(host.renames[1].0, host.renames[0].0);
    assert!(host.renames[1].3);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
}

#[test]
fn a_rename_without_an_answer_ends_the_round_and_a_later_round_asks_about_it() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    let clock = host.remounts_on_test_clock();
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    // The host renames the Profile, and no answer comes. The round waits
    // for it and publishes nothing.
    let (told, held) = host.round_tells(true);
    let held = held.unwrap();
    assert_eq!(told.last().map(String::as_str), Some(RENAME), "{told:?}");
    assert_eq!(host.native_names(), ["Home"]);

    // While the round waits, a request for a round starts none.
    clock.fetch_add(119_999, Ordering::SeqCst);
    let told = host.round_asks();
    assert!(told.is_empty(), "{told:?}");
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));

    // Two minutes after the rename went out the round gives up on it, and
    // the next round asks what the rename did, under its operation. The
    // host's record answers.
    clock.fetch_add(1, Ordering::SeqCst);
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, LOOK_UP_RENAME), "{told:?}");
    assert!(!told.contains(&RENAME.to_owned()), "{told:?}");
    assert_eq!(host.renames.len(), 2);
    assert_eq!(host.renames[1].0, host.renames[0].0);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    // An answer to the rename that the round gave up names nothing.
    let late = EffectResult::ProfileRenamed(ProfileRename::Renamed {
        profile: local("Default"),
        name: "Home".into(),
    });
    assert_eq!(
        host.runtime.complete_effect(host.handle, held, late),
        Err(Error::UnknownEffect)
    );
}

#[test]
fn a_rename_that_the_host_refuses_is_asked_for_again_by_a_later_round() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    peer_renames(&mut host, &code, "Person 1", "Home", 1);
    // The host refuses the rename. The round asks for it once.
    host.renaming = Renaming::Refuses;
    let told = host.round_asks();
    assert_eq!(
        told.iter().filter(|told| *told == RENAME).count(),
        1,
        "{told:?}"
    );
    assert_eq!(host.native_names(), ["Person 1"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));

    // The next round asks for the rename again, under a new operation, and
    // the host renames the Profile.
    host.renaming = Renaming::Renames;
    let told = host.round_asks();
    assert!(told.contains(&RENAME.to_owned()), "{told:?}");
    assert_eq!(host.renames.len(), 2);
    assert_ne!(host.renames[1].0, host.renames[0].0);
    assert_eq!(host.native_names(), ["Home"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
}

#[test]
fn a_name_that_a_check_finds_taken_lets_the_publication_go_on() {
    // The default Profile of the second device has the name `work`, and its
    // host refuses every rename, so the Profile keeps that name. The native
    // Profile that the second device made for the account's `Work` got a
    // suffix of the host. The Store asks in every round whether that
    // Profile can have its account's name back.
    let (mut second, _first) = Host::another_device_added_refusing("Work", "work");
    second.starts(None);
    assert_eq!(second.native_names(), ["work", "Work (2)"]);

    // A Space that the user makes is published by the next round: the
    // check of the name, which the host answers with the name taken, does
    // not end the publication.
    second.makes_space_in("Default", "Shelf");
    second.checked.clear();
    second.excluded.clear();
    let renames = second.renames.len();
    let told = second.round_asks();
    assert!(told.contains(&"commit Space 1".to_owned()), "{told:?}");
    assert!(at(&told, NAMES) < at(&told, "commit Space 1"), "{told:?}");
    assert_eq!(second.checked, [(vec!["Work".to_owned()], Vec::new())]);
    assert_eq!(second.excluded, [local("Profile 1")]);
    // The Profile is not renamed: only the default Profile, whose rename
    // the host refuses, was asked for.
    assert!(
        second.renames[renames..]
            .iter()
            .all(|(_, profile, _, _)| profile.as_str() == "Default"),
        "{:?}",
        second.renames
    );
    assert_eq!(second.native_names(), ["work", "Work (2)"]);
}

#[test]
fn a_profile_gets_back_the_name_that_it_lost_to_a_suffix() {
    let (mut second, _first) = Host::another_device_added_refusing("Work", "work");
    second.starts(None);
    assert_eq!(second.native_names(), ["work", "Work (2)"]);

    // Once the host renames, the default Profile follows the account's name
    // after the pull, and the name `Work` is free: the publication checks
    // it, with the Profile's own name not taken, and has the Profile renamed
    // back. No name of the account changes.
    second.renaming = Renaming::Renames;
    let renames = second.renames.len();
    let told = second.round_asks();
    assert_eq!(
        second.asked_renames()[renames..],
        [
            ("Default".to_owned(), "Person 1".to_owned(), false),
            ("Profile 1".to_owned(), "Work".to_owned(), false)
        ]
    );
    assert!(at(&told, RENAME) < at(&told, NAMES), "{told:?}");
    assert_eq!(second.native_names(), ["Person 1", "Work"]);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Person 1"), ("Profile 1", "Work")])
    );
    assert!(!publishes_a_profile(&told), "{told:?}");

    // The next round has nothing to check or rename.
    let told = second.round_asks();
    assert!(!told.contains(&NAMES.to_owned()), "{told:?}");
    assert!(!told.contains(&RENAME.to_owned()), "{told:?}");
}

#[test]
fn two_profiles_with_one_name_are_told_apart_and_the_account_has_both_names() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    host.unlocks();
    // Another device renames the default Profile of the account to `Work`,
    // with an edit later than the name of the other Profile.
    peer_renames(&mut host, &code, "Person 1", "Work", 1);
    // The default Profile follows the name, and the host gives it a suffix.
    // The round renames a native Profile once at most, and publishes no
    // name.
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, RENAME), "{told:?}");
    assert_eq!(
        host.asked_renames(),
        [("Default".to_owned(), "Work".to_owned(), false)]
    );
    assert!(!publishes_a_profile(&told), "{told:?}");
    assert_eq!(host.native_names(), ["Work (2)", "Work"]);
    assert_eq!(account_names(&host, &code), ["Work", "Work"]);

    // The Profile has the later name of the two, so the next round has the
    // core rename it: the host keeps the name with the suffix, and the
    // round publishes the new name of the Profile of the account.
    let told = host.round_asks();
    assert_eq!(
        host.asked_renames()[1..],
        [("Default".to_owned(), "Work (2)".to_owned(), false)]
    );
    assert!(
        at(&told, RENAME) < at(&told, "commit Profile 1"),
        "{told:?}"
    );
    assert_eq!(host.native_names(), ["Work (2)", "Work"]);
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Work (2)"), ("Profile 1", "Work")])
    );
    assert_eq!(account_names(&host, &code), ["Work", "Work (2)"]);

    // The next round has nothing to rename or publish.
    let told = host.round_asks();
    assert!(!told.contains(&RENAME.to_owned()), "{told:?}");
    assert!(!publishes_a_profile(&told), "{told:?}");
}

/// As `a_profile_gets_back_the_name_that_it_lost_to_a_suffix`, on a device
/// that keeps a device-only Profile (`docs/sync-design.md`, "Device-only
/// Profiles"): the host's answer to the check lists it, and the Profile
/// still gets its name back. (Before the correction the check was refused
/// as stale in every round and the suffix stayed.)
#[test]
fn a_profile_gets_back_its_name_beside_a_device_only_profile() {
    let (mut second, _first) = Host::another_device_added_refusing("Work", "work");
    second.keeps_device_only("Agents");
    second.starts(None);
    assert_eq!(second.native_names(), ["work", "Agents", "Work (2)"]);
    second.renaming = Renaming::Renames;
    let renames = second.renames.len();
    let told = second.round_asks();
    assert_eq!(
        second.asked_renames()[renames..],
        [
            ("Default".to_owned(), "Person 1".to_owned(), false),
            ("Profile 2".to_owned(), "Work".to_owned(), false)
        ]
    );
    // The rename back follows the check.
    assert!(
        told.iter().rposition(|asked| asked == RENAME) > Some(at(&told, NAMES)),
        "{told:?}"
    );
    assert_eq!(second.native_names(), ["Person 1", "Agents", "Work"]);
    let told = second.round_asks();
    assert!(!told.contains(&NAMES.to_owned()), "{told:?}");
}
