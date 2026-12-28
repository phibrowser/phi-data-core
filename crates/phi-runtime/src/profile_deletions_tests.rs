//! The deletions of native Profiles in a round, through the runtime: a
//! Profile that another device deleted leaves this device, unless the Store
//! defers or keeps it. Another device deletes a Profile and its Spaces by
//! deleting commits to the sync service model.
use super::*;
#[path = "profile_out_of_account_tests.rs"]
mod profile_out_of_account_tests;

/// The entities of one kind that the sync service holds, each with its row.
fn account_entities(
    host: &Host,
    code: &str,
    kind: commits::Kind,
) -> Vec<(sync_service::Row, PhiEntity)> {
    let key = domain_key(host, code);
    host.sync
        .rows
        .values()
        .filter(|row| row.kind == kind && !row.deleted)
        .map(|row| {
            let sealed = commits::encrypted_payload(&row.specifics).unwrap();
            let plain = phi_core::keys::open_symmetric(sealed, &key).unwrap();
            (row.clone(), PhiEntity::decode(plain.expose()).unwrap())
        })
        .collect()
}

/// The name of an entity of the account.
fn entity_name(entity: &PhiEntity) -> String {
    match &entity.kind {
        Some(EntityKind::Profile(profile)) => profile.name.as_ref().unwrap().str().to_owned(),
        Some(EntityKind::Space(space)) => space.name.as_ref().unwrap().str().to_owned(),
        other => panic!("{other:?}"),
    }
}

/// Another device deletes the Profile of the account with the name
/// `profile`, and the Spaces with these names: the sync service holds their
/// tombstones.
fn peer_deletes(host: &mut Host, code: &str, profile: &str, spaces: &[&str]) {
    let mut tags = Vec::new();
    for (kind, names) in [
        (commits::Kind::Profile, vec![profile]),
        (commits::Kind::Space, spaces.to_vec()),
    ] {
        for (row, entity) in account_entities(host, code, kind) {
            if names.contains(&entity_name(&entity).as_str()) {
                tags.push(row.tag);
            }
        }
    }
    assert_eq!(tags.len(), 1 + spaces.len());
    for tag in tags {
        host.sync.tombstone(&tag);
    }
}

impl Host {
    /// A paired device with the Profiles `Person 1` and `Work`, ready, whose
    /// Space `Desk` in `Work` is published. Returns it and its recovery code.
    fn with_work() -> (Self, String) {
        let (mut host, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
        host.unlocks();
        host.makes_space_in("Profile 1", "Desk");
        let told = host.round_asks();
        assert!(told.contains(&"commit Space 1".to_owned()), "{told:?}");
        (host, code)
    }

    /// The deletions that the host was asked for: the Profile and whether
    /// it was a lookup.
    fn asked_deletions(&self) -> Vec<(String, bool)> {
        self.deletions
            .iter()
            .map(|(_, profile, lookup)| (profile.as_str().to_owned(), *lookup))
            .collect()
    }
}

impl Host {
    /// As `round_asks`, but the first deletion that is no lookup runs on
    /// the host and gets no answer; its token is returned.
    fn round_holding_a_deletion(&mut self) -> (Vec<String>, Option<EffectToken>) {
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
                        Effect::DeleteProfile {
                            operation,
                            profile,
                            incarnation,
                            lookup: false,
                        },
                }) if held.is_none() => {
                    assert!(self.deletes_profile(operation, &profile, incarnation));
                    self.deletions.push((operation, profile, false));
                    told.push(DELETE.to_owned());
                    held = Some(token);
                }
                Some(Event::Effect { token, effect }) => told.extend(self.does(token, effect)),
                Some(other) => panic!("{other:?}"),
            }
        }
    }
}

/// How often `name` was told.
fn count(told: &[String], name: &str) -> usize {
    told.iter().filter(|told| *told == name).count()
}

#[test]
fn a_profile_that_another_device_deleted_leaves_this_device() {
    let (mut host, code) = Host::with_work();
    // ABI 1.39: the Profile's passphrase is handed out while it is there.
    let (answer, secret) = chromium_passphrase(&host.runtime, host.handle, host.store, "Profile 1");
    assert!(
        matches!(answer, crate::ChromiumPassphrase::Ready { .. }),
        "{answer:?}"
    );
    assert_eq!(secret.map(|secret| secret.len()), Some(64));
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    keys_notices();
    // The round takes the windows off the deleted Space, then has the host
    // observe the Profile and delete it, before the renames and the
    // publication. Each step that wrote is announced before the next one.
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, HIDE_SPACE), "{told:?}");
    assert!(
        at(&told, HIDE_SPACE) < at(&told, OBSERVE_PROFILE),
        "{told:?}"
    );
    assert!(at(&told, OBSERVE_PROFILE) < at(&told, DELETE), "{told:?}");
    assert_eq!(
        told[at(&told, OBSERVE_PROFILE) + 1],
        "changed 6",
        "{told:?}"
    );
    assert_eq!(told[at(&told, DELETE) + 1], "changed 6", "{told:?}");
    assert_eq!(host.asked_deletions(), [("Profile 1".to_owned(), false)]);
    // The Profile, its row and its Space are gone, and the host's list is
    // one shorter. The device publishes nothing for the Profile.
    assert_eq!(host.native_names(), ["Person 1"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(host.space_names(), ["Default"]);
    assert!(!publishes_a_profile(&told), "{told:?}");
    // ABI 1.39: the deletion is told, and the Profile has no passphrase.
    assert!(keys_notices() > 0);
    let (answer, secret) = chromium_passphrase(&host.runtime, host.handle, host.store, "Profile 1");
    assert_eq!(answer, crate::ChromiumPassphrase::Unmapped);
    assert_eq!(secret, None);

    // The next round asks for nothing more.
    let told = host.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert_eq!(host.deletions.len(), 1);
}

#[test]
fn two_profiles_that_another_device_deleted_leave_in_two_rounds() {
    let (mut host, code) = Host::paired_with(&[
        ("Default", "Person 1"),
        ("Profile 1", "Work"),
        ("Profile 2", "Play"),
    ]);
    host.unlocks();
    peer_deletes(&mut host, &code, "Work", &[]);
    peer_deletes(&mut host, &code, "Play", &[]);
    // A deletion that completed changes the mappings, and the Store admits
    // no other review in the same round: one round deletes one Profile, and
    // the next round the other.
    for left in [2, 1] {
        let told = host.round_asks();
        assert_eq!(count(&told, OBSERVE_PROFILE), 1, "{told:?}");
        assert_eq!(count(&told, DELETE), 1, "{told:?}");
        assert_eq!(host.native_names().len(), left);
    }
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

#[test]
fn a_deletion_waits_while_an_import_runs_and_happens_when_it_ends() {
    let (mut host, code) = Host::with_work();
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    // An import into a Space of the Profile runs: the round observes the
    // Profile and deletes nothing, also in the next round.
    host.importing = true;
    for _ in 0..2 {
        let told = host.round_asks();
        assert_eq!(count(&told, OBSERVE_PROFILE), 1, "{told:?}");
        assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
        assert_eq!(
            host.profile_rows(),
            rows(&[("Default", "Person 1"), ("Profile 1", "Work")])
        );
    }
    // The import ended: the next round deletes the Profile.
    host.importing = false;
    let told = host.round_asks();
    assert!(at(&told, OBSERVE_PROFILE) < at(&told, DELETE), "{told:?}");
    assert_eq!(host.native_names(), ["Person 1"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

#[test]
fn a_profile_that_the_host_does_not_delete_three_times_is_kept() {
    let (mut host, code) = Host::with_work();
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    host.deleting = Deleting::Refuses;
    // Each of three rounds observes the Profile and asks for its deletion
    // once, and the host deletes nothing. The deleted Space is hidden in the
    // first of them.
    for round in 0..3 {
        let told = host.round_asks();
        assert_eq!(count(&told, OBSERVE_PROFILE), 1, "{round}: {told:?}");
        assert_eq!(count(&told, DELETE), 1, "{round}: {told:?}");
        // What the refusal wrote is announced before anything else.
        assert_eq!(told[at(&told, DELETE) + 1], "changed 6", "{told:?}");
        assert_eq!(
            host.profile_rows(),
            rows(&[("Default", "Person 1"), ("Profile 1", "Work")]),
            "{round}"
        );
        // After the third refusal the Store keeps the Profile, and the same
        // round publishes it again: the account has it once more.
        assert_eq!(publishes_a_profile(&told), round == 2, "{round}: {told:?}");
    }
    assert_eq!(host.deletions.len(), 3);
    assert_eq!(host.native_names(), ["Person 1", "Work"]);
    assert_eq!(account_names(&host, &code), ["Person 1", "Work"]);
    assert_eq!(host.space_names(), ["Default"]);

    // A later round asks for nothing about it.
    let told = host.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert_eq!(host.deletions.len(), 3);
}

#[test]
fn a_deletion_without_an_answer_is_asked_about_by_the_next_round_and_never_run_twice() {
    let (mut host, code) = Host::with_work();
    let clock = host.remounts_on_test_clock();
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    // The host deletes the Profile, and no answer comes.
    let (told, held) = host.round_holding_a_deletion();
    let held = held.unwrap();
    assert_eq!(told.last().map(String::as_str), Some(DELETE), "{told:?}");
    assert_eq!(host.native_names(), ["Person 1"]);

    // Two minutes after the deletion went out the round gives up on it,
    // and the next round asks what the deletion did, under its operation.
    // The host's record answers, and nothing is deleted anew.
    clock.fetch_add(119_999, Ordering::SeqCst);
    assert!(host.round_asks().is_empty());
    clock.fetch_add(1, Ordering::SeqCst);
    let told = host.round_asks();
    assert!(at(&told, "pull") < at(&told, LOOK_UP_DELETE), "{told:?}");
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert_eq!(host.deletions.len(), 2);
    assert_eq!(host.deletions[1].0, host.deletions[0].0);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(host.space_names(), ["Default"]);
    assert_eq!(
        host.runtime.complete_effect(
            host.handle,
            held,
            EffectResult::ProfileDeleted(NativeResult::Deleted)
        ),
        Err(Error::UnknownEffect)
    );
}

#[test]
fn a_deletion_whose_answer_says_nothing_is_asked_about_by_the_next_mount() {
    let (mut host, code) = Host::with_work();
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    host.deleting = Deleting::DeletesInSilence;
    let told = host.round_asks();
    assert_eq!(count(&told, DELETE), 1, "{told:?}");
    assert_eq!(host.native_names(), ["Person 1"]);
    // The Store does not take the deletion for done: the Profile keeps its
    // row until the host says what the deletion did.
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Person 1"), ("Profile 1", "Work")])
    );

    // The first round of the next mount asks what the deletion did, and
    // deletes nothing anew.
    host.deleting = Deleting::Deletes;
    host.remounts_on_test_clock();
    assert_eq!(
        host.asked_deletions(),
        [
            ("Profile 1".to_owned(), false),
            ("Profile 1".to_owned(), true)
        ]
    );
    assert_eq!(host.deletions[1].0, host.deletions[0].0);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(host.space_names(), ["Default"]);
}

#[test]
fn a_profile_that_is_absent_on_this_device_is_done_without_a_deletion() {
    let (mut host, code) = Host::with_work();
    peer_deletes(&mut host, &code, "Work", &["Desk"]);
    // The Profile leaves the device outside the core after the round's
    // native list and before the host observes it: the host knows its
    // incarnation and that it exists no more.
    host.vanishing = Some(local("Profile 1"));
    let told = host.round_asks();
    assert!(told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert!(host.deletions.is_empty(), "{told:?}");
    assert_eq!(
        told[at(&told, OBSERVE_PROFILE) + 1],
        "changed 6",
        "{told:?}"
    );
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(host.space_names(), ["Default"]);
    assert!(!publishes_a_profile(&told), "{told:?}");
}

#[test]
fn the_default_profile_is_never_deleted() {
    let (mut host, code) = Host::with_work();
    peer_deletes(&mut host, &code, "Person 1", &[]);
    // The round observes the default Profile, and the Store keeps it: no
    // deletion is asked for, and the same round publishes the Profile again.
    let told = host.round_asks();
    assert_eq!(count(&told, OBSERVE_PROFILE), 1, "{told:?}");
    assert!(host.deletions.is_empty(), "{told:?}");
    assert!(publishes_a_profile(&told), "{told:?}");
    assert_eq!(host.native_names(), ["Person 1", "Work"]);
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Person 1"), ("Profile 1", "Work")])
    );
    assert_eq!(account_names(&host, &code), ["Person 1", "Work"]);
    // A later round asks for nothing about it.
    let told = host.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
}

/// M5 slice K3, D(3) (the coordinator's decision Q5, 2026-11-19). Old: the
/// account's tombstone of a Profile that had left this device outside the
/// core was never reviewed (the Store wanted the Profile available), so it
/// waited for good. New: the round completes the deletion here at once,
/// without asking the host to observe or delete anything, and publishes
/// nothing for it.
#[test]
fn a_profile_that_left_this_device_before_the_account_deleted_it_is_done_without_the_host() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    host.unlocks();
    // The device loses Profile 1 outside the core; a round follows the list
    // and marks it absent.
    host.natives
        .as_mut()
        .unwrap()
        .retain(|native| native.id.as_str() != "Profile 1");
    host.round_asks();
    assert_eq!(host.profile_rows().len(), 2);
    peer_deletes(&mut host, &code, "Work", &[]);
    let told = host.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert!(host.deletions.is_empty(), "{told:?}");
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert!(!publishes_a_profile(&told), "{told:?}");
    // The next round asks for nothing more.
    let told = host.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert!(host.deletions.is_empty());
}
