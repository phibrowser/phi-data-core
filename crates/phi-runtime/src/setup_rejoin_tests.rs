//! Finding V5 of the first run on a real device (2026-11-24): a device that
//! a cleanup of the sync setup left with rows that an earlier enrollment had
//! landed sets sync up again, and its rounds sync. The cleanup takes every
//! identity and keeps the rows; a Bookmark that the device had pulled kept
//! the local ID that the landing derives from its identity, so the landing of
//! the same Bookmark after the new pairing refused every page
//! (`RecoveryRequired`, which the host saw as `unnamedFailure`).
use super::*;
use crate::{
    CleanupMode, CleanupOutcome, SpaceChoice, SyncCleanup, SyncDemand, SyncReport, SyncRequest,
};
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::{EmptyTitle, SpaceRef},
    pins,
};

#[path = "setup_first_again_tests.rs"]
mod first_again;
#[path = "import_join_tests.rs"]
mod import_join;

/// How the device that sets sync up again pairs.
#[derive(Clone, Copy, Debug)]
enum Method {
    /// The merge, with each Space of the device standing for the account's
    /// Space of its name.
    Merge,
    /// "Use your account's data".
    Replace,
}

impl Host {
    /// Makes a bookmark at the root of a Space of the default Profile.
    fn makes_bookmark(&mut self, space: SpaceRef, title: &str) {
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized(format!("https://{}.example/", title.to_lowercase())),
                title: Some(title.into()),
                empty_title: EmptyTitle::Preserve,
                secondary: None,
                assets: [None, None],
                destination: Destination {
                    owner: TreeOwner {
                        profile: default_profile(),
                        space,
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        );
        assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
    }

    /// The Pins as this device reads them, with their scope and generation.
    fn pin_family(&mut self) -> (pins::Scope, phi_core::ids::Generation, Vec<String>) {
        let (scope, generation, rows) = self.pin_rows();
        let mut titles: Vec<_> = rows.into_iter().map(|row| row.1).collect();
        titles.sort();
        (scope, generation, titles)
    }

    /// The Pins in their order: local ID, title, split partner and layout.
    #[allow(clippy::type_complexity)]
    fn pin_rows(
        &mut self,
    ) -> (
        pins::Scope,
        phi_core::ids::Generation,
        Vec<(
            phi_core::ids::LocalTabId,
            String,
            Option<phi_core::ids::LocalTabId>,
            Option<String>,
        )>,
    ) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Pins {
                        scope,
                        generation,
                        pins,
                        ..
                    } => {
                        let rows = pins
                            .into_iter()
                            .map(|pin| (pin.id, pin.title, pin.partner, pin.layout))
                            .collect();
                        return (scope, generation, rows);
                    }
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Pins a page in the default Space, whatever the scope.
    fn makes_pin(&mut self, title: &str) {
        self.makes_pins(&[title], None);
    }

    /// The owner of the Pins of the default Space under the current scope,
    /// with the scope's generation.
    fn pin_owner(&mut self) -> (pins::Owner, phi_core::ids::Generation) {
        let (scope, generation, _) = self.pin_family();
        let profile = default_profile();
        let owner = match scope {
            pins::Scope::App => pins::Owner::App,
            pins::Scope::Profile => pins::Owner::Profile(profile),
            pins::Scope::Space => pins::Owner::Space {
                profile,
                space: SpaceRef::Default,
            },
        };
        (owner, generation)
    }

    /// Pins pages in one batch; with `layout`, the two pages are one split
    /// pair of that layout.
    fn makes_pins(&mut self, titles: &[&str], layout: Option<&str>) {
        let (owner, generation) = self.pin_owner();
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreatePins(pins::Create {
                owner,
                scope_generation: generation,
                entries: titles
                    .iter()
                    .enumerate()
                    .map(|(index, title)| pins::NewPin {
                        panes: Vec::new(),
                        title: (*title).into(),
                        url: UrlInput::UserText(format!("{}.example", title.to_lowercase())),
                        partner: layout.map(|_| 1 - index),
                        layout: layout.map(str::to_owned),
                    })
                    .collect(),
                index: None,
            }),
        );
        assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
    }

    /// Moves the Pin titled `title` to the first place.
    fn moves_pin_first(&mut self, title: &str) {
        let (owner, generation) = self.pin_owner();
        let id = self.pin_id(title);
        self.next_operation += 1;
        let moved = self.commands(
            self.next_operation,
            Command::TransferPin(pins::TransferRequest {
                transfer: pins::Transfer {
                    id,
                    source: owner.clone(),
                    target: owner,
                    partner_hint: None,
                    index: 0,
                    index_includes_source: true,
                },
                scope_generation: generation,
            }),
        );
        assert!(!matches!(moved, Outcome::Rejected { .. }), "{moved:?}");
    }

    /// Sets the layout of the split pair whose first Pin is titled `title`.
    fn sets_pair_layout(&mut self, title: &str, layout: &str) {
        let (owner, generation) = self.pin_owner();
        let (_, _, rows) = self.pin_rows();
        let row = rows.iter().find(|row| row.1 == title).unwrap();
        self.next_operation += 1;
        let set = self.commands(
            self.next_operation,
            Command::SetPinSplit(pins::SetPinSplit {
                id: row.0.clone(),
                owner,
                scope_generation: generation,
                partner: row.2.clone(),
                layout: phi_core::bookmarks::editing::Patch::Set(layout.into()),
                panes: Vec::new(),
            }),
        );
        assert!(!matches!(set, Outcome::Rejected { .. }), "{set:?}");
    }

    /// Gives the Pin titled `title` the synced title `to`.
    fn renames_pin(&mut self, title: &str, to: &str) {
        let (owner, generation) = self.pin_owner();
        let id = self.pin_id(title);
        self.next_operation += 1;
        let edited = self.commands(
            self.next_operation,
            Command::EditPin(pins::Edit {
                id,
                owner,
                scope_generation: generation,
                title: Some(to.into()),
                url: None,
            }),
        );
        assert!(!matches!(edited, Outcome::Rejected { .. }), "{edited:?}");
    }

    /// Makes a URL rule for `host` in the default Space.
    fn makes_rule(&mut self, host: &str) {
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::EditRules(phi_core::rules::Request {
                creates: vec![phi_core::rules::Create {
                    content: phi_core::rules::Content {
                        host: host.into(),
                        path: Some("/".into()),
                        ask: true,
                    },
                    target: phi_core::rules::Target::Default,
                    index: None,
                }],
                ..Default::default()
            }),
        );
        assert!(!matches!(made, Outcome::Rejected { .. }), "{made:?}");
    }

    /// The hosts of the live URL rules, sorted.
    fn rule_hosts(&mut self) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Rules))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Rules(rules) => {
                        let mut hosts: Vec<_> = rules.into_iter().map(|rule| rule.host).collect();
                        hosts.sort();
                        return hosts;
                    }
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The local ID of the only Pin titled `title`.
    fn pin_id(&mut self, title: &str) -> phi_core::ids::LocalTabId {
        let (_, _, rows) = self.pin_rows();
        let ids: Vec<_> = rows.into_iter().filter(|row| row.1 == title).collect();
        assert_eq!(ids.len(), 1, "{title}");
        ids[0].0.clone()
    }

    /// The titles of the Pins in their order.
    fn pin_order(&mut self) -> Vec<String> {
        self.pin_rows().2.into_iter().map(|row| row.1).collect()
    }

    /// Runs a cleanup of the sync setup to its end. A cleanup tells the host
    /// that sync stopped.
    fn cleans_up(&mut self, mode: CleanupMode) -> CleanupOutcome {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::SyncCleanup {
                    store: self.store,
                    mode,
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                Event::Completed {
                    ticket: answered,
                    completion: Completion::SyncCleanup(SyncCleanup { outcome, .. }),
                } if answered == ticket => return outcome,
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Unlocks sync and does everything that the startup and the rounds ask
    /// for, however the rounds end. Returns the commands of the protocol.
    fn unlocks_any(&mut self) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(start),
                } if answered == ticket => {
                    assert_eq!(start, UnlockStart::Started);
                    return self.settles();
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Asks for a round and does everything until nothing more comes,
    /// however the round ends. Returns the commands of the protocol.
    fn syncs_any(&mut self) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        let mut commands = std::mem::take(&mut self.meanwhile);
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Sync(request),
                } if answered == ticket => {
                    assert_eq!(request, SyncRequest::Requested);
                    commands.extend(self.settles());
                    return commands;
                }
                Event::Effect { token, effect } => {
                    if let Some(name) = self.does(token, effect)
                        && (name == "pull" || name.starts_with("commit"))
                    {
                        commands.push(name);
                    }
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The titles of the bookmarks that are no folder, sorted.
    fn leaf_titles(&mut self) -> Vec<String> {
        let mut titles: Vec<_> = self
            .bookmark_rows()
            .into_iter()
            .filter(|row| !row.folder)
            .map(|row| row.title)
            .collect();
        titles.sort();
        titles
    }

    /// The local IDs of the bookmarks titled `title`.
    fn bookmark_ids(&mut self, title: &str) -> Vec<String> {
        self.bookmark_rows()
            .into_iter()
            .filter(|row| row.title == title)
            .map(|row| row.id.as_str().to_owned())
            .collect()
    }

    /// Joins the account again with its recovery code, registers, and pairs
    /// by `method`.
    fn sets_up_again(&mut self, code: &str, method: Method) {
        assert_eq!(self.joins(code).1, Join::Joined);
        assert_eq!(self.registers_device().1, DeviceRegistration::Registered);
        let view = self.views();
        match method {
            Method::Merge => {
                let spaces = view
                    .spaces
                    .iter()
                    .map(|space| {
                        let account = view
                            .account_spaces
                            .iter()
                            .find(|other| other.name == space.name)
                            .unwrap();
                        (space.id.clone(), SpaceChoice::Existing(account.id.clone()))
                    })
                    .collect();
                let choices = PairingChoices {
                    spaces,
                    ..PairingChoices::default()
                };
                assert_eq!(self.pairs(Some(choices)).1, Pairing::Paired);
            }
            Method::Replace => {
                let removed: Vec<String> = self
                    .plan()
                    .removed_profiles
                    .iter()
                    .map(|profile| profile.as_str().to_owned())
                    .collect();
                let shown: Vec<&str> = removed.iter().map(String::as_str).collect();
                assert!(matches!(
                    self.replaces(70, &shown),
                    LocalReplacement::Replaced { .. }
                ));
                self.views();
                assert_eq!(self.pairs(None).1, Pairing::Paired);
            }
        }
    }
}

/// The last report of the reduced status that the host was told since the
/// last call.
fn last_report() -> Option<SyncReport> {
    reports().last().copied()
}

/// The account of the run on the real device: device A made a bookmark in
/// its default Space and a Space Work with a bookmark; device B joined and
/// pulled them. When `pulled`, B made a bookmark in Work, which A pulled, so
/// that A holds a bookmark row whose local ID was derived from its identity;
/// with `pin`, B also pinned a page, which A pulled. Returns the two devices
/// and the recovery code.
fn account(pulled: bool, pin: bool) -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_bookmark(SpaceRef::Default, "One");
    let work = a.makes_space("Work");
    a.makes_bookmark(SpaceRef::Space(work), "InWork");
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.leaf_titles(), ["InWork", "One"]);
    if pulled {
        let work_of_b = b
            .bookmark_rows()
            .into_iter()
            .find(|row| row.title == "InWork")
            .map(|row| row.owner.space)
            .unwrap();
        b.makes_bookmark(work_of_b, "FromDeviceB");
        if pin {
            b.makes_pin("PinnedOnB");
        }
        b.syncs();
        b.hands_over(&mut a);
        a.syncs();
        let ids = a.bookmark_ids("FromDeviceB");
        assert_eq!(ids.len(), 1);
        assert!(ids[0].starts_with("phi-bookmark-sync-v1-"), "{ids:?}");
    } else {
        b.hands_over(&mut a);
    }
    (a, b, code)
}

/// Unlocks the device that set sync up again and runs one more round:
/// each must end without a problem, and the second pulls nothing new.
fn syncs_after_setup(a: &mut Host) {
    reports();
    let first = a.unlocks_any();
    let report = last_report().unwrap();
    assert_eq!(
        (report.problem, report.failed_rounds),
        (None, 0),
        "{first:?} {report:?}"
    );
    assert!(report.last_success_ms.is_some());
    let second = a.syncs_any();
    assert_eq!(second, ["pull"]);
    if let Some(report) = last_report() {
        assert_eq!((report.problem, report.failed_rounds), (None, 0));
    }
}

/// Removes this device, which must succeed.
fn removed(a: &mut Host) {
    assert_eq!(
        a.cleans_up(CleanupMode::RemoveThisDevice),
        CleanupOutcome::DeviceRemoved
    );
}

/// The run of finding V5: A, which holds a bookmark and a Pin pulled from
/// B, removes itself, joins again and merges, with its Work standing for the
/// account's.
#[test]
fn a_removed_device_that_held_pulled_rows_merges_again_and_syncs() {
    let (mut a, mut b, code) = account(true, true);
    assert_eq!(a.pin_family().2, ["PinnedOnB"]);
    removed(&mut a);
    // The removal kept the rows and their local IDs.
    let kept = a.bookmark_ids("FromDeviceB");
    assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);

    // Option B (the owner's decision of 2026-11-25): the first replay after
    // the pairing matched every kept row to the account's copy, so each
    // bookmark is there once, in its kept row.
    assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(a.bookmark_ids("FromDeviceB"), kept);
    // The kept Space that the pairing matched stands for the account's: once.
    let names = a.space_names();
    assert_eq!(
        names.iter().filter(|name| *name == "Work").count(),
        1,
        "{names:?}"
    );
    // The kept Pin and the account's copy of its lineage hold the same
    // content: they are one Pin, in the kept row, with no repair case (the
    // owner's rule of 2026-11-25 for Pins).
    let pin = a.pin_id("PinnedOnB");
    assert_eq!(a.pin_family().2, ["PinnedOnB"]);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.pin_id("PinnedOnB"), pin);

    // A published nothing new: B holds each bookmark and the Pin once.
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(b.pin_family().2, ["PinnedOnB"]);
    let names = b.space_names();
    assert_eq!(
        names.iter().filter(|name| *name == "Work").count(),
        1,
        "{names:?}"
    );
    // Nothing waits for a decision, so a following removal is admitted.
    b.hands_over(&mut a);
    removed(&mut a);
}

/// A device that holds only rows that it made itself: its kept rows are
/// matched as well.
#[test]
fn a_removed_device_that_held_only_its_own_rows_merges_again_and_syncs() {
    let (mut a, mut b, code) = account(false, false);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.leaf_titles(), ["InWork", "One"]);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.leaf_titles(), ["InWork", "One"]);
}

/// "Use your account's data" after the removal removes the kept rows before
/// the pairing, so nothing holds a derived ID when the account's land, and
/// no Pin meets a kept copy.
#[test]
fn a_removed_device_that_held_pulled_rows_replaces_its_data_and_syncs() {
    let (mut a, _b, code) = account(true, true);
    removed(&mut a);
    a.sets_up_again(&code, Method::Replace);
    syncs_after_setup(&mut a);
    assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(a.pin_family().2, ["PinnedOnB"]);
    assert!(a.repair_cases().is_empty());
}

/// The reconfiguration keeps the device registered and takes the same
/// identities as the removal: the merge after it matches the kept rows.
#[test]
fn a_reconfigured_device_that_held_pulled_rows_merges_again_and_syncs() {
    let (mut a, _b, code) = account(true, false);
    assert_eq!(
        a.cleans_up(CleanupMode::Reconfigure),
        CleanupOutcome::Reconfigured
    );
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
}

/// A second removal and merge: still once, in the same kept row.
#[test]
fn a_device_removed_twice_merges_again_and_syncs() {
    let (mut a, mut b, code) = account(true, false);
    let kept = a.bookmark_ids("FromDeviceB");
    for round in 1..=2 {
        removed(&mut a);
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup(&mut a);
        assert_eq!(a.bookmark_ids("FromDeviceB"), kept, "{round}");
        assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"], "{round}");
    }
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
}

/// What changed while the device was unpaired. A bookmark whose title was
/// edited on the device keeps its URL, so it is matched, and the newer edit
/// wins by the accepted merge of the edit stamps and reaches the account. A
/// bookmark that the other device deleted meanwhile has no copy in the
/// account: the kept row is matched to nothing and is published as a new
/// bookmark, so it comes back. A bookmark made while unpaired is published
/// once.
#[test]
fn what_changed_while_unpaired_is_merged_by_the_accepted_rules() {
    let (mut a, mut b, code) = account(true, false);
    removed(&mut a);
    a.hands_over(&mut b);
    let doomed = b
        .bookmark_rows()
        .into_iter()
        .find(|row| row.title == "InWork")
        .unwrap();
    b.next_operation += 1;
    let deleted = run(
        &b.runtime,
        b.handle,
        b.store,
        b.next_operation,
        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
            selection: phi_core::bookmarks::movement::Selection::new(vec![doomed.id]).unwrap(),
            owner: doomed.owner,
        }),
    );
    assert!(!matches!(deleted, Outcome::Rejected { .. }), "{deleted:?}");
    b.syncs();
    assert_eq!(b.leaf_titles(), ["FromDeviceB", "One"]);
    b.hands_over(&mut a);
    let one = a
        .bookmark_rows()
        .into_iter()
        .find(|row| row.title == "One")
        .unwrap()
        .id;
    a.renames_bookmark(&one, "One edited");
    a.makes_bookmark(SpaceRef::Default, "MadeWhileUnpaired");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    let expected = ["FromDeviceB", "InWork", "MadeWhileUnpaired", "One edited"];
    assert_eq!(a.leaf_titles(), expected);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.leaf_titles(), expected);
}

impl Host {
    /// Renames a bookmark at the root of the default Space.
    fn renames_bookmark(&mut self, id: &phi_core::ids::LocalTabId, title: &str) {
        self.next_operation += 1;
        let renamed = self.commands(
            self.next_operation,
            Command::RenameBookmark(phi_core::commands::RenameBookmark {
                id: id.clone(),
                profile: default_profile(),
                space: SpaceRef::Default,
                title: title.into(),
                empty_title: EmptyTitle::Preserve,
            }),
        );
        assert!(!matches!(renamed, Outcome::Rejected { .. }), "{renamed:?}");
    }
}

/// The matching ends with the first replay after the pairing: a lookalike
/// that the device makes later stays a bookmark of its own, as in a store
/// that never had a cleanup.
#[test]
fn a_lookalike_made_after_the_first_replay_stays_distinct() {
    let (mut a, mut b, code) = account(false, false);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    a.hands_over(&mut b);
    b.makes_bookmark(SpaceRef::Default, "Late");
    b.syncs();
    b.hands_over(&mut a);
    a.makes_bookmark(SpaceRef::Default, "Late");
    a.syncs();
    assert_eq!(a.leaf_titles(), ["InWork", "Late", "Late", "One"]);
}

/// Device A made Pins `titles` (with `layout`, one split pair of it), B
/// joined and pulled them, and A was removed. Returns A, B and the code.
fn removed_with_own_pins(titles: &[&str], layout: Option<&str>) -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pins(titles, layout);
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_family().2.len(), titles.len());
    b.hands_over(&mut a);
    assert!(a.repair_cases().is_empty());
    removed(&mut a);
    (a, b, code)
}

/// A Pin that the device made itself, as on the real device: after the
/// removal and the merge it is one Pin with the account's copy of its
/// lineage, in the kept row, on both devices, and a removal is admitted.
#[test]
fn a_kept_pin_of_its_own_is_matched_to_the_accounts_copy() {
    let (mut a, mut b, code) = removed_with_own_pins(&["PinnedOnA"], None);
    let pin = a.pin_id("PinnedOnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["PinnedOnA"]);
    assert_eq!(a.pin_id("PinnedOnA"), pin);
    assert!(a.repair_cases().is_empty());
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["PinnedOnA"]);
    b.hands_over(&mut a);
    removed(&mut a);
}

/// Two removals and merges: the kept Pin stays one Pin, in the same row.
#[test]
fn a_pin_kept_through_two_removals_stays_one_pin() {
    let (mut a, mut b, code) = removed_with_own_pins(&["PinnedOnA"], None);
    let pin = a.pin_id("PinnedOnA");
    for round in 1..=2 {
        if round == 2 {
            removed(&mut a);
        }
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup(&mut a);
        assert_eq!(a.pin_family().2, ["PinnedOnA"], "{round}");
        assert_eq!(a.pin_id("PinnedOnA"), pin, "{round}");
        assert!(a.repair_cases().is_empty(), "{round}");
    }
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["PinnedOnA"]);
}

/// A Pin's place is data of the device: a Pin moved while unpaired is still
/// the same content and is matched. The match merges by the ordinary page
/// merge, which decides the synced rank by its edit stamp, so the newer move
/// of this device stands and reaches the other device.
#[test]
fn a_pin_moved_while_unpaired_is_matched_and_the_newer_place_stands() {
    let (mut a, mut b, code) = removed_with_own_pins(&["First", "Second"], None);
    assert_eq!(a.pin_order(), ["First", "Second"]);
    a.moves_pin_first("Second");
    assert_eq!(a.pin_order(), ["Second", "First"]);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.pin_order(), ["Second", "First"]);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_order(), ["Second", "First"]);
    b.hands_over(&mut a);
    removed(&mut a);
}

/// A split pair whose layout changed only on this device while it was
/// unpaired (slice S4, the owner's decision of 2026-11-25: one side changed,
/// one Pin with that side's version; slice S2 kept both): one pair, in the
/// kept rows, with this device's layout on both devices, published at the
/// pair's identities; no case.
#[test]
fn a_split_pin_whose_layout_changed_only_while_unpaired_is_one_pair_with_that_layout() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
    let kept = a
        .pin_rows()
        .2
        .into_iter()
        .map(|row| row.0)
        .collect::<Vec<_>>();
    a.sets_pair_layout("Left", "horizontal");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Left", "Right"]);
    assert_eq!(
        a.pin_rows()
            .2
            .into_iter()
            .map(|row| row.0)
            .collect::<Vec<_>>(),
        kept
    );
    assert!(a.repair_cases().is_empty());
    let horizontal = [Some("horizontal".to_owned()), Some("horizontal".to_owned())];
    assert_eq!(a.layouts(), horizontal);
    assert_eq!(a.service_pins().len(), 2);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Left", "Right"]);
    assert_eq!(b.layouts(), horizontal);
    assert!(b.repair_cases().is_empty());
    b.hands_over(&mut a);
    removed(&mut a);
}

/// The other direction: the layout changed only on the other device while
/// this one was unpaired. One pair with the other device's layout, in the
/// kept rows, nothing new on the service.
#[test]
fn a_split_pin_whose_layout_changed_only_on_the_other_device_is_one_pair_with_that_layout() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
    a.hands_over(&mut b);
    b.sets_pair_layout("Left", "horizontal");
    b.syncs();
    b.hands_over(&mut a);
    let pins = a.service_pins();
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Left", "Right"]);
    assert!(a.repair_cases().is_empty());
    let horizontal = [Some("horizontal".to_owned()), Some("horizontal".to_owned())];
    assert_eq!(a.layouts(), horizontal);
    assert_eq!(a.service_pins(), pins, "nothing published");
}

/// A split pair that the device kept unchanged is the same content: both of
/// its Pins are matched to the account's copies in their kept rows (one
/// component with two matches), the pair and its layout stand on both
/// devices, no case opens, and a removal is admitted. The default layout is
/// `"vertical"` in the row and no value on the wire; the comparison reads
/// both as the same.
#[test]
fn a_kept_split_pair_is_matched_whole() {
    kept_pair_is_matched("vertical");
}

/// The same for a layout that the wire carries as it is.
#[test]
fn a_kept_split_pair_of_another_layout_is_matched_whole() {
    kept_pair_is_matched("horizontal");
}

fn kept_pair_is_matched(layout: &str) {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some(layout));
    let kept = a.pin_rows().2;
    assert!(kept.iter().all(|row| row.2.is_some()), "{kept:?}");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.pin_rows().2, kept);
    a.hands_over(&mut b);
    b.syncs();
    let other = b.pin_rows().2;
    assert_eq!(b.pin_family().2, ["Left", "Right"]);
    // The other device holds the layout as the wire carried it.
    let arrived =
        phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(Some(layout)));
    assert!(
        other
            .iter()
            .all(|row| row.2.is_some() && row.3.as_deref() == arrived),
        "{other:?}"
    );
    b.hands_over(&mut a);
    removed(&mut a);
}

impl Host {
    /// Makes one split of `titles.len()` (three or four) panes of `layout` in
    /// the default Space.
    fn makes_unit(&mut self, titles: &[&str], layout: &str) {
        let (owner, generation) = self.pin_owner();
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreatePins(pins::Create {
                owner,
                scope_generation: generation,
                entries: titles
                    .iter()
                    .map(|title| pins::NewPin {
                        panes: (0..titles.len()).collect(),
                        title: (*title).into(),
                        url: UrlInput::UserText(format!("{}.example", title.to_lowercase())),
                        partner: None,
                        layout: Some(layout.into()),
                    })
                    .collect(),
                index: None,
            }),
        );
        assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
    }

    /// The splits of three or four panes: the titles of the members in pane
    /// order with the layout of the first member in the wire's form, sorted.
    fn units(&mut self) -> Vec<(Vec<String>, Option<String>)> {
        let (_, _, rows) = self.pin_rows();
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        let pins = loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Pins { pins, .. } => break pins,
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        };
        let title =
            |id: &phi_core::ids::LocalTabId| rows.iter().find(|r| &r.0 == id).unwrap().1.clone();
        let mut units: Vec<_> = pins
            .iter()
            .filter(|pin| pin.panes.first() == Some(&pin.id))
            .map(|pin| {
                assert!(pin.partner.is_none());
                let layout = phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(
                    pin.layout.as_deref(),
                ))
                .map(str::to_owned);
                (pin.panes.iter().map(title).collect::<Vec<_>>(), layout)
            })
            .collect();
        units.sort();
        units
    }
}

/// Step 0 of slice S5 (the common path): a split of three or four panes that
/// the device kept unchanged through a removal is the same content when it
/// joins again by a merge. One unit in the kept rows with its layout on both
/// devices, no open case, nothing published, and a following removal is
/// admitted. The default layout is `"vertical"` in a row and no value on the
/// wire.
#[test]
fn a_kept_unit_of_three_panes_is_matched_whole() {
    kept_unit_is_matched(&["One", "Two", "Three"], "vertical");
}
#[test]
fn a_kept_unit_of_three_panes_of_another_layout_is_matched_whole() {
    kept_unit_is_matched(&["One", "Two", "Three"], "grid");
}
#[test]
fn a_kept_unit_of_four_panes_is_matched_whole() {
    kept_unit_is_matched(&["One", "Two", "Three", "Four"], "vertical");
}
#[test]
fn a_kept_unit_of_four_panes_of_another_layout_is_matched_whole() {
    kept_unit_is_matched(&["One", "Two", "Three", "Four"], "grid");
}

/// Device A made a split of `titles` of `layout`, B joined and pulled it, and
/// A was removed. Returns A, B and the code.
fn removed_with_own_unit(titles: &[&str], layout: &str) -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_unit(titles, layout);
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_family().2.len(), titles.len());
    b.hands_over(&mut a);
    assert!(a.repair_cases().is_empty());
    removed(&mut a);
    (a, b, code)
}

/// As `syncs_after_setup` for the settlement of a split of three or four
/// panes (slice S5): the first round ends without a problem, and a later
/// round pulls nothing new. At most three rounds after the first. (The
/// tolerance dates from the harness that took 400 ms without an event for
/// the end of a round, which a unit's settlement could outlast under load;
/// the harness now ends when the worker rests, `tests::Rest`.)
fn syncs_after_unit_setup(a: &mut Host) {
    reports();
    let first = a.unlocks_any();
    let report = last_report().unwrap();
    assert_eq!(
        (report.problem, report.failed_rounds),
        (None, 0),
        "{first:?} {report:?}"
    );
    let mut success = report.last_success_ms.is_some();
    let mut rounds = Vec::new();
    loop {
        let next = a.syncs_any();
        if let Some(report) = last_report() {
            assert_eq!((report.problem, report.failed_rounds), (None, 0));
            success |= report.last_success_ms.is_some();
        }
        let quiet = next == ["pull"];
        rounds.push(next);
        if quiet {
            break;
        }
        assert!(rounds.len() < 3, "{first:?} {rounds:?}");
    }
    assert!(success, "{first:?} {rounds:?}");
}

fn kept_unit_is_matched(titles: &[&str], layout: &str) {
    let (mut a, mut b, code) = removed_with_own_unit(titles, layout);
    let kept = a.pin_rows().2;
    let unit = a.units();
    let expected = (
        titles.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>(),
        phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(Some(layout)))
            .map(str::to_owned),
    );
    assert_eq!(unit, std::slice::from_ref(&expected));
    let pins = a.service_pins();
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_rows().2, kept, "the kept rows");
    assert_eq!(a.units(), std::slice::from_ref(&expected));
    assert_eq!(a.service_pins(), pins, "nothing published");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.units(), [expected]);
    b.hands_over(&mut a);
    removed(&mut a);
}

impl Host {
    /// Sets the split of the Pin titled `title` to the members `panes` (by
    /// title, in pane order; empty: no split), with `layout` when given.
    fn sets_unit(&mut self, title: &str, panes: &[&str], layout: Option<&str>) {
        let (owner, generation) = self.pin_owner();
        let id = self.pin_id(title);
        let panes = panes.iter().map(|t| self.pin_id(t)).collect();
        self.next_operation += 1;
        let set = self.commands(
            self.next_operation,
            Command::SetPinSplit(pins::SetPinSplit {
                id,
                owner,
                scope_generation: generation,
                partner: None,
                layout: match layout {
                    Some(layout) => phi_core::bookmarks::editing::Patch::Set(layout.into()),
                    None => phi_core::bookmarks::editing::Patch::Keep,
                },
                panes,
            }),
        );
        assert!(!matches!(set, Outcome::Rejected { .. }), "{set:?}");
    }
}

/// The split of `titles` in the wire's layout form `layout`.
fn unit(titles: &[&str], layout: &str) -> (Vec<String>, Option<String>) {
    (
        titles.iter().map(|t| (*t).to_owned()).collect(),
        phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(Some(layout)))
            .map(str::to_owned),
    )
}

/// Slice S5 (the owner's decision of 2026-11-25, "合成一个"; how a change is
/// read is the implementer's design): a member of a split of three panes
/// renamed only on this device while it was unpaired. One unit with this
/// device's name, in the kept rows, published at that member's identity as
/// an edit, on both devices; no case, and a removal is admitted.
#[test]
fn a_unit_member_renamed_only_while_unpaired_is_one_unit_with_this_devices_name() {
    let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three"], "grid");
    let before = a.service_pins();
    let kept: Vec<_> = a.pin_rows().2.into_iter().map(|row| row.0).collect();
    a.renames_pin("Two", "OnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.units(), [unit(&["One", "OnA", "Three"], "grid")]);
    let mut rows: Vec<_> = a.pin_rows().2.into_iter().map(|row| row.0).collect();
    let mut sorted = kept.clone();
    rows.sort();
    sorted.sort();
    assert_eq!(rows, sorted, "the kept rows");
    let after = a.service_pins();
    assert_eq!(after.len(), 3);
    let changed: Vec<_> = before
        .iter()
        .zip(&after)
        .filter(|(old, new)| old != new)
        .collect();
    assert_eq!(changed.len(), 1, "one member published as an edit");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.units(), [unit(&["One", "OnA", "Three"], "grid")]);
    b.hands_over(&mut a);
    removed(&mut a);
}

/// The other direction: the other device renamed the member while this one
/// was unpaired. One unit with the other device's name, nothing published.
#[test]
fn a_unit_member_renamed_only_on_the_other_device_is_one_unit_with_its_name() {
    let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three"], "grid");
    a.hands_over(&mut b);
    b.renames_pin("Two", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    let pins = a.service_pins();
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.units(), [unit(&["One", "OnB", "Three"], "grid")]);
    assert_eq!(a.service_pins(), pins, "nothing published");
    removed(&mut a);
}

/// The side that changed stands, not the newer stamp: one side renamed a
/// member and renamed it back (a newer stamp, the content both last held),
/// the other renamed it earlier. With `local_back`, this device renamed back
/// (the other device's older name stands); otherwise the other device did
/// (this device's older name stands and is published).
#[test]
fn a_unit_member_renamed_back_is_no_change_whatever_its_stamp() {
    for local_back in [true, false] {
        let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three"], "grid");
        a.hands_over(&mut b);
        if local_back {
            b.renames_pin("Two", "OnB");
            b.syncs();
            a.renames_pin("Two", "Tmp");
            a.renames_pin("Tmp", "Two");
        } else {
            a.renames_pin("Two", "OnA");
            b.renames_pin("Two", "Tmp");
            b.syncs();
            b.renames_pin("Tmp", "Two");
            b.syncs();
        }
        b.hands_over(&mut a);
        let pins = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        assert!(a.repair_cases().is_empty(), "{local_back}");
        let name = if local_back { "OnB" } else { "OnA" };
        assert_eq!(
            a.units(),
            [unit(&["One", name, "Three"], "grid")],
            "{local_back}"
        );
        assert_eq!(a.service_pins() == pins, local_back, "{local_back}");
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.units(), [unit(&["One", name, "Three"], "grid")]);
    }
}

/// Both devices renamed the same member differently: the account's unit
/// stands in the kept rows and this device's unit is kept apart as a new
/// whole unit, on both devices. A second removal and merge meets the same
/// two units and matches both: no growth.
#[test]
fn a_unit_changed_on_both_devices_is_kept_apart_whole_and_stays_so() {
    let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three", "Four"], "grid");
    a.hands_over(&mut b);
    b.renames_pin("Two", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    a.renames_pin("Two", "OnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    let expected = [
        unit(&["One", "OnA", "Three", "Four"], "grid"),
        unit(&["One", "OnB", "Three", "Four"], "grid"),
    ];
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.units(), expected);
    assert_eq!(a.service_pins().len(), 8);
    let rows = a.pin_rows().2;
    let pins = a.service_pins();
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.units(), expected);
    assert!(b.repair_cases().is_empty());
    b.hands_over(&mut a);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.pin_rows().2, rows, "the same Pins in the same rows");
    assert_eq!(a.service_pins(), pins, "nothing new on the service");
}

/// The layout of a unit changed on one side only: one unit with that side's
/// layout on both devices. With `local`, this device changed it while
/// unpaired (published at the members' identities); otherwise the other
/// device did (nothing published).
#[test]
fn a_unit_whose_layout_changed_on_one_side_is_one_unit_with_that_layout() {
    for local in [true, false] {
        let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three"], "grid");
        if local {
            a.sets_unit("One", &["One", "Two", "Three"], Some("horizontal"));
        } else {
            a.hands_over(&mut b);
            b.sets_unit("One", &["One", "Two", "Three"], Some("horizontal"));
            b.syncs();
            b.hands_over(&mut a);
        }
        let pins = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        assert!(a.repair_cases().is_empty(), "{local}");
        let expected = [unit(&["One", "Two", "Three"], "horizontal")];
        assert_eq!(a.units(), expected, "{local}");
        assert_eq!(a.service_pins() != pins, local, "{local}");
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.units(), expected, "{local}");
        b.hands_over(&mut a);
        removed(&mut a);
    }
}

/// The member set of a unit of four changed on one side only (the fourth
/// pane closed): one result with that side's split, a unit of three and a
/// solo, on both devices. With `local`, this device changed it while
/// unpaired; otherwise the other device did.
#[test]
fn a_unit_whose_member_set_changed_on_one_side_takes_that_sides_split() {
    for local in [true, false] {
        let (mut a, mut b, code) = removed_with_own_unit(&["One", "Two", "Three", "Four"], "grid");
        if local {
            a.sets_unit("One", &["One", "Two", "Three"], None);
        } else {
            a.hands_over(&mut b);
            b.sets_unit("One", &["One", "Two", "Three"], None);
            b.syncs();
            b.hands_over(&mut a);
        }
        let pins = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        assert!(a.repair_cases().is_empty(), "{local}");
        let expected = [unit(&["One", "Two", "Three"], "grid")];
        assert_eq!(a.units(), expected, "{local}");
        assert_eq!(a.pin_family().2.len(), 4, "{local}");
        assert_eq!(a.service_pins() != pins, local, "{local}");
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.units(), expected, "{local}");
        assert_eq!(b.pin_family().2.len(), 4, "{local}");
        b.hands_over(&mut a);
        removed(&mut a);
    }
}

/// Three devices. C renamed a member while A (removed) and B (set up again
/// by a reconfiguration) renamed it alike: both sides changed. A keeps its
/// unit apart at member lineages derived from the identities and the unit's
/// content; B then finds A's unit there and adds nothing: one extra unit on
/// every device, not two.
///
/// Slice S6j12: also with A and B on pages of one, where C renames `OnC`
/// again after A's merge (`OnC2`), so that the account's unit is complete on B
/// only with that copy, and the service gives that copy each place among
/// A's three kept copies (`orders_edit`). With the edit second or third, B
/// meets a kept copy before its group settles and another after it. Before
/// S6j12 B then minted the landed members at lineages of its own and kept
/// cases open; now its group case waits for A's unit, and A, B and C end
/// alike.
#[test]
fn three_devices_two_of_which_kept_the_same_unit_end_with_two_units() {
    let mut runs: Vec<(usize, Option<usize>)> = vec![(100, None)];
    runs.extend((0..4).map(|place| (1, Some(place))));
    for (limit, place) in runs {
        let ctx = format!("{limit} {place:?}");
        let titles = ["Kept", "Two", "Three"];
        let (mut a, mut b, code) = removed_with_own_unit(&titles, "grid");
        let mut c = Host::with_profiles(&[("Default", "Me")]);
        c.key = [113; 32];
        for host in [&mut a, &mut b, &mut c] {
            host.pull_limit = limit;
        }
        a.hands_over(&mut c);
        assert_eq!(c.joins(&code).1, Join::Joined);
        assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
        c.views();
        assert_eq!(c.pairs(None).1, Pairing::Paired);
        c.unlocks();
        assert_eq!(c.pin_family().2.len(), 3);
        c.hands_over(&mut b);
        assert_eq!(
            b.cleans_up(CleanupMode::Reconfigure),
            CleanupOutcome::Reconfigured
        );
        b.hands_over(&mut c);
        c.renames_pin("Kept", "OnC");
        c.syncs();
        a.renames_pin("Kept", "Both");
        b.renames_pin("Kept", "Both");
        c.hands_over(&mut a);
        let before = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        let mut expected = vec![
            unit(&["Both", "Two", "Three"], "grid"),
            unit(&["OnC", "Two", "Three"], "grid"),
        ];
        assert_eq!(a.units(), expected, "{ctx}");
        let mut restore = Vec::new();
        if let Some(place) = place {
            a.hands_over(&mut c);
            c.syncs();
            c.renames_pin("OnC", "OnC2");
            c.syncs();
            c.hands_over(&mut a);
            restore = a.orders_edit(&before, place);
            expected = vec![
                unit(&["Both", "Two", "Three"], "grid"),
                unit(&["OnC2", "Two", "Three"], "grid"),
            ];
        }
        a.hands_over(&mut b);
        b.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut b);
        assert_eq!(b.units(), expected, "{ctx}");
        assert!(b.repair_cases().is_empty(), "{ctx}");
        assert_eq!(
            b.service_pins().len(),
            6,
            "{ctx}: one extra unit on the service"
        );
        // A pulled C's edit at its own version, later than A's publications:
        // the exchanged versions go back, so A's next pull finds it.
        for (tag, version) in restore {
            b.sync.rows.get_mut(&tag).unwrap().version = version;
        }
        b.hands_over(&mut c);
        c.syncs();
        c.hands_over(&mut a);
        a.syncs();
        for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
            assert_eq!(host.units(), expected, "{ctx} {who}");
            assert_eq!(host.pin_family().2.len(), 6, "{ctx} {who}");
            assert!(host.repair_cases().is_empty(), "{ctx} {who}");
        }
    }
}

impl Host {
    /// Slice S6j12: of the publications since `before`, one is an edit at an
    /// identity that `before` held and the others are new Pins; gives the
    /// edit the `place`-th of their versions and the new Pins the others in
    /// their order. Only these versions are exchanged; returns each tag's
    /// version before the exchange.
    fn orders_edit(
        &mut self,
        before: &[(String, u64, Vec<u8>)],
        place: usize,
    ) -> Vec<(String, u64)> {
        let after = self.service_pins();
        let mut published: Vec<_> = after.iter().filter(|row| !before.contains(row)).collect();
        published.sort_by_key(|row| row.1);
        let versions: Vec<u64> = published.iter().map(|row| row.1).collect();
        let edits: Vec<_> = published
            .iter()
            .filter(|row| before.iter().any(|old| old.0 == row.0))
            .map(|row| row.0.clone())
            .collect();
        assert_eq!(edits.len(), 1, "{published:?}");
        let mut tags: Vec<String> = published
            .iter()
            .filter(|row| row.0 != edits[0])
            .map(|row| row.0.clone())
            .collect();
        tags.insert(place, edits[0].clone());
        let restore = published.iter().map(|row| (row.0.clone(), row.1)).collect();
        for (tag, version) in tags.iter().zip(versions) {
            self.sync.rows.get_mut(tag).unwrap().version = version;
        }
        restore
    }
}

/// Slice S5b: the service pages one entity at a time, so the copies of a
/// unit or of a pair arrive on different pages, in the window of a merge
/// after a removal. Unchanged: one unit or pair in the kept rows, nothing
/// republished, no case, a following removal admitted. With `renamed`, this
/// device renamed one member or half while unpaired: one unit or pair with
/// that name, on both devices.
fn split_over_pages(pair: bool, renamed: bool) {
    let (mut a, mut b, code) = if pair {
        removed_with_own_pins(&["Left", "Right"], Some("vertical"))
    } else {
        removed_with_own_unit(&["One", "Two", "Three"], "grid")
    };
    let changed = if pair { "Left" } else { "Two" };
    if renamed {
        a.renames_pin(changed, "OnA");
    }
    let pins = a.service_pins();
    a.pull_limit = 1;
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    let mut expected: Vec<String> = if pair {
        vec!["Left".into(), "Right".into()]
    } else {
        vec!["One".into(), "Three".into(), "Two".into()]
    };
    if renamed {
        expected.retain(|t| t != changed);
        expected.push("OnA".into());
        expected.sort();
    }
    assert_eq!(a.pin_family().2, expected);
    if pair {
        assert!(a.pin_rows().2.iter().all(|row| row.2.is_some()), "one pair");
    } else {
        assert_eq!(a.units().len(), 1, "one unit");
    }
    assert_eq!(
        a.service_pins() == pins,
        !renamed,
        "republished only the rename"
    );
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, expected);
    b.hands_over(&mut a);
    removed(&mut a);
}
#[test]
fn an_unchanged_unit_whose_copies_arrive_on_several_pages_is_one_unit() {
    split_over_pages(false, false);
}
#[test]
fn an_unchanged_pair_whose_copies_arrive_on_two_pages_is_one_pair() {
    split_over_pages(true, false);
}
#[test]
fn a_unit_renamed_here_whose_copies_arrive_on_several_pages_is_one_unit_with_that_name() {
    split_over_pages(false, true);
}
#[test]
fn a_pair_renamed_here_whose_copies_arrive_on_two_pages_is_one_pair_with_that_name() {
    split_over_pages(true, true);
}

/// Slice S6j6: both devices renamed the same half of a kept pair, each
/// differently, while A was removed, and the service pages one entity at a
/// time. The account's copy of the unchanged half `Right` has the smaller
/// version and arrives alone first: it is matched to A's kept row. The
/// renamed half's copy follows on a later page and differs on both sides, so
/// A's pair is kept apart whole: the account's pair stands in the kept rows
/// and a copy of A's pair (both halves, linked) is published. Before S6j6 the
/// case stayed open for good: the account's `OnB` was held, A showed only its
/// own pair and published nothing.
#[test]
fn a_pair_renamed_on_both_devices_whose_copies_arrive_on_two_pages_is_kept_apart_whole() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
    a.hands_over(&mut b);
    b.renames_pin("Left", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    a.renames_pin("Left", "OnA");
    let before = a.service_pins().len();
    a.pull_limit = 1;
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    let expected = ["OnA", "OnB", "Right", "Right"];
    assert_eq!(a.pin_family().2, expected);
    let rows = a.pin_rows().2;
    for title in ["OnA", "OnB"] {
        let half = rows.iter().find(|r| r.1 == title).unwrap();
        let other = rows.iter().find(|r| Some(&r.0) == half.2.as_ref()).unwrap();
        assert_eq!(other.1, "Right", "{rows:?}");
        assert_eq!(other.2.as_ref(), Some(&half.0), "{rows:?}");
    }
    assert_eq!(a.service_pins().len(), before + 2, "the kept pair");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, expected);
    assert!(b.repair_cases().is_empty());
    b.hands_over(&mut a);
    removed(&mut a);
}

/// A URL rule that the cleanup kept (`rules::reset_cleanup_claims` keeps its
/// identity as a fresh local claim) meets the account's rule of the same
/// identity after the merge: it stays one rule on both devices, and the round
/// ends without a problem.
#[test]
fn a_kept_url_rule_stays_one_rule_after_the_merge() {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_rule("rule.example");
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.rule_hosts(), ["rule.example"]);
    b.hands_over(&mut a);
    removed(&mut a);
    assert_eq!(a.rule_hosts(), ["rule.example"]);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.rule_hosts(), ["rule.example"]);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.rule_hosts(), ["rule.example"]);
}

/// A Pin renamed only on this device while it was unpaired (slice S4, the
/// owner's decision of 2026-11-25: one side changed, one Pin with that
/// side's version; slice S2 kept both): one Pin with this device's name, in
/// the kept row, published at its identity as an ordinary edit, on both
/// devices; no case, and a removal is admitted.
#[test]
fn a_pin_renamed_only_while_unpaired_is_one_pin_with_this_devices_name() {
    let (mut a, mut b, code) = removed_with_own_pins(&["PinnedOnA"], None);
    let before = a.service_pins();
    let kept = a.pin_id("PinnedOnA");
    a.renames_pin("PinnedOnA", "Renamed");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Renamed"]);
    assert_eq!(a.pin_id("Renamed"), kept, "the kept row");
    assert!(a.repair_cases().is_empty());
    let after = a.service_pins();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, before[0].0, "the same identity");
    assert!(after[0].1 > before[0].1, "published as an edit");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Renamed"]);
    assert!(b.repair_cases().is_empty());
    b.hands_over(&mut a);
    removed(&mut a);
}

/// The other direction: the other device renamed the Pin while this one was
/// unpaired and kept it unchanged. One Pin with the other device's name, in
/// the kept row, nothing new on the service.
#[test]
fn a_pin_renamed_only_on_the_other_device_is_one_pin_with_its_name() {
    let (mut a, mut b, code) = removed_with_own_pins(&["PinnedOnA"], None);
    let kept = a.pin_id("PinnedOnA");
    a.hands_over(&mut b);
    b.renames_pin("PinnedOnA", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    let pins = a.service_pins();
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["OnB"]);
    assert_eq!(a.pin_id("OnB"), kept, "the kept row");
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.service_pins(), pins, "nothing published");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["OnB"]);
}

/// A was removed and B set its sync up again (a reconfiguration); both
/// renamed their kept copy to one and the same other title while the account
/// kept the old one. A changed alone: one Pin with A's name, published at its
/// identity (slice S4; slice S2 kept both). B then meets the account's copy
/// with the same name as its own: one Pin. Nothing extra anywhere.
#[test]
fn two_devices_that_renamed_alike_end_with_one_pin() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Kept"], None);
    a.hands_over(&mut b);
    assert_eq!(
        b.cleans_up(CleanupMode::Reconfigure),
        CleanupOutcome::Reconfigured
    );
    b.hands_over(&mut a);
    a.renames_pin("Kept", "Both");
    b.renames_pin("Kept", "Both");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Both"]);
    assert_eq!(a.service_pins().len(), 1);
    a.hands_over(&mut b);
    b.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut b);
    assert_eq!(b.pin_family().2, ["Both"]);
    assert!(b.repair_cases().is_empty());
    assert_eq!(b.service_pins().len(), 1);
    b.hands_over(&mut a);
    a.syncs();
    assert_eq!(a.pin_family().2, ["Both"]);
    assert!(a.repair_cases().is_empty());
}

/// Three devices. C renamed the Pin while A (removed) and B (set up again by
/// a reconfiguration) renamed their kept copies to one and the same other
/// title: both sides changed. A settles first and publishes its version at
/// the lineage derived from the identity and the content; B then meets the
/// account's copy and A's, and its own version is already there: one extra
/// Pin, not two. C never meets a case and sees ordinary Pins, as a client
/// without the settle pass (a legacy client) would.
#[test]
fn three_devices_two_of_which_kept_the_same_version_end_with_two_pins() {
    three_devices(&["Kept"], None);
}

/// The same for a split pair of the default layout (`"vertical"` in a row,
/// no value on the wire): A and B derive the same identities for their new
/// pair, so B finds A's pair there and adds nothing; the new pair's halves
/// are linked to each other on every device.
#[test]
fn three_devices_two_of_which_kept_the_same_pair_end_with_two_pairs() {
    three_devices(&["Kept", "Right"], Some("vertical"));
}

/// The halves of a pair of another layout.
#[test]
fn three_devices_two_of_which_kept_the_same_pair_of_another_layout_end_with_two_pairs() {
    three_devices(&["Kept", "Right"], Some("horizontal"));
}

/// Each with one page and with pages of one (slice S6j6): with pages of one
/// the account's copy of the unchanged half `Right` (the smaller version)
/// arrives alone first and is matched; the renamed half's copy follows.
fn three_devices(titles: &[&str], layout: Option<&str>) {
    three_devices_with(titles, layout, &[100, 1]);
}

fn three_devices_with(titles: &[&str], layout: Option<&str>, limits: &[usize]) {
    for limit in limits {
        three_devices_paged(titles, layout, *limit);
    }
}

/// Settles a merge: with one page the next round pulls nothing new; with
/// pages of one it may pull the device's own publications back, one page
/// each.
fn syncs_after_setup_paged(host: &mut Host, limit: usize) {
    if limit == 1 {
        syncs_after_unit_setup(host);
    } else {
        syncs_after_setup(host);
    }
}

fn three_devices_paged(titles: &[&str], layout: Option<&str>, limit: usize) {
    let (mut a, mut b, code) = removed_with_own_pins(titles, layout);
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [113; 32];
    for host in [&mut a, &mut b, &mut c] {
        host.pull_limit = limit;
    }
    a.hands_over(&mut c);
    assert_eq!(c.joins(&code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    assert_eq!(c.pin_family().2.len(), titles.len());
    c.hands_over(&mut b);
    assert_eq!(
        b.cleans_up(CleanupMode::Reconfigure),
        CleanupOutcome::Reconfigured
    );
    b.hands_over(&mut c);
    c.renames_pin("Kept", "OnC");
    c.syncs();
    a.renames_pin("Kept", "Both");
    b.renames_pin("Kept", "Both");
    c.hands_over(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup_paged(&mut a, limit);
    let mut expected = vec!["Both", "OnC"];
    expected.extend(titles.iter().skip(1));
    expected.extend(titles.iter().skip(1));
    expected.sort();
    assert_eq!(a.pin_family().2, expected, "{limit}");
    assert!(a.repair_cases().is_empty(), "{limit}");
    a.hands_over(&mut b);
    b.sets_up_again(&code, Method::Merge);
    syncs_after_setup_paged(&mut b, limit);
    assert_eq!(b.pin_family().2, expected, "{limit}");
    assert!(b.repair_cases().is_empty(), "{limit}");
    assert_eq!(
        b.service_pins().len(),
        2 * titles.len(),
        "{limit}: one extra Pin or pair on the service"
    );
    b.hands_over(&mut c);
    c.syncs();
    c.hands_over(&mut a);
    a.syncs();
    for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
        assert_eq!(host.pin_family().2, expected, "{limit} {who}");
        assert!(host.repair_cases().is_empty(), "{limit} {who}");
        if layout.is_some() {
            // Two pairs, each linked to itself: the account's (`OnC`) and the
            // kept one (`Both`), each with its `Right`.
            let rows = host.pin_rows().2;
            for title in ["Both", "OnC"] {
                let half = rows.iter().find(|r| r.1 == title).unwrap();
                let other = rows.iter().find(|r| Some(&r.0) == half.2.as_ref()).unwrap();
                assert_eq!(other.1, "Right", "{limit} {who}: {rows:?}");
                assert_eq!(other.2.as_ref(), Some(&half.0), "{limit} {who}: {rows:?}");
            }
        }
    }
}

/// Slice S6j7, then S6j8: as `three_devices`, but C renamed both halves of
/// the pair (`OnC`, `RightOnC`) while A and B renamed one (`Both`). So the
/// half `Right` changed on the account's side only, and the kept pair holds
/// the account's version of it (S6j8, the coordinator's ruling: the content
/// of a pair kept apart whole is decided half by half, as a single Pin is):
/// every device ends with the account's pair (`OnC`, `RightOnC`) and one kept
/// pair (`Both`, `RightOnC`), with one page and with pages of one, and with
/// either half's copy first (C renames the halves in two rounds, so the
/// service orders their copies by version; `renames_in_rounds` checks it).
/// Before S6j8 the kept pair was (`Both`, `Right`) when one case held both
/// copies and (`Both`, `RightOnC`) when `Right`'s copy came alone first (S4,
/// then S6j6), so the witness failed about 6 times in 10 and devices kept
/// different pairs.
#[test]
fn three_devices_after_the_account_renamed_both_halves_end_with_two_pairs() {
    for limit in [100, 1] {
        for right_first in [true, false] {
            let ctx = format!("{limit} right first {right_first}");
            let (mut a, mut b, code) = removed_with_own_pins(&["Kept", "Right"], Some("vertical"));
            let mut c = Host::with_profiles(&[("Default", "Me")]);
            c.key = [113; 32];
            for host in [&mut a, &mut b, &mut c] {
                host.pull_limit = limit;
            }
            a.hands_over(&mut c);
            assert_eq!(c.joins(&code).1, Join::Joined);
            assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
            c.views();
            assert_eq!(c.pairs(None).1, Pairing::Paired);
            c.unlocks();
            c.hands_over(&mut b);
            assert_eq!(
                b.cleans_up(CleanupMode::Reconfigure),
                CleanupOutcome::Reconfigured
            );
            b.hands_over(&mut c);
            let mut renames = [("Kept", "OnC"), ("Right", "RightOnC")];
            if right_first {
                renames.reverse();
            }
            c.renames_in_rounds(&renames);
            a.renames_pin("Kept", "Both");
            b.renames_pin("Kept", "Both");
            c.hands_over(&mut a);
            a.sets_up_again(&code, Method::Merge);
            syncs_after_setup_paged(&mut a, limit);
            let expected = ["Both", "OnC", "RightOnC", "RightOnC"];
            assert_eq!(a.pin_family().2, expected, "{ctx}");
            a.hands_over(&mut b);
            b.sets_up_again(&code, Method::Merge);
            syncs_after_setup_paged(&mut b, limit);
            assert_eq!(b.pin_family().2, expected, "{ctx}");
            assert_eq!(b.service_pins().len(), 4, "{ctx}: one extra pair");
            b.hands_over(&mut c);
            c.syncs();
            c.hands_over(&mut a);
            a.syncs();
            for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
                assert_eq!(host.pin_family().2, expected, "{ctx} {who}");
                assert!(host.repair_cases().is_empty(), "{ctx} {who}");
                host.has_pairs(&[("Both", "RightOnC"), ("OnC", "RightOnC")], &ctx);
            }
        }
    }
}

impl Host {
    /// Renames the Pins one per round (`renames`: from, to), so that the
    /// service holds their copies in this order of versions: each round
    /// changes exactly one Pin on the service, at a newer version than the
    /// round before.
    fn renames_in_rounds(&mut self, renames: &[(&str, &str)]) {
        let mut before = self.service_pins();
        let mut last = 0;
        for (from, to) in renames {
            self.renames_pin(from, to);
            self.syncs();
            let after = self.service_pins();
            let changed: Vec<_> = after.iter().filter(|row| !before.contains(row)).collect();
            assert_eq!(changed.len(), 1, "one Pin per round: {from} -> {to}");
            assert!(changed[0].1 > last, "a newer version: {from} -> {to}");
            last = changed[0].1;
            before = after;
        }
    }

    /// Asserts that each (first, second) is a pair here: the Pin titled
    /// `first` is linked to a Pin titled `second` that is linked back.
    fn has_pairs(&mut self, pairs: &[(&str, &str)], ctx: &str) {
        let rows = self.pin_rows().2;
        for (first, second) in pairs {
            let half = rows
                .iter()
                .find(|r| r.1 == *first)
                .unwrap_or_else(|| panic!("{ctx}: {first} in {rows:?}"));
            let other = rows
                .iter()
                .find(|r| Some(&r.0) == half.2.as_ref())
                .unwrap_or_else(|| panic!("{ctx}: the partner of {first} in {rows:?}"));
            assert_eq!(other.1, *second, "{ctx}: {rows:?}");
            assert_eq!(other.2.as_ref(), Some(&half.0), "{ctx}: {rows:?}");
        }
    }
}

/// Slice S6j8 with two devices: B renamed both halves of the pair (`OnB`,
/// `RightOnB`) while A, removed, renamed one (`OnA`). The half `Right`
/// changed only on B's side, so A's kept pair is (`OnA`, `RightOnB`) beside
/// the account's pair (`OnB`, `RightOnB`), on both devices, with one page and
/// with pages of one, and with either half's copy first.
#[test]
fn a_kept_pair_whose_half_only_the_other_device_renamed_holds_its_name_in_every_order() {
    for limit in [100, 1] {
        for right_first in [true, false] {
            let ctx = format!("{limit} right first {right_first}");
            let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
            a.hands_over(&mut b);
            let mut renames = [("Left", "OnB"), ("Right", "RightOnB")];
            if right_first {
                renames.reverse();
            }
            b.renames_in_rounds(&renames);
            b.hands_over(&mut a);
            a.renames_pin("Left", "OnA");
            let before = a.service_pins().len();
            a.pull_limit = limit;
            a.sets_up_again(&code, Method::Merge);
            syncs_after_setup_paged(&mut a, limit);
            let expected = ["OnA", "OnB", "RightOnB", "RightOnB"];
            assert_eq!(a.pin_family().2, expected, "{ctx}");
            assert!(a.repair_cases().is_empty(), "{ctx}");
            assert_eq!(a.service_pins().len(), before + 2, "{ctx}: the kept pair");
            a.has_pairs(&[("OnA", "RightOnB"), ("OnB", "RightOnB")], &ctx);
            a.hands_over(&mut b);
            b.syncs();
            assert_eq!(b.pin_family().2, expected, "{ctx}");
            assert!(b.repair_cases().is_empty(), "{ctx}");
            b.has_pairs(&[("OnA", "RightOnB"), ("OnB", "RightOnB")], &ctx);
            b.hands_over(&mut a);
            removed(&mut a);
        }
    }
}

/// Slice S6j8, the half that only this device changed: B renamed `Left`
/// (`OnB`) while A, removed, renamed both halves (`OnA`, `RightOnA`). The
/// half `Right` changed only here, so with one page it is A's version in the
/// kept pair and, by S4, at its identity as well, published there as an
/// edit: the account's pair becomes (`OnB`, `RightOnA`) beside the kept pair
/// (`OnA`, `RightOnA`) on both devices. With pages of one the unchanged
/// `Right` copy (the older version) arrives first and settles alone by S4;
/// its row then holds A's version, not published, and the case of `Left`
/// copies it with the pair all the same (slice S6j9), so the outcome is the
/// one of one page. Before S6j9 that case stayed open until a cleanup: it
/// waited for the publication of `Right`, which an open case's footprint
/// refuses. The other order cannot be made here without changing `Right` on
/// B, which would make it a half that both changed.
#[test]
fn a_kept_pair_whose_half_only_this_device_renamed_is_this_devices_at_its_identity() {
    for limit in [100, 1] {
        let ctx = format!("{limit}");
        let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
        a.hands_over(&mut b);
        b.renames_pin("Left", "OnB");
        b.syncs();
        b.hands_over(&mut a);
        a.renames_pin("Left", "OnA");
        a.renames_pin("Right", "RightOnA");
        a.pull_limit = limit;
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut a, limit);
        let expected = ["OnA", "OnB", "RightOnA", "RightOnA"];
        assert_eq!(a.pin_family().2, expected, "{ctx}");
        assert!(a.repair_cases().is_empty(), "{ctx}");
        a.has_pairs(&[("OnA", "RightOnA"), ("OnB", "RightOnA")], &ctx);
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.pin_family().2, expected, "{ctx}");
        assert!(b.repair_cases().is_empty(), "{ctx}");
        b.has_pairs(&[("OnA", "RightOnA"), ("OnB", "RightOnA")], &ctx);
        b.hands_over(&mut a);
        removed(&mut a);
    }
}

/// Slice S6j9 with three devices and the half that only the removed devices
/// changed arriving first: C renamed `Kept` (`OnC`) while A and B, removed,
/// renamed both halves alike (`Both`, `RightHere`). With pages of one the
/// account's copy of `Right` (the older version, not changed on the
/// account) reaches A alone first and settles by S4, so A's row holds
/// `RightHere`, not published; the case of `Kept` then copies it with the
/// pair. A publishes the kept pair and `RightHere` at the identity; B, which
/// merges after it, and C end with the same two pairs: the account's
/// (`OnC`, `RightHere`) and one kept pair (`Both`, `RightHere`), four Pins
/// on the service.
///
/// Slice S6j10: B merges with pages of one too, in every order of A's three
/// publications (`R`, its edit at the right identity, and its kept copies
/// `L'` and `R'`; `orders_publications` gives them the service's versions in
/// that order). B derives the same kept identities as A. Before S6j10 the
/// orders in which one of A's kept copies reached B before the page of `R`
/// (which settles B's case) and the other after it (`[L', R, R']`,
/// `[R', R, L']`) left B with five Pins and a case of three contributions
/// open until a cleanup: B minted the half whose identity A's copy held at a
/// lineage of its own. Now B's case waits for the other copy, and every order
/// ends as one page does, on A, B and C.
#[test]
fn three_devices_two_of_which_renamed_both_halves_alike_end_with_two_pairs() {
    let mut runs: Vec<(usize, Option<[usize; 3]>)> = vec![(100, None)];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        runs.push((1, Some(order)));
    }
    for (limit, order) in runs {
        let ctx = format!(
            "{limit} {:?}",
            order.map(|o| o.map(|i| ["R", "L'", "R'"][i]))
        );
        let (mut a, mut b, code) = removed_with_own_pins(&["Kept", "Right"], Some("vertical"));
        let mut c = Host::with_profiles(&[("Default", "Me")]);
        c.key = [113; 32];
        for host in [&mut a, &mut b, &mut c] {
            host.pull_limit = limit;
        }
        a.hands_over(&mut c);
        assert_eq!(c.joins(&code).1, Join::Joined);
        assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
        c.views();
        assert_eq!(c.pairs(None).1, Pairing::Paired);
        c.unlocks();
        c.hands_over(&mut b);
        assert_eq!(
            b.cleans_up(CleanupMode::Reconfigure),
            CleanupOutcome::Reconfigured
        );
        b.hands_over(&mut c);
        c.renames_in_rounds(&[("Kept", "OnC")]);
        for host in [&mut a, &mut b] {
            host.renames_pin("Kept", "Both");
            host.renames_pin("Right", "RightHere");
        }
        c.hands_over(&mut a);
        let before = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut a, limit);
        let expected = ["Both", "OnC", "RightHere", "RightHere"];
        assert_eq!(a.pin_family().2, expected, "{ctx}");
        assert!(a.repair_cases().is_empty(), "{ctx}");
        a.hands_over(&mut b);
        if let Some(order) = order {
            b.orders_publications(&before, order);
        }
        b.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut b, limit);
        assert_eq!(b.pin_family().2, expected, "{ctx}");
        assert!(b.repair_cases().is_empty(), "{ctx}");
        assert_eq!(b.service_pins().len(), 4, "{ctx}: one extra pair");
        b.has_pairs(&[("Both", "RightHere"), ("OnC", "RightHere")], &ctx);
        b.hands_over(&mut c);
        c.syncs();
        c.hands_over(&mut a);
        a.syncs();
        for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
            assert_eq!(host.pin_family().2, expected, "{ctx} {who}");
            assert!(host.repair_cases().is_empty(), "{ctx} {who}");
            host.has_pairs(&[("Both", "RightHere"), ("OnC", "RightHere")], &ctx);
        }
        assert_eq!(a.service_pins().len(), 4, "{ctx}");
    }
}

impl Host {
    /// Gives A's three publications since `before` the service's versions in
    /// `order` (slice S6j10): index 0 is its edit at an identity that
    /// `before` already held, 1 and 2 its two new Pins, the one with the
    /// shorter sealed body first (the kept copy titled `Both` before the one
    /// titled `RightHere`). Only these three versions are exchanged, so every
    /// other row and the service's next version stay as they were.
    fn orders_publications(&mut self, before: &[(String, u64, Vec<u8>)], order: [usize; 3]) {
        let after = self.service_pins();
        let published: Vec<_> = after.iter().filter(|row| !before.contains(row)).collect();
        assert_eq!(published.len(), 3, "{published:?}");
        let edit = published
            .iter()
            .find(|row| before.iter().any(|old| old.0 == row.0))
            .unwrap();
        let mut new: Vec<_> = published.iter().filter(|row| row.0 != edit.0).collect();
        new.sort_by_key(|row| row.2.len());
        assert!(new[0].2.len() < new[1].2.len());
        let tags = [edit.0.clone(), new[0].0.clone(), new[1].0.clone()];
        let mut versions: Vec<u64> = published.iter().map(|row| row.1).collect();
        versions.sort();
        for (position, which) in order.iter().enumerate() {
            self.sync.rows.get_mut(&tags[*which]).unwrap().version = versions[position];
        }
    }
}

/// Slice S6j13 (the coordinator's ruling on the implementer's reading): as
/// the three-device witness of S6j9 and S6j10, and C renames A's kept copy
/// `Both` (`BothC`) after A's merge, before B merges. With one page and with
/// pages of one in every order of A's three publications (`orders_publications`;
/// the versions go back after B's merge so that A pulls C's rename), B's kept
/// pair is A's at the identities both derive, renamed as the account has it:
/// A, B and C end with the account's pair (`OnC`, `RightHere`) and the kept
/// pair (`BothC`, `RightHere`), four Pins on the service, no case, whenever
/// one of A's kept copies reaches B before B's case settles. Before S6j13 B
/// kept its own pair at lineages of its own beside it, or left a case of three
/// contributions open. With A's edit first (B settles before A's copies), a
/// residual below.
#[test]
fn three_devices_after_the_account_renamed_a_kept_copy_end_with_two_pairs() {
    let mut runs: Vec<(usize, Option<[usize; 3]>)> = vec![(100, None)];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        runs.push((1, Some(order)));
    }
    for (limit, order) in runs {
        let ctx = format!("{limit} {order:?}");
        let (mut a, mut b, code) = removed_with_own_pins(&["Kept", "Right"], Some("vertical"));
        let mut c = Host::with_profiles(&[("Default", "Me")]);
        c.key = [113; 32];
        for host in [&mut a, &mut b, &mut c] {
            host.pull_limit = limit;
        }
        a.hands_over(&mut c);
        assert_eq!(c.joins(&code).1, Join::Joined);
        assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
        c.views();
        assert_eq!(c.pairs(None).1, Pairing::Paired);
        c.unlocks();
        c.hands_over(&mut b);
        assert_eq!(
            b.cleans_up(CleanupMode::Reconfigure),
            CleanupOutcome::Reconfigured
        );
        b.hands_over(&mut c);
        c.renames_in_rounds(&[("Kept", "OnC")]);
        for host in [&mut a, &mut b] {
            host.renames_pin("Kept", "Both");
            host.renames_pin("Right", "RightHere");
        }
        c.hands_over(&mut a);
        let before = a.service_pins();
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut a, limit);
        assert_eq!(
            a.pin_family().2,
            ["Both", "OnC", "RightHere", "RightHere"],
            "{ctx}"
        );
        a.hands_over(&mut c);
        c.syncs();
        c.renames_pin("Both", "BothC");
        c.syncs();
        c.hands_over(&mut b);
        let restore: Vec<(String, u64)> = b
            .service_pins()
            .into_iter()
            .filter(|row| !before.contains(row))
            .map(|row| (row.0, row.1))
            .collect();
        if let Some(order) = order {
            b.orders_publications(&before, order);
        }
        b.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut b, limit);
        // Residual (not corrected, the same before S6j13): with A's edit `R`
        // first, B settles before either of A's kept copies is here, mints its
        // copies at the identities both derive, and A's renamed copy then
        // meets B's fresh copy as changed on both sides (the copy carries its
        // source's seed): B keeps its own pair apart again, and every device
        // ends with six Pins.
        let settled_first = order.is_some_and(|o| o[0] == 0);
        let expected: &[&str] = if settled_first {
            &[
                "Both",
                "BothC",
                "OnC",
                "RightHere",
                "RightHere",
                "RightHere",
            ]
        } else {
            &["BothC", "OnC", "RightHere", "RightHere"]
        };
        assert_eq!(b.pin_family().2, expected, "{ctx}");
        assert!(b.repair_cases().is_empty(), "{ctx}");
        assert_eq!(b.service_pins().len(), expected.len(), "{ctx}");
        for (tag, version) in restore {
            b.sync.rows.get_mut(&tag).unwrap().version = version;
        }
        b.hands_over(&mut c);
        c.syncs();
        c.hands_over(&mut a);
        a.syncs();
        for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
            assert_eq!(host.pin_family().2, expected, "{ctx} {who}");
            assert!(host.repair_cases().is_empty(), "{ctx} {who}");
            if !settled_first {
                host.has_pairs(&[("BothC", "RightHere"), ("OnC", "RightHere")], &ctx);
            }
        }
    }
}

/// Slice S6j11 (the coordinator's ruling on the implementer's finding): B
/// renamed `Left` (`OnB`), then pinned `Mid` between the halves, then renamed
/// `Right` (`RightOnB`), one round each, so the service orders their copies
/// so; A, removed, renamed `Left` (`OnA`) and merges. With pages of one,
/// `Left`'s copy stages a case that waits for the right half's copy, `Mid`
/// lands between A's halves and moves `Right`, and `Right`'s copy refreshes
/// the case: A and B end with the account's pair, the kept pair (`OnA`,
/// `RightOnB`) and `Mid`, as with one page. Before S6j11 the refresh was
/// refused (the moved source was compared exactly) and A kept `OnA`, `Mid`
/// and `Right` with the case open until a cleanup.
#[test]
fn a_pin_that_lands_between_the_halves_of_a_pair_does_not_hold_its_case() {
    for limit in [100, 1] {
        let ctx = format!("{limit}");
        let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
        a.hands_over(&mut b);
        b.renames_pin("Left", "OnB");
        b.syncs();
        b.makes_pin_at("Mid", 1);
        b.syncs();
        assert_eq!(b.pin_order(), ["OnB", "Mid", "Right"], "{ctx}");
        b.renames_pin("Right", "RightOnB");
        b.syncs();
        b.hands_over(&mut a);
        a.renames_pin("Left", "OnA");
        a.pull_limit = limit;
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut a, limit);
        let expected = ["Mid", "OnA", "OnB", "RightOnB", "RightOnB"];
        assert_eq!(a.pin_family().2, expected, "{ctx}");
        assert!(a.repair_cases().is_empty(), "{ctx}");
        a.has_pairs(&[("OnA", "RightOnB"), ("OnB", "RightOnB")], &ctx);
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.pin_family().2, expected, "{ctx}");
        assert!(b.repair_cases().is_empty(), "{ctx}");
        b.has_pairs(&[("OnA", "RightOnB"), ("OnB", "RightOnB")], &ctx);
        b.hands_over(&mut a);
        removed(&mut a);
    }
}

impl Host {
    /// Pins `title` (URL `<title>.example`, a solo) at `index` among this
    /// device's Pins.
    fn makes_pin_at(&mut self, title: &str, index: i64) {
        let (owner, generation) = self.pin_owner();
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreatePins(pins::Create {
                owner,
                scope_generation: generation,
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: title.into(),
                    url: UrlInput::UserText(format!("{}.example", title.to_lowercase())),
                    partner: None,
                    layout: None,
                }],
                index: Some(index),
            }),
        );
        assert!(matches!(made, Outcome::Created { .. }), "{made:?}");
    }
}

/// Slice S6j8, the layout of a kept pair. Changed by the other device only:
/// B gave the pair the layout `horizontal` and renamed `Left` (`OnB`) while
/// A, removed, renamed `Left` (`OnA`); A's kept pair (`OnA`, `Right`) takes
/// the account's layout, as the account's pair has it. Changed by this
/// device only: A gave its pair `horizontal` and renamed `Left` (`OnA`)
/// while B renamed `Left` (`OnB`); A's kept pair keeps A's layout, and its
/// half `Right`, whose layout changed here only, is A's at its identity too
/// (by S4). One page and pages of one, with B's two changes in either order;
/// with pages of one the variant changed here is the case of slice S6j9
/// (`Right`, whose layout changed here only, settles alone first and is
/// copied with the pair while that change is not published).
#[test]
fn the_layout_of_a_kept_pair_is_the_side_that_changed_it() {
    let horizontal = Some("horizontal".to_owned());
    for limit in [100, 1] {
        for layout_first in [true, false] {
            let ctx = format!("{limit} layout first {layout_first}");
            let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
            a.hands_over(&mut b);
            if layout_first {
                b.sets_pair_layout("Left", "horizontal");
                b.syncs();
            }
            b.renames_pin("Left", "OnB");
            b.syncs();
            if !layout_first {
                b.sets_pair_layout("OnB", "horizontal");
                b.syncs();
            }
            b.hands_over(&mut a);
            a.renames_pin("Left", "OnA");
            a.pull_limit = limit;
            a.sets_up_again(&code, Method::Merge);
            syncs_after_setup_paged(&mut a, limit);
            assert_eq!(a.pin_family().2, ["OnA", "OnB", "Right", "Right"], "{ctx}");
            assert!(a.repair_cases().is_empty(), "{ctx}");
            a.has_pairs(&[("OnA", "Right"), ("OnB", "Right")], &ctx);
            assert_eq!(
                a.layouts(),
                vec![horizontal.clone(); 4],
                "{ctx}: the account's layout"
            );
            a.hands_over(&mut b);
            b.syncs();
            assert_eq!(b.layouts(), vec![horizontal.clone(); 4], "{ctx}");
            b.has_pairs(&[("OnA", "Right"), ("OnB", "Right")], &ctx);
            b.hands_over(&mut a);
            removed(&mut a);
        }
        let ctx = format!("{limit} this device");
        let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
        a.hands_over(&mut b);
        b.renames_pin("Left", "OnB");
        b.syncs();
        b.hands_over(&mut a);
        a.sets_pair_layout("Left", "horizontal");
        a.renames_pin("Left", "OnA");
        a.pull_limit = limit;
        a.sets_up_again(&code, Method::Merge);
        syncs_after_setup_paged(&mut a, limit);
        assert_eq!(a.pin_family().2, ["OnA", "OnB", "Right", "Right"], "{ctx}");
        assert!(a.repair_cases().is_empty(), "{ctx}");
        a.has_pairs(&[("OnA", "Right"), ("OnB", "Right")], &ctx);
        let rows = a.pin_rows().2;
        let layout = |title: &str| {
            let row = rows.iter().find(|r| r.1 == title).unwrap();
            phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(row.3.as_deref()))
                .map(str::to_owned)
        };
        assert_eq!(layout("OnA"), horizontal, "{ctx}: this device's layout");
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.pin_family().2, ["OnA", "OnB", "Right", "Right"], "{ctx}");
        b.has_pairs(&[("OnA", "Right"), ("OnB", "Right")], &ctx);
        b.hands_over(&mut a);
        removed(&mut a);
    }
}

/// B renamed the Pin while A was removed, and A renamed its kept copy
/// differently: both versions are kept. A second removal and merge meets the
/// same two Pins again and matches both: no growth per round.
#[test]
fn a_settlement_then_a_second_removal_and_merge_keeps_the_same_pins() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Kept"], None);
    a.hands_over(&mut b);
    b.renames_pin("Kept", "OnB");
    b.syncs();
    b.hands_over(&mut a);
    a.renames_pin("Kept", "OnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["OnA", "OnB"]);
    let rows = a.pin_rows().2;
    let pins = a.service_pins();
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_rows().2, rows, "the same Pins in the same rows");
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.service_pins(), pins, "nothing new on the service");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["OnA", "OnB"]);
}

impl Host {
    /// The Pins that the sync service holds: tag, version and sealed body.
    fn service_pins(&self) -> Vec<(String, u64, Vec<u8>)> {
        let mut rows: Vec<_> = self
            .sync
            .rows
            .values()
            .filter(|row| row.kind == phi_core::wire::commits::Kind::Pin && !row.deleted)
            .map(|row| (row.tag.clone(), row.version, row.specifics.clone()))
            .collect();
        rows.sort();
        rows
    }
    /// The layouts of the Pins in the form the wire carries (the default is
    /// no value), sorted.
    fn layouts(&mut self) -> Vec<Option<String>> {
        let mut rows: Vec<_> = self
            .pin_rows()
            .2
            .into_iter()
            .map(|row| {
                let layout = phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(
                    row.3.as_deref(),
                ))
                .map(str::to_owned);
                (layout, row.1)
            })
            .collect();
        rows.sort();
        rows.into_iter().map(|row| row.0).collect()
    }
}

/// A Pin made while unpaired with the URL and title of an account Pin has a
/// lineage of its own, so it never meets the account's Pin at one identity:
/// it stays a Pin of its own and is published, with no case (today's rule;
/// matching across lineages is not built).
#[test]
fn a_lookalike_pin_made_while_unpaired_stays_a_pin_of_its_own() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Kept"], None);
    a.hands_over(&mut b);
    b.makes_pin("Same");
    b.syncs();
    b.hands_over(&mut a);
    a.makes_pin("Same");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Kept", "Same", "Same"]);
    assert!(a.repair_cases().is_empty());
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Kept", "Same", "Same"]);
}

impl Host {
    /// The open Pin repair cases: whether each is decidable and how many
    /// contributions it has.
    fn repair_cases(&mut self) -> Vec<(bool, usize)> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::ReadPinRepairCases { store: self.store })
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::PinRepairCases(cases),
                } if answered == ticket => {
                    return cases
                        .cases
                        .iter()
                        .map(|case| (case.decidable, case.contributions.len()))
                        .collect();
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// The service's ID of the device with this key.
fn device_id(key: [u8; 32]) -> String {
    DevicePrivateKey::from_bytes(&key)
        .unwrap()
        .public_key()
        .unwrap()
        .id()
}

/// The key service's requests among what a work asked for, in order, with
/// the operation in a path written as `<operation>`.
fn key_requests(asked: &[String]) -> Vec<String> {
    asked
        .iter()
        .filter(|name| {
            name.starts_with("GET /keys/")
                || name.starts_with("PUT /keys/")
                || name.starts_with("POST /keys/")
        })
        .map(|name| match name.rsplit_once('/') {
            Some((head, _)) if head.ends_with("-operations") => format!("{head}/<operation>"),
            _ => name.clone(),
        })
        .collect()
}

/// The coordinator's ruling of 2026-12-03 for a native paired device whose
/// registration ended: device A, which holds a bookmark and a Pin pulled
/// from B, is no longer known to the service (`revoked` false) or was
/// revoked (`revoked` true). Its unlock ends `NeedsJoin`; the join by
/// recovery code first runs the cleanup of the sync setup (the
/// reconfiguration; for the revoked device the removal, whose only request
/// is the revocation of this device and whose rotation mints the key that
/// the join registers), then joins; the merge keeps every row once.
fn a_native_device_whose_registration_ended_joins_again(revoked: bool) {
    let (mut a, mut b, code) = account(true, true);
    let id = device_id(a.key);
    if revoked {
        for device in a.service.devices.iter_mut() {
            if device["device_key_id"] == id.as_str() {
                device["status"] = "revoked".into();
            }
        }
    } else {
        a.service
            .devices
            .retain(|device| device["device_key_id"] != id.as_str());
    }
    let kept = a.bookmark_ids("FromDeviceB");
    a.remount();
    a.unlocks_any();
    assert_eq!(a.statuses.last(), Some(&SyncStatus::NeedsJoin));
    let old = a.key;
    let (asked, outcome) = a.joins(&code);
    assert_eq!(outcome, Join::Joined, "{asked:?}");
    let before: Vec<String> = key_requests(&asked)
        .into_iter()
        .take_while(|name| name != "GET /keys/v1/account")
        .collect();
    if revoked {
        assert_eq!(
            before,
            ["PUT /keys/v1/revoke-operations/<operation>"],
            "{asked:?}"
        );
        assert_eq!(a.service.revocations.len(), 1);
        assert!(
            a.service
                .revocations
                .values()
                .all(|(device, outcome)| *device == id && outcome == "revoked")
        );
        assert_ne!(a.key, old);
    } else {
        assert!(before.is_empty(), "{asked:?}");
        assert!(a.service.revocations.is_empty());
        assert_eq!(a.key, old);
    }
    assert_eq!(a.registers_device().1, DeviceRegistration::Registered);
    let view = a.views();
    let spaces = view
        .spaces
        .iter()
        .map(|space| {
            let account = view
                .account_spaces
                .iter()
                .find(|other| other.name == space.name)
                .unwrap();
            (space.id.clone(), SpaceChoice::Existing(account.id.clone()))
        })
        .collect();
    let choices = PairingChoices {
        spaces,
        ..PairingChoices::default()
    };
    assert_eq!(a.pairs(Some(choices)).1, Pairing::Paired);
    syncs_after_setup(&mut a);
    assert_eq!(a.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(a.bookmark_ids("FromDeviceB"), kept);
    assert_eq!(a.pin_family().2, ["PinnedOnB"]);
    assert!(a.repair_cases().is_empty());
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.leaf_titles(), ["FromDeviceB", "InWork", "One"]);
    assert_eq!(b.pin_family().2, ["PinnedOnB"]);
    // A store that is paired and healthy still refuses a join.
    b.hands_over(&mut a);
    assert_eq!(a.joins(&code).1, Join::NotJoinable);
}

#[test]
fn a_native_device_that_the_service_does_not_know_joins_again_without_doubling() {
    a_native_device_whose_registration_ended_joins_again(false);
}

#[test]
fn a_revoked_native_device_joins_again_with_a_new_key_without_doubling() {
    a_native_device_whose_registration_ended_joins_again(true);
}

/// A revoked device whose removal the service does not answer with the
/// revoked outcome (here it no longer lists the device): nothing more is
/// removed, the join is refused, and the store is as before.
#[test]
fn a_join_over_a_revoked_device_that_the_service_lost_is_refused() {
    let (mut a, _b, code) = account(false, false);
    let id = device_id(a.key);
    for device in a.service.devices.iter_mut() {
        if device["device_key_id"] == id.as_str() {
            device["status"] = "revoked".into();
        }
    }
    a.remount();
    a.unlocks_any();
    assert_eq!(a.statuses.last(), Some(&SyncStatus::NeedsJoin));
    a.service
        .devices
        .retain(|device| device["device_key_id"] != id.as_str());
    let old = a.key;
    let (asked, outcome) = a.joins(&code);
    assert_eq!(outcome, Join::NotJoinable, "{asked:?}");
    assert_eq!(
        key_requests(&asked),
        ["PUT /keys/v1/revoke-operations/<operation>"]
    );
    assert!(
        !asked
            .iter()
            .any(|name| name.starts_with("quiesce") || name.starts_with("key ")),
        "{asked:?}"
    );
    assert_eq!(a.key, old);
    assert_eq!(a.stage(), SetupStage::Revoked);
    assert_eq!(a.leaf_titles(), ["InWork", "One"]);
}

/// A revoked device whose secret store cannot be read at the key check of
/// the removal that its join runs first (ABI 1.67): nothing is revoked,
/// staged or rotated, the join answers `DeviceKeyUnavailable`, and the
/// same join, once the store can be read, removes the device and joins with
/// a new key.
#[test]
fn a_join_over_a_revoked_device_whose_key_cannot_be_read_sends_nothing() {
    let (mut a, _b, code) = account(false, false);
    let id = device_id(a.key);
    for device in a.service.devices.iter_mut() {
        if device["device_key_id"] == id.as_str() {
            device["status"] = "revoked".into();
        }
    }
    a.remount();
    a.unlocks_any();
    assert_eq!(a.statuses.last(), Some(&SyncStatus::NeedsJoin));
    let old = a.key;
    a.cleanup.unavailable.insert("device key");
    let (asked, outcome) = a.joins(&code);
    assert_eq!(outcome, Join::DeviceKeyUnavailable, "{asked:?}");
    assert_eq!(asked, ["device key"]);
    assert!(a.service.revocations.is_empty());
    assert!(a.cleanup.taken.is_empty() && a.cleanup.staged.is_empty());
    assert_eq!(a.key, old);
    assert_eq!(a.stage(), SetupStage::Revoked);
    a.cleanup.unavailable.clear();
    let (asked, outcome) = a.joins(&code);
    assert_eq!(outcome, Join::Joined, "{asked:?}");
    assert_eq!(a.service.revocations.len(), 1);
    assert_ne!(a.key, old);
}

#[path = "setup_cleanup_admission_tests.rs"]
mod admission;
#[path = "setup_confine_tests.rs"]
mod confine;
#[path = "setup_rejoin_death_tests.rs"]
mod deaths;
#[path = "setup_fresh_partner_tests.rs"]
mod fresh;
#[path = "setup_grown_unit_tests.rs"]
mod grown;
#[path = "setup_repair_relink_tests.rs"]
mod relink;
#[path = "setup_replace_count_tests.rs"]
mod replace_counts;
