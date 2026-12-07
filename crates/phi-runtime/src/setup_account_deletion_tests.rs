//! The deletion of this device's data of an account that was deleted at the
//! service, through the runtime (ABI 1.50), with the synthetic host: its key
//! storage (the account-scoped device key, `Host::key`, and the candidates
//! staged under rotation references) and its acceptance of the removal of
//! the data root, which the test then does as the host would.
use super::*;
use crate::AccountDataDeletion;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::EmptyTitle,
    pins,
};
use phi_store::data::read::Content;

const KEYS_LOOKUP: &str = "account keys lookup";
const KEYS_REMOVE: &str = "account keys remove";
const DATA_ROOT: &str = "data root";

/// What a deletion asks for when nothing interrupts it and a key item is
/// present: a lookup, the removal, a lookup that proves the absence, and
/// then the data root, once.
fn deletion() -> Vec<&'static str> {
    vec![KEYS_LOOKUP, KEYS_REMOVE, KEYS_LOOKUP, DATA_ROOT]
}

impl Host {
    fn delete_data(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::DeleteAccountData { store: self.store })
            .unwrap()
    }

    /// Runs the deletion until it ends, and tells what it asked for.
    fn deletes_data(&mut self) -> (Vec<String>, AccountDataDeletion) {
        let ticket = self.delete_data();
        match self.runs(ticket) {
            (asked, Completion::AccountDataDeletion(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// Runs the deletion up to its `nth` effect (from 1). When `performed`,
    /// the host does that effect and its answer is lost. Then the mount
    /// closes, which ends the work as pending, and a new one opens.
    fn deletion_interrupted(&mut self, nth: usize, performed: bool) -> String {
        let ticket = self.delete_data();
        let mut seen = 0;
        loop {
            match self.event() {
                Event::Effect { token, effect } => {
                    seen += 1;
                    if seen < nth {
                        self.does(token, effect);
                        continue;
                    }
                    let name = if performed {
                        self.performs_cleanup(&effect).0
                    } else {
                        format!("{effect:?}")
                    };
                    let undelivered = self.remount();
                    assert!(
                        undelivered.iter().any(|event| matches!(
                            event,
                            Event::Completed {
                                ticket: answered,
                                completion: Completion::AccountDataDeletion(
                                    AccountDataDeletion::Pending
                                ),
                            } if *answered == ticket
                        )),
                        "{name}: {undelivered:?}"
                    );
                    return name;
                }
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Fills the default Space with a bookmark, a Pin of the actual scope
    /// and a rule, and edits a setting: data in every family.
    fn fills_every_family(&mut self) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        let (scope, generation) = loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Pins {
                        scope, generation, ..
                    } => break (scope, generation),
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        };
        let profile = default_profile();
        let commands = [
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized("https://kept.test/".into()),
                title: Some("Kept".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: None,
                assets: [None, None],
                destination: Destination {
                    owner: TreeOwner {
                        profile: profile.clone(),
                        space: SpaceRef::Default,
                    },
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
            Command::CreatePins(pins::Create {
                owner: match scope {
                    pins::Scope::App => pins::Owner::App,
                    pins::Scope::Profile => pins::Owner::Profile(profile.clone()),
                    pins::Scope::Space => pins::Owner::Space {
                        profile: profile.clone(),
                        space: SpaceRef::Default,
                    },
                },
                scope_generation: generation,
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "Pinned".into(),
                    url: UrlInput::UserText("pinned.test".into()),
                    partner: None,
                    layout: None,
                }],
                index: None,
            }),
            Command::EditRules(phi_core::rules::Request {
                creates: vec![phi_core::rules::Create {
                    content: phi_core::rules::Content {
                        host: "rule.test".into(),
                        path: None,
                        ask: false,
                    },
                    target: phi_core::rules::Target::Space(default_space()),
                    index: None,
                }],
                ..Default::default()
            }),
            Command::EditSetting {
                key: phi_core::settings::Key::Theme,
                value: phi_core::wire::Scalar::String("ocean".into()),
            },
        ];
        for command in commands {
            self.next_operation += 1;
            let outcome = self.commands(self.next_operation, command);
            assert!(
                matches!(
                    outcome,
                    Outcome::Changed(_) | Outcome::Created { .. } | Outcome::RulesCreated { .. }
                ),
                "{outcome:?}"
            );
        }
    }

    /// Asks for the unlock and takes what follows until nothing more
    /// comes: the completion and the statuses.
    fn unlock_after_seal(&mut self) -> (Completion, Vec<SyncStatus>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let mut completion = None;
        let mut statuses = Vec::new();
        while let Some(event) = polled(&self.runtime, self.handle, Duration::from_millis(400)) {
            match event {
                Event::Completed {
                    ticket: answered,
                    completion: answer,
                } if answered == ticket => completion = Some(answer),
                Event::Sync(status) => statuses.push(status),
                Event::Changed { .. } => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
        (completion.expect("the unlock's answer"), statuses)
    }
}

#[test]
fn an_account_deleted_at_the_service_loses_its_keys_and_then_its_data_root() {
    let (mut host, _code) = Host::paired();
    host.fills_every_family();
    host.unlocks();
    let ticket = host.delete_data();
    // Every event of the flow, encoded as the boundary encodes it, and its
    // debug form: no key crosses.
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut asked = Vec::new();
    let answer = loop {
        let event = host.event();
        messages.push(format!("{event:?}").into_bytes());
        match event {
            Event::Effect { token, effect } => {
                messages.push(convert::event(Event::Effect {
                    token,
                    effect: effect.clone(),
                }));
                asked.extend(host.does(token, effect));
            }
            Event::Completed {
                ticket: answered,
                completion: Completion::AccountDataDeletion(answer),
            } if answered == ticket => {
                messages.push(convert::event(Event::Completed {
                    ticket,
                    completion: Completion::AccountDataDeletion(answer),
                }));
                break answer;
            }
            Event::Sync(status) => host.statuses.push(status),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(answer, AccountDataDeletion::Deleted);
    assert_eq!(asked, deletion());
    // The unlock of the account's enrollment ended before the seal.
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Stopped));
    // The account item is gone, proved by the lookup after the removal; the
    // root's removal was asked once, after it, under the same reference.
    assert!(host.cleanup.account_item_removed);
    let references: BTreeSet<&String> = host
        .cleanup
        .key_removals
        .iter()
        .map(|(_, reference, _)| reference)
        .collect();
    assert_eq!(references.len(), 1);
    assert_eq!(
        host.cleanup.data_roots.iter().collect::<Vec<_>>(),
        references.into_iter().collect::<Vec<_>>()
    );
    for secret in [DEVICE_KEY, OTHER_DEVICE_KEY] {
        let text = hex(&secret);
        assert!(
            messages.iter().all(|message| {
                !message.windows(32).any(|window| window == secret)
                    && !message.windows(64).any(|window| window == text.as_bytes())
            }),
            "a key crossed"
        );
    }
    // The sealed store: nothing of sync starts again.
    let (unlocked, statuses) = host.unlock_after_seal();
    assert!(
        matches!(unlocked, Completion::Failed(data::Error::AccountDeleted)),
        "{unlocked:?}"
    );
    assert!(statuses.is_empty(), "{statuses:?}");
    // The same work again finds the keys removed and asks for the root
    // again: a host that lost its record removes it all the same.
    let (asked, answer) = host.deletes_data();
    assert_eq!(
        (asked, answer),
        (vec![DATA_ROOT.to_owned()], AccountDataDeletion::Deleted)
    );
    // The host closes the mount and removes the root; a new store for the
    // same identity starts clean.
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    let directory = host.account.directory.clone();
    let before = std::fs::read(directory.join("data.sqlite")).unwrap();
    for secret in [DEVICE_KEY, OTHER_DEVICE_KEY] {
        assert!(!before.windows(32).any(|window| window == secret));
        assert!(
            !before
                .windows(64)
                .any(|window| window == hex(&secret).as_bytes())
        );
    }
    std::fs::remove_dir_all(&directory).unwrap();
    std::fs::create_dir(&directory).unwrap();
    host.handle = host.runtime.open(host.account.fresh()).unwrap();
    match next(&host.runtime, host.handle) {
        Event::Mount(MountStatus::Ready { store, revision }) => {
            assert_ne!(store, host.store);
            assert_eq!(revision.get(), 0);
            host.store = store;
        }
        other => panic!("{other:?}"),
    }
    // Nothing of the deleted account is in it: no enrollment to unlock.
    let ticket = host
        .runtime
        .submit(host.handle, Work::Unlock { store: host.store })
        .unwrap();
    match next(&host.runtime, host.handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Unlock(UnlockStart::NotEnrolled),
        } if answered == ticket => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_deletion_that_any_step_interrupted_resumes_to_the_same_end() {
    let steps = deletion().len();
    for nth in 1..=steps {
        for performed in [false, true] {
            let (mut host, _code) = Host::paired();
            let name = host.deletion_interrupted(nth, performed);
            let case = format!("{nth} {name}, performed {performed}");
            let (asked, answer) = host.deletes_data();
            assert_eq!(answer, AccountDataDeletion::Deleted, "{case}");
            assert!(host.cleanup.account_item_removed, "{case}");
            // The root is asked for once by the run that ends, and once more
            // only when the interrupted step was the root itself.
            assert_eq!(asked.last().map(String::as_str), Some(DATA_ROOT), "{case}");
            assert_eq!(
                host.cleanup.data_roots.len(),
                1 + usize::from(nth == steps && performed),
                "{case}"
            );
            // Every resume begins with a lookup, or with the root once the
            // keys are recorded as removed.
            assert!(
                asked[0] == KEYS_LOOKUP || (nth == steps && asked == [DATA_ROOT]),
                "{case}: {asked:?}"
            );
        }
    }
}

#[test]
fn an_unavailable_answer_ends_pending_and_the_same_work_resumes() {
    let (mut host, _code) = Host::paired();
    host.cleanup.unavailable.insert("key removal");
    let (asked, answer) = host.deletes_data();
    assert_eq!(
        (asked, answer),
        (vec![KEYS_LOOKUP.to_owned()], AccountDataDeletion::Pending)
    );
    assert!(!host.cleanup.account_item_removed);
    // The store stays sealed across a restart and mounts as the accepted
    // rule says: sync and keys answer that the account is deleted, rows
    // still take commands (the host removes them with the root), and the
    // next work resumes.
    host.remount();
    let (unlocked, _) = host.unlock_after_seal();
    assert!(
        matches!(unlocked, Completion::Failed(data::Error::AccountDeleted)),
        "{unlocked:?}"
    );
    host.next_operation += 1;
    let edited = run(
        &host.runtime,
        host.handle,
        host.store,
        host.next_operation,
        Command::EditSetting {
            key: phi_core::settings::Key::Theme,
            value: phi_core::wire::Scalar::String("dusk".into()),
        },
    );
    assert!(matches!(edited, Outcome::Changed(_)), "{edited:?}");
    host.cleanup.unavailable.clear();
    host.cleanup.unavailable.insert("data root");
    let (asked, answer) = host.deletes_data();
    assert_eq!(asked, deletion());
    assert_eq!(answer, AccountDataDeletion::Pending);
    assert!(host.cleanup.account_item_removed);
    assert!(host.cleanup.data_roots.is_empty());
    host.cleanup.unavailable.clear();
    let (asked, answer) = host.deletes_data();
    assert_eq!(
        (asked, answer),
        (vec![DATA_ROOT.to_owned()], AccountDataDeletion::Deleted)
    );
}

#[test]
fn a_removal_that_leaves_an_item_present_records_no_removal_and_asks_no_root() {
    let (mut host, _code) = Host::paired();
    host.cleanup.keeps_account_item = true;
    let (asked, answer) = host.deletes_data();
    assert_eq!(answer, AccountDataDeletion::Pending);
    assert_eq!(asked, [KEYS_LOOKUP, KEYS_REMOVE, KEYS_LOOKUP]);
    assert!(host.cleanup.data_roots.is_empty());
    // Again, also after a restart: the root waits for the proof.
    host.remount();
    let (asked, answer) = host.deletes_data();
    assert_eq!(answer, AccountDataDeletion::Pending);
    assert_eq!(asked, [KEYS_LOOKUP, KEYS_REMOVE, KEYS_LOOKUP]);
    host.cleanup.keeps_account_item = false;
    let (asked, answer) = host.deletes_data();
    assert_eq!(asked, deletion());
    assert_eq!(answer, AccountDataDeletion::Deleted);
}

#[test]
fn a_device_that_replaced_its_key_removes_the_candidates_of_its_rotations() {
    let (_first, mut second) = two_devices();
    let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    // The rotation left its candidate staged under its reference (it is the
    // device's key now): the deletion names that reference.
    let staged: Vec<String> = second.cleanup.staged.keys().cloned().collect();
    assert_eq!(staged.len(), 1);
    let (asked, answer) = second.deletes_data();
    assert_eq!(asked, deletion());
    assert_eq!(answer, AccountDataDeletion::Deleted);
    let (_, _, references) = second.cleanup.key_removals.first().unwrap().clone();
    assert_eq!(references, staged);
    assert!(second.cleanup.staged.is_empty());
}

#[test]
fn the_deletion_waits_for_another_step_and_supersedes_a_pending_cleanup() {
    // A step of the setup waits for the host: the deletion does nothing.
    let (_first, mut second) = two_devices();
    let cleanup = second.clean(CleanupMode::RemoveThisDevice);
    let revoke = match second.event() {
        Event::Effect { token, .. } => token,
        other => panic!("{other:?}"),
    };
    let ticket = second.delete_data();
    match second.event() {
        Event::Completed {
            ticket: answered,
            completion: Completion::AccountDataDeletion(AccountDataDeletion::Busy),
        } if answered == ticket => {}
        other => panic!("{other:?}"),
    }
    // The cleanup is left pending by the end of the mount; the deletion is
    // admitted all the same and seals the store, and the cleanup's journal
    // can take no further step.
    let _ = (cleanup, revoke);
    second.remount();
    let (asked, answer) = second.deletes_data();
    assert_eq!(answer, AccountDataDeletion::Deleted, "{asked:?}");
    let (_, completion) = {
        let ticket = second.clean(CleanupMode::RemoveThisDevice);
        second.runs(ticket)
    };
    assert!(
        matches!(completion, Completion::Failed(data::Error::AccountDeleted)),
        "{completion:?}"
    );
}

#[test]
fn a_second_account_on_the_device_is_untouched() {
    let (mut deleted, _) = Host::paired();
    let (mut other, _) = Host::paired();
    let (_, answer) = deleted.deletes_data();
    assert_eq!(answer, AccountDataDeletion::Deleted);
    // The other account's store is not sealed and its key is in place: its
    // unlock reaches Ready, and its key storage was never asked.
    assert!(other.cleanup.key_removals.is_empty());
    assert!(!other.cleanup.account_item_removed);
    other.unlocks();
    assert_eq!(other.statuses.last(), Some(&SyncStatus::Ready));
}

#[test]
fn a_candidate_left_under_a_rotation_reference_is_removed_although_the_device_key_is_gone() {
    let (_first, mut second) = two_devices();
    let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
    // The account-scoped item is gone already; a candidate is still staged.
    second.cleanup.account_item_removed = true;
    assert_eq!(second.cleanup.staged.len(), 1);
    let (asked, answer) = second.deletes_data();
    assert_eq!(asked, deletion());
    assert_eq!(answer, AccountDataDeletion::Deleted);
    assert!(second.cleanup.staged.is_empty());
}

#[test]
fn an_answer_about_another_root_proves_nothing() {
    let (mut host, _code) = Host::paired();
    host.cleanup.echoes_another_root = true;
    let (asked, answer) = host.deletes_data();
    assert_eq!(asked, deletion());
    assert_eq!(answer, AccountDataDeletion::Pending);
    host.cleanup.echoes_another_root = false;
    let (asked, answer) = host.deletes_data();
    assert_eq!(asked, [DATA_ROOT]);
    assert_eq!(answer, AccountDataDeletion::Deleted);
}
