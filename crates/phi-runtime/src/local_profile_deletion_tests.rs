//! The user's deletion of a Profile through the runtime (M5 slice K5, ABI
//! 1.45): the preview, the deletion of the Profile's Spaces and then of the
//! Profile through the accepted flows with their host effects, the typed
//! refusals, the listing of open deletions, an interruption at each durable
//! step, and what a second device of the account does with the result.
use super::*;
use crate::LocalProfileDeletion;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::EmptyTitle,
    ids::Generation,
    pins,
};
use phi_store::data::{
    profile_deletion::user::{OpenDeletion, OpenStage, Preflight, Refusal},
    read::Content,
};

const WORK: &str = "Profile 1";

impl Host {
    /// Fills a Space of `profile` with a bookmark, a Pin of the actual
    /// scope (owned by the Space or the Profile) and a rule.
    fn fills(&mut self, profile: &str, space: &LocalSpaceId, title: &str) {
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
                    } => break (scope, generation.get()),
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        };
        let owner = TreeOwner {
            profile: local(profile),
            space: SpaceRef::Space(space.clone()),
        };
        let commands = [
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized(format!("https://{title}.test/")),
                title: Some(title.into()),
                empty_title: EmptyTitle::Preserve,
                secondary: None,
                assets: [None, None],
                destination: Destination {
                    owner,
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
            Command::CreatePins(pins::Create {
                owner: match scope {
                    pins::Scope::App => pins::Owner::App,
                    pins::Scope::Profile => pins::Owner::Profile(local(profile)),
                    pins::Scope::Space => pins::Owner::Space {
                        profile: local(profile),
                        space: SpaceRef::Space(space.clone()),
                    },
                },
                scope_generation: Generation::new(generation).unwrap(),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: title.into(),
                    url: UrlInput::UserText(format!("pin.{title}.test")),
                    partner: None,
                    layout: None,
                }],
                index: None,
            }),
            Command::EditRules(phi_core::rules::Request {
                creates: vec![phi_core::rules::Create {
                    content: phi_core::rules::Content {
                        host: format!("rule.{title}.test"),
                        path: Some("/".into()),
                        ask: true,
                    },
                    target: phi_core::rules::Target::Space(space.clone()),
                    index: None,
                }],
                ..Default::default()
            }),
        ];
        for command in commands {
            self.executes(command);
        }
    }

    /// The titles of the Pins of the actual scope.
    fn pinned_titles(&mut self) -> Vec<String> {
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
                    Content::Pins { pins, .. } => {
                        return pins.into_iter().map(|pin| pin.title).collect();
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

    fn delete_work(&mut self, byte: u8, profile: &str, spaces: &[LocalSpaceId]) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::DeleteLocalProfile {
                    operation: operation(byte),
                    store: self.store,
                    profile: local(profile),
                    spaces: spaces.to_vec(),
                },
            )
            .unwrap()
    }

    /// Takes what the core says for `ticket`: does each effect, and keeps
    /// what was asked and the families of each change, in order.
    fn deletion_of(&mut self, ticket: Ticket) -> (Vec<String>, LocalProfileDeletion) {
        let mut asked = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Changed { revision, families } => {
                    self.revisions.push(revision.get());
                    asked.push(format!("changed {}", families.len()));
                }
                Event::Sync(status) => self.statuses.push(status),
                Event::Completed {
                    ticket: answered,
                    completion: Completion::LocalProfileDeletion(answer),
                } if answered == ticket => return (asked, answer),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Deletes a Profile and does everything that the work asks for.
    /// Returns what the host was asked for (changes left out) and the answer.
    fn deletes(
        &mut self,
        byte: u8,
        profile: &str,
        spaces: &[LocalSpaceId],
    ) -> (Vec<String>, LocalProfileDeletion) {
        let ticket = self.delete_work(byte, profile, spaces);
        let (asked, answer) = self.deletion_of(ticket);
        (
            asked.into_iter().filter(|asked| step(asked)).collect(),
            answer,
        )
    }

    /// Runs a deletion up to the `nth` effect that `stop` names, which it
    /// hands back unanswered: with `done`, the host does it first.
    fn deletion_until(
        &mut self,
        ticket: Ticket,
        stop: &str,
        nth: usize,
        done: bool,
    ) -> (Vec<String>, EffectToken) {
        let mut asked = Vec::new();
        let mut seen = 0;
        loop {
            match next(&self.runtime, self.handle) {
                Event::Effect { token, effect } => {
                    let name = match &effect {
                        Effect::ObserveProfile { .. } => OBSERVE_PROFILE,
                        Effect::ObserveSpace { .. } => OBSERVE_SPACE,
                        Effect::HideSpace { .. } => HIDE_SPACE,
                        Effect::DeleteProfile { lookup: false, .. } => DELETE,
                        _ => "",
                    };
                    if name == stop {
                        seen += 1;
                        if seen == nth {
                            asked.push(name.to_owned());
                            if let (
                                false,
                                Effect::HideSpace {
                                    operation, space, ..
                                },
                            ) = (done, &effect)
                            {
                                self.spaces.asked.push((*operation, space.clone(), false));
                            }
                            if done {
                                match effect {
                                    Effect::HideSpace {
                                        operation, space, ..
                                    } => {
                                        self.hide(operation, space, false);
                                    }
                                    Effect::DeleteProfile {
                                        operation,
                                        profile,
                                        incarnation,
                                        ..
                                    } => {
                                        assert!(self.deletes_profile(
                                            operation,
                                            &profile,
                                            incarnation
                                        ));
                                        self.deletions.push((operation, profile, false));
                                    }
                                    other => panic!("{other:?}"),
                                }
                            }
                            return (asked, token);
                        }
                    }
                    asked.extend(self.does(token, effect));
                }
                Event::Changed { revision, .. } => self.revisions.push(revision.get()),
                Event::Sync(status) => self.statuses.push(status),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => panic!("{completion:?} before {stop}"),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Closes the mount while `ticket` waits for the host, and mounts the
    /// account again. Returns the answer that the close gave the ticket.
    fn closes_while_waiting(&mut self, ticket: Ticket) -> Completion {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let answer = closed
            .undelivered
            .into_iter()
            .find_map(|event| match event {
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => Some(completion),
                _ => None,
            })
            .expect("the close answers the work");
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = loop {
            match next(&self.runtime, self.handle) {
                Event::Mount(MountStatus::Ready { store, .. }) => break store,
                Event::Mount(MountStatus::Retrying { .. }) => {}
                other => panic!("{other:?}"),
            }
        };
        self.revisions.clear();
        // The mount asks for the native list first.
        self.settles();
        answer
    }

    fn preview(&mut self, profile: &str) -> Preflight {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::PreviewProfileDeletion {
                    store: self.store,
                    profile: local(profile),
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::ProfileDeletionPreview(preflight),
                } if answered == ticket => return *preflight,
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn open_deletions(&mut self) -> Vec<OpenDeletion> {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::ListProfileDeletions { store: self.store },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::ProfileDeletions(open),
                } if answered == ticket => return open,
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Gives a deletion up. Returns how many families each change named
    /// and the answer.
    fn gives_up(
        &mut self,
        byte: u8,
        profile: &str,
    ) -> (Vec<usize>, Result<LocalProfileDeletion, String>) {
        let store = self.store;
        self.gives_up_in(store, byte, profile)
    }

    fn gives_up_in(
        &mut self,
        store: StoreId,
        byte: u8,
        profile: &str,
    ) -> (Vec<usize>, Result<LocalProfileDeletion, String>) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::CancelLocalProfileDeletion {
                    operation: operation(byte),
                    store,
                    profile: local(profile),
                },
            )
            .unwrap();
        let mut changes = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => {
                    return (
                        changes,
                        match completion {
                            Completion::LocalProfileDeletion(answer) => Ok(answer),
                            other => Err(format!("{other:?}")),
                        },
                    );
                }
                Event::Changed { revision, families } => {
                    self.revisions.push(revision.get());
                    changes.push(families.len());
                }
                Event::Sync(status) => self.statuses.push(status),
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A deletion of `WORK` under operation 240 that ran up to the `nth`
    /// effect `stop`, with its mount closed and the account mounted again.
    fn with_open_deletion(stop: &str, nth: usize) -> (Self, Vec<LocalSpaceId>) {
        let mut host = Host::with_work_spaces();
        let confirmed = host.confirmed(WORK);
        let ticket = host.delete_work(240, WORK, &confirmed);
        host.deletion_until(ticket, stop, nth, false);
        let answer = host.closes_while_waiting(ticket);
        assert!(
            matches!(
                answer,
                Completion::LocalProfileDeletion(LocalProfileDeletion::Unresolved)
            ),
            "{answer:?}"
        );
        (host, confirmed)
    }

    /// The Spaces that the preview of `profile` lists.
    fn confirmed(&mut self, profile: &str) -> Vec<LocalSpaceId> {
        self.preview(profile)
            .spaces
            .into_iter()
            .map(|space| space.space)
            .collect()
    }

    /// A device of its own with the Profiles `Person 1` and `Work`, whose
    /// Profile `Work` has the Spaces `Desk` and `Attic`, each with a
    /// bookmark, a Pin and a rule. It has not joined sync.
    fn with_work_spaces() -> Self {
        let mut host = Host::with_profiles(&[("Default", "Person 1"), (WORK, "Work")]);
        host.settles();
        assert_eq!(
            host.profile_rows(),
            rows(&[("Default", "Person 1"), (WORK, "Work")])
        );
        for name in ["Desk", "Attic"] {
            let space = host.makes_space_in(WORK, name);
            host.fills(WORK, &space, &name.to_lowercase());
        }
        host
    }
}

/// Whether something that the host was asked for is a step of a deletion of
/// a Profile, not of a round that runs beside it.
fn step(asked: &str) -> bool {
    [
        OBSERVE_PROFILE,
        OBSERVE_SPACE,
        HIDE_SPACE,
        DELETE,
        LOOK_UP_DELETE,
    ]
    .contains(&asked)
}

fn kinds(sync: &sync_service::Service) -> BTreeMap<String, (usize, usize)> {
    let mut counts = BTreeMap::new();
    for row in sync.rows.values() {
        let entry = counts.entry(format!("{:?}", row.kind)).or_insert((0, 0));
        if row.deleted {
            entry.1 += 1;
        } else {
            entry.0 += 1;
        }
    }
    counts
}

/// The order of the steps of a deletion of a Profile with two Spaces.
fn two_spaces() -> Vec<&'static str> {
    vec![
        OBSERVE_PROFILE,
        OBSERVE_SPACE,
        HIDE_SPACE,
        OBSERVE_SPACE,
        HIDE_SPACE,
        OBSERVE_PROFILE,
        OBSERVE_PROFILE,
        DELETE,
    ]
}

#[test]
fn a_profile_with_spaces_is_deleted_and_the_accounts_other_device_follows() {
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), (WORK, "Work")]);
    first.unlocks();
    for name in ["Desk", "Attic"] {
        let space = first.makes_space_in(WORK, name);
        first.fills(WORK, &space, &name.to_lowercase());
    }
    first.round_asks();
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Person 1"), (WORK, "Work")],
    );
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.round_asks();
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Person 1"), (WORK, "Work")])
    );
    let mut theirs = second.space_names();
    theirs.sort();
    assert_eq!(theirs, ["Attic", "Default", "Desk"]);
    let mut pinned = second.pinned_titles();
    pinned.sort();
    assert_eq!(pinned, ["attic", "desk"]);
    second.hands_over(&mut first);

    // The preview names both Spaces with what each holds; nothing refuses.
    let preview = first.preview(WORK);
    assert_eq!(preview.refusal, None);
    assert_eq!(preview.open, None);
    let mut names: Vec<_> = preview.spaces.iter().map(|s| s.name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["Attic", "Desk"]);
    for space in &preview.spaces {
        assert_eq!((space.bookmarks, space.rules), (1, 1), "{space:?}");
        assert_eq!(space.pins + preview.profile_pins / 2, 1, "{space:?}");
    }
    let before = kinds(&first.sync);

    // One confirmation: the Spaces go, each through its observation and
    // hide, then the Profile through two observations and its deletion.
    let confirmed: Vec<_> = preview.spaces.iter().map(|s| s.space.clone()).collect();
    let ticket = first.delete_work(210, WORK, &confirmed);
    // The same operation joins the deletion under way.
    let joined = first.delete_work(210, WORK, &confirmed);
    let (asked, answer) = first.deletion_of(ticket);
    let steps: Vec<_> = asked.iter().filter(|a| step(a)).cloned().collect();
    assert_eq!(steps, two_spaces());
    let LocalProfileDeletion::Deleted(revision) = answer else {
        panic!("{answer:?}")
    };
    assert_eq!(
        first.deletion_of(joined).1,
        LocalProfileDeletion::Deleted(revision)
    );
    // Each step that wrote was announced before the next effect.
    assert_eq!(asked[at(&asked, HIDE_SPACE) + 1], "changed 4", "{asked:?}");
    assert_eq!(asked.last().map(String::as_str), Some("changed 6"));
    assert_eq!(first.native_names(), ["Person 1"]);
    assert_eq!(first.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(first.space_names(), ["Default"]);
    assert!(first.open_deletions().is_empty());
    // The same operation answers the same and asks nothing.
    assert_eq!(
        first.deletes(210, WORK, &confirmed),
        (Vec::new(), LocalProfileDeletion::Deleted(revision))
    );

    // The next round publishes what the accepted flows made: the
    // tombstones of the Profile, its two Spaces and what they held.
    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    let after = kinds(&first.sync);
    let tombstones =
        |kind: &str| after.get(kind).map_or(0, |c| c.1) - before.get(kind).map_or(0, |c| c.1);
    assert_eq!(tombstones("Profile"), 1, "{before:?} {after:?}");
    assert_eq!(tombstones("Space"), 2, "{before:?} {after:?}");
    assert_eq!(tombstones("Bookmark"), 2, "{before:?} {after:?}");
    assert_eq!(tombstones("UrlRule"), 2, "{before:?} {after:?}");
    // The Pins of the Profile scope (the account's actual scope here): the
    // accepted Pin cascade of a Profile's deletion mints no Pin tombstone
    // (M4: removing the owner is not a Pin deletion decision); the account's
    // Profile tombstone stands for them, also after a later round.
    assert_eq!(preview.profile_pins, 2);
    assert_eq!(tombstones("Pin"), 0, "{before:?} {after:?}");
    first.round_asks();
    assert_eq!(kinds(&first.sync), after);
    assert_eq!(first.pinned_titles(), Vec::<String>::new());

    // The other device pulls them: its round hides the two Spaces, then
    // observes the Profile and deletes it, as for any Profile that the
    // account deleted.
    first.hands_over(&mut second);
    let told = second.round_asks();
    assert_eq!(
        told.iter().filter(|t| *t == HIDE_SPACE).count(),
        2,
        "{told:?}"
    );
    assert!(at(&told, OBSERVE_PROFILE) < at(&told, DELETE), "{told:?}");
    assert_eq!(second.native_names(), ["Person 1"]);
    assert_eq!(second.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(second.space_names(), ["Default"]);
    // Its Pins of the Profile went with the Profile, as the accepted remote
    // deletion removes them.
    assert_eq!(second.pinned_titles(), Vec::<String>::new());
}

#[test]
fn each_refusal_changes_nothing() {
    let mut host = Host::with_work_spaces();
    let confirmed = host.confirmed(WORK);
    let rows_before = host.profile_rows();
    let mut spaces_before = host.space_names();
    spaces_before.sort();
    let unchanged = |host: &mut Host| {
        assert_eq!(host.profile_rows(), rows_before);
        let mut spaces = host.space_names();
        spaces.sort();
        assert_eq!(spaces, spaces_before);
        assert!(host.open_deletions().is_empty());
    };
    // The default Profile, a Profile that does not exist, a Space that the
    // user did not confirm: refused by the Store, nothing asked.
    for (profile, spaces, refusal) in [
        ("Default", Vec::new(), Refusal::DefaultProfile),
        ("Nobody", Vec::new(), Refusal::NotFound),
        (WORK, confirmed[..1].to_vec(), Refusal::SpacesChanged),
    ] {
        assert_eq!(
            host.deletes(220, profile, &spaces),
            (Vec::new(), LocalProfileDeletion::Refused(refusal))
        );
        unchanged(&mut host);
    }
    // An import or an agent, as the host observes before any Space.
    host.importing = true;
    assert_eq!(
        host.deletes(221, WORK, &confirmed),
        (
            vec![OBSERVE_PROFILE.to_owned()],
            LocalProfileDeletion::Refused(Refusal::Importing)
        )
    );
    host.importing = false;
    host.agent = true;
    assert_eq!(
        host.deletes(222, WORK, &confirmed),
        (
            vec![OBSERVE_PROFILE.to_owned()],
            LocalProfileDeletion::Refused(Refusal::AgentRunning)
        )
    );
    host.agent = false;
    unchanged(&mut host);
    // An import that the Space's observation shows.
    host.spaces.importing = true;
    assert_eq!(
        host.deletes(223, WORK, &confirmed),
        (
            vec![OBSERVE_PROFILE.to_owned(), OBSERVE_SPACE.to_owned()],
            LocalProfileDeletion::Refused(Refusal::Importing)
        )
    );
    host.spaces.importing = false;
    // A host that cannot observe the Profile or a Space.
    host.unobservable.insert(local(WORK));
    assert_eq!(
        host.deletes(224, WORK, &confirmed),
        (
            vec![OBSERVE_PROFILE.to_owned()],
            LocalProfileDeletion::Unavailable
        )
    );
    host.unobservable.clear();
    host.spaces.unobservable = true;
    assert_eq!(
        host.deletes(225, WORK, &confirmed),
        (
            vec![OBSERVE_PROFILE.to_owned(), OBSERVE_SPACE.to_owned()],
            LocalProfileDeletion::Unavailable
        )
    );
    host.spaces.unobservable = false;
    unchanged(&mut host);
    // The operation of another work.
    let reused = host.next_operation + 1;
    host.makes_space_in("Default", "Home");
    let spaces = host.confirmed(WORK);
    assert_eq!(
        host.deletes(reused, WORK, &spaces),
        (Vec::new(), LocalProfileDeletion::OperationReused)
    );
}

#[test]
fn a_declined_hide_and_a_declined_deletion_leave_the_deletion_to_resume() {
    let mut host = Host::with_work_spaces();
    let confirmed = host.confirmed(WORK);
    // The host declines the first hide: the Space stays, and nothing of
    // this flow is deleted yet, so nothing is listed.
    host.spaces.declines = true;
    let (asked, answer) = host.deletes(230, WORK, &confirmed);
    assert_eq!(asked, [OBSERVE_PROFILE, OBSERVE_SPACE, HIDE_SPACE]);
    let LocalProfileDeletion::NotDeleted { space: Some(space) } = answer else {
        panic!("{answer:?}")
    };
    assert_eq!(space, confirmed[0]);
    assert!(host.open_deletions().is_empty());
    // The same operation asks again under a new operation of the Space.
    host.spaces.declines = false;
    host.deleting = Deleting::Refuses;
    let (asked, answer) = host.deletes(230, WORK, &confirmed);
    assert_eq!(asked, two_spaces());
    assert_eq!(answer, LocalProfileDeletion::NotDeleted { space: None });
    let hides: Vec<_> = host.spaces.asked.iter().map(|(op, _, _)| *op).collect();
    assert_eq!(hides.len(), 3);
    assert_ne!(hides[0], hides[1]);
    // The host did not delete the native Profile: it stays, empty, and the
    // deletion is listed as open in the Space phase.
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Person 1"), (WORK, "Work")])
    );
    let open = host.open_deletions();
    assert_eq!(open.len(), 1);
    assert_eq!(
        (
            open[0].stage,
            open[0].operation,
            open[0].spaces_left,
            open[0].spaces_deleted
        ),
        (OpenStage::Spaces, None, 0, 2)
    );
    // The same operation answers from its record; a new one deletes it.
    assert_eq!(
        host.deletes(230, WORK, &[]),
        (Vec::new(), LocalProfileDeletion::NotDeleted { space: None })
    );
    host.deleting = Deleting::Deletes;
    let (asked, answer) = host.deletes(231, WORK, &[]);
    assert_eq!(
        asked,
        [OBSERVE_PROFILE, OBSERVE_PROFILE, OBSERVE_PROFILE, DELETE]
    );
    assert!(
        matches!(answer, LocalProfileDeletion::Deleted(_)),
        "{answer:?}"
    );
    assert!(host.open_deletions().is_empty());
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

/// One interruption: the deletion runs up to the `nth` effect `stop`,
/// which the host does first with `done`; the mount closes and the account
/// is mounted again; the listing shows the deletion; the same operation
/// resumes it, and asks for `resumed`.
fn interrupted(
    stop: &str,
    nth: usize,
    done: bool,
    listed: (OpenStage, bool, u32, u32),
    resumed: &[&str],
    end: fn(&LocalProfileDeletion) -> bool,
) -> Host {
    let mut host = Host::with_work_spaces();
    let confirmed = host.confirmed(WORK);
    let ticket = host.delete_work(240, WORK, &confirmed);
    host.deletion_until(ticket, stop, nth, done);
    let answer = host.closes_while_waiting(ticket);
    assert!(
        matches!(
            answer,
            Completion::LocalProfileDeletion(LocalProfileDeletion::Unresolved)
        ),
        "{answer:?}"
    );
    let open = host.open_deletions();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].profile, local(WORK));
    assert_eq!(
        (
            open[0].stage,
            open[0].operation == Some(operation(240)),
            open[0].spaces_left,
            open[0].spaces_deleted
        ),
        listed
    );
    // A second deletion under another operation while this one is open.
    if open[0].operation.is_some() {
        assert_eq!(
            host.deletes(241, WORK, &confirmed),
            (
                Vec::new(),
                LocalProfileDeletion::Refused(Refusal::DeletionOpen)
            )
        );
    }
    let (asked, answer) = host.deletes(240, WORK, &confirmed);
    assert_eq!(asked, resumed, "{answer:?}");
    assert!(end(&answer), "{answer:?}");
    host
}

fn deleted(answer: &LocalProfileDeletion) -> bool {
    matches!(answer, LocalProfileDeletion::Deleted(_))
}

#[test]
fn a_hide_without_an_answer_is_looked_up_after_a_remount() {
    // Before the host took the windows off: the lookup takes them off now.
    let host = interrupted(
        HIDE_SPACE,
        1,
        false,
        (OpenStage::Spaces, false, 2, 0),
        &[
            OBSERVE_PROFILE,
            HIDE_SPACE,
            OBSERVE_SPACE,
            HIDE_SPACE,
            OBSERVE_PROFILE,
            OBSERVE_PROFILE,
            DELETE,
        ],
        deleted,
    );
    assert_eq!(host.spaces.asked.len(), 3);
    assert!(host.spaces.asked[1].2, "a lookup");
    assert_eq!(host.spaces.asked[1].0, host.spaces.asked[0].0);
    // After the host took them off, with the answer lost.
    let mut host = interrupted(
        HIDE_SPACE,
        2,
        true,
        (OpenStage::Spaces, false, 1, 1),
        &[
            OBSERVE_PROFILE,
            HIDE_SPACE,
            OBSERVE_PROFILE,
            OBSERVE_PROFILE,
            DELETE,
        ],
        deleted,
    );
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

#[test]
fn a_prepared_deletion_is_observed_again_after_a_remount() {
    let mut host = interrupted(
        OBSERVE_PROFILE,
        3,
        false,
        (OpenStage::Prepared, true, 0, 2),
        &[OBSERVE_PROFILE, DELETE],
        deleted,
    );
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert!(host.open_deletions().is_empty());
}

#[test]
fn a_deletion_without_an_answer_is_looked_up_after_a_remount() {
    // The host deleted the Profile and the answer was lost.
    let mut host = interrupted(
        DELETE,
        1,
        true,
        (OpenStage::Dispatched, true, 0, 2),
        &[LOOK_UP_DELETE],
        deleted,
    );
    assert_eq!(host.deletions.len(), 2);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    // The host never ran it: its lookup says so, and the Profile stays.
    let mut host = interrupted(
        DELETE,
        1,
        false,
        (OpenStage::Dispatched, true, 0, 2),
        &[LOOK_UP_DELETE],
        |answer| *answer == LocalProfileDeletion::NotDeleted { space: None },
    );
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Person 1"), (WORK, "Work")])
    );
    assert!(host.native_names().contains(&"Work".to_owned()));
    let (_, answer) = host.deletes(242, WORK, &[]);
    assert!(deleted(&answer), "{answer:?}");
}

fn ended(answer: LocalProfileDeletion) -> (Vec<usize>, Result<LocalProfileDeletion, String>) {
    (Vec::new(), Ok(answer))
}

fn stage_of(open: &[OpenDeletion]) -> Vec<(OpenStage, Option<OperationId>, u32, u32)> {
    open.iter()
        .map(|open| {
            (
                open.stage,
                open.operation,
                open.spaces_left,
                open.spaces_deleted,
            )
        })
        .collect()
}

#[test]
fn a_prepared_deletion_is_cancelled_and_the_profile_takes_commands_again() {
    let (mut host, _) = Host::with_open_deletion(OBSERVE_PROFILE, 3);
    let prepared = [(OpenStage::Prepared, Some(operation(240)), 0, 2)];
    assert_eq!(stage_of(&host.open_deletions()), prepared);
    assert_eq!(host.preview(WORK).refusal, Some(Refusal::DeletionOpen));
    // An operation under which nothing is recorded cancels nothing, and
    // says that another operation holds the Profile's deletion. The
    // operation with another Profile names other work. A work for another
    // store is stale. None of them changes anything.
    assert_eq!(
        host.gives_up(241, WORK),
        ended(LocalProfileDeletion::Refused(Refusal::DeletionOpen))
    );
    assert_eq!(
        host.gives_up(240, "Default"),
        ended(LocalProfileDeletion::OperationReused)
    );
    let other = StoreId::from_bytes([9; 16]);
    let (changes, answer) = host.gives_up_in(other, 240, WORK);
    assert!(changes.is_empty());
    assert_eq!(answer, Err("Failed(StaleSession)".to_owned()));
    assert_eq!(stage_of(&host.open_deletions()), prepared);

    // The cancel: every family is told once, the Profile is available, and
    // the Spaces that the deletion removed stay deleted. What is left is
    // listed as the declined native deletion is: Spaces deleted, no
    // operation, nothing prepared.
    let (changes, answer) = host.gives_up(240, WORK);
    assert_eq!(changes, [Family::ALL.len()]);
    assert_eq!(answer, Ok(LocalProfileDeletion::NotDeleted { space: None }));
    assert_eq!(
        stage_of(&host.open_deletions()),
        [(OpenStage::Spaces, None, 0, 2)]
    );
    let preview = host.preview(WORK);
    assert_eq!(preview.refusal, None);
    assert!(preview.spaces.is_empty());
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Person 1"), (WORK, "Work")])
    );
    assert!(host.native_names().contains(&"Work".to_owned()));
    assert!(
        host.deletions.is_empty(),
        "the host was never asked to delete"
    );

    // The Profile takes commands again.
    let loft = host.makes_space_in(WORK, "Loft");
    assert_eq!(host.confirmed(WORK), [loft]);

    // The same operation answers from its record, to the cancel and to the
    // deletion, and asks nothing; a new operation deletes the Profile.
    assert_eq!(
        host.gives_up(240, WORK),
        ended(LocalProfileDeletion::NotDeleted { space: None })
    );
    let confirmed = host.confirmed(WORK);
    assert_eq!(
        host.deletes(240, WORK, &confirmed),
        (Vec::new(), LocalProfileDeletion::NotDeleted { space: None })
    );
    let (asked, answer) = host.deletes(242, WORK, &confirmed);
    assert_eq!(
        asked,
        [
            OBSERVE_PROFILE,
            OBSERVE_SPACE,
            HIDE_SPACE,
            OBSERVE_PROFILE,
            OBSERVE_PROFILE,
            DELETE
        ]
    );
    assert!(deleted(&answer), "{answer:?}");
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

#[test]
fn a_dispatched_deletion_and_one_under_way_are_not_cancelled() {
    // The host was asked to delete the native Profile and no answer was
    // taken: it may have deleted it, so the cancel changes nothing.
    let (mut host, confirmed) = Host::with_open_deletion(DELETE, 1);
    let dispatched = [(OpenStage::Dispatched, Some(operation(240)), 0, 2)];
    assert_eq!(stage_of(&host.open_deletions()), dispatched);
    assert_eq!(
        host.gives_up(240, WORK),
        ended(LocalProfileDeletion::Unresolved)
    );
    assert_eq!(stage_of(&host.open_deletions()), dispatched);
    // The deletion goes on under its operation: the host never ran it.
    let (asked, answer) = host.deletes(240, WORK, &confirmed);
    assert_eq!(asked, [LOOK_UP_DELETE]);
    assert_eq!(answer, LocalProfileDeletion::NotDeleted { space: None });
    assert_eq!(
        host.gives_up(240, WORK),
        ended(LocalProfileDeletion::NotDeleted { space: None })
    );

    // A deletion under way, prepared and waiting for the host's second
    // observation: the cancel waits for nothing and changes nothing.
    let mut host = Host::with_work_spaces();
    let confirmed = host.confirmed(WORK);
    let ticket = host.delete_work(240, WORK, &confirmed);
    host.deletion_until(ticket, OBSERVE_PROFILE, 3, false);
    assert_eq!(
        host.gives_up(240, WORK),
        ended(LocalProfileDeletion::Unresolved)
    );
    assert_eq!(
        host.gives_up(240, "Default"),
        ended(LocalProfileDeletion::OperationReused)
    );
    let answer = host.closes_while_waiting(ticket);
    assert!(
        matches!(
            answer,
            Completion::LocalProfileDeletion(LocalProfileDeletion::Unresolved)
        ),
        "{answer:?}"
    );
    // It is still prepared, and is cancelled now.
    assert_eq!(
        stage_of(&host.open_deletions()),
        [(OpenStage::Prepared, Some(operation(240)), 0, 2)]
    );
    let (changes, answer) = host.gives_up(240, WORK);
    assert_eq!(changes, [Family::ALL.len()]);
    assert_eq!(answer, Ok(LocalProfileDeletion::NotDeleted { space: None }));
}

#[test]
fn a_cancel_without_a_deletion_changes_nothing() {
    let mut host = Host::with_work_spaces();
    assert_eq!(
        host.gives_up(250, WORK),
        ended(LocalProfileDeletion::NotDeleted { space: None })
    );
    assert_eq!(
        host.gives_up(250, "Profile 9"),
        ended(LocalProfileDeletion::NotDeleted { space: None })
    );
    assert!(host.open_deletions().is_empty());
    assert_eq!(host.confirmed(WORK).len(), 2);
}
