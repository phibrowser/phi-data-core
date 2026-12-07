//! The device-local last seen of a Pin through the runtime, on a mount that
//! has no sync: the mark, its answers, the read, and what the host is told.
use super::*;
use crate::RowSeen;
use phi_core::{
    bookmarks::creation::UrlInput,
    commands::Rejection,
    ids::{Generation, LocalTabId, StoreRevision},
    pins::{self, Owner},
};

/// A change that the host was told: its revision and its families.
type Change = (i64, Vec<Family>);

/// A mounted store without sync, with its first rows and one Pin.
struct Seen {
    _account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    pin: LocalTabId,
    next: u8,
    /// One message each time the worker starts a read.
    reads: std::sync::mpsc::Receiver<()>,
}

impl Seen {
    fn new() -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let mut config = account.fresh();
        let (started, reads) = std::sync::mpsc::channel();
        let started = std::sync::Mutex::new(started);
        config.probe.hook = Some(Arc::new(move |work: &Work| {
            if matches!(work, Work::Read(_)) {
                let _ = started.lock().unwrap().send(());
            }
        }));
        let handle = runtime.open(config).unwrap();
        let store = ready(&runtime, handle);
        assert!(matches!(
            run(&runtime, handle, store, 1, first_rows()),
            Outcome::Changed(_)
        ));
        let created = run(
            &runtime,
            handle,
            store,
            2,
            Command::CreatePins(pins::Create {
                owner: Owner::Profile(default_profile()),
                scope_generation: Generation::new(0).unwrap(),
                entries: vec![pins::NewPin {
                    panes: Vec::new(),
                    title: "A".into(),
                    url: UrlInput::UserText("a.test".into()),
                    partner: None,
                    layout: None,
                }],
                index: None,
            }),
        );
        let Outcome::Created { ids, .. } = created else {
            panic!("{created:?}")
        };
        // The changes of the setup are not this witness's.
        while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}
        Self {
            _account: account,
            runtime,
            handle,
            store,
            pin: ids[0].clone(),
            next: 10,
            reads,
        }
    }

    /// Waits until the worker has run every work submitted so far, without
    /// taking an event: a read submitted now starts only after them. Gives
    /// the ticket of that read, whose answer is the host's to take.
    fn settled(&self) -> Ticket {
        while self.reads.try_recv().is_ok() {}
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        self.reads.recv_timeout(Duration::from_secs(30)).unwrap();
        ticket
    }

    /// Takes every event that waits, the changes and the answers to the
    /// marks; the answer to `read` is left out.
    fn drained(&self, read: Ticket) -> (Vec<Change>, Vec<(Ticket, RowSeen)>) {
        let mut changes = Vec::new();
        let mut answers = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed { ticket, .. } if ticket == read => return (changes, answers),
                Event::Completed { ticket, completion } => {
                    answers.push((ticket, answer_of(completion)))
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn mark(&self, row: &LocalTabId, seen_ms: i64) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::MarkRowSeen {
                    store: self.store,
                    row: row.clone(),
                    seen_ms,
                },
            )
            .unwrap()
    }

    /// The events up to the answer to `ticket`, and the answer.
    fn answer(&self, ticket: Ticket) -> (Vec<(i64, Vec<Family>)>, Completion) {
        let mut changes = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => changes.push((revision.get(), families)),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (changes, completion),
                other => panic!("{other:?}"),
            }
        }
    }

    fn pin_seen(&self) -> (i64, Option<i64>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        match self.answer(ticket).1 {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins { pins, .. } => (
                    snapshot.revision.get(),
                    pins.into_iter()
                        .find(|p| p.id == self.pin)
                        .unwrap()
                        .last_seen_ms,
                ),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_mark_answers_and_names_its_family_and_a_later_command_sees_the_revision() {
    let mut host = Seen::new();
    let (before, seen) = host.pin_seen();
    assert_eq!(seen, None);
    // A mark that changes the row is told as a change of the Pins before
    // its answer, as a local-only edit of a Pin is.
    let (changes, answer) = host.answer(host.mark(&host.pin, 5_000));
    let marked = StoreRevision::new(before + 1).unwrap();
    assert_eq!(answer_of(answer), RowSeen::Marked(marked));
    assert_eq!(changes, [(before + 1, vec![Family::Pins])]);
    assert_eq!(host.pin_seen(), (before + 1, Some(5_000)));
    // The same and an earlier time: nothing is told and nothing moves.
    for earlier in [5_000, 4_000] {
        let (changes, answer) = host.answer(host.mark(&host.pin, earlier));
        assert_eq!(answer_of(answer), RowSeen::Unchanged(marked));
        assert!(changes.is_empty(), "{changes:?}");
    }
    // An unknown row is an answer, and another store fails the work.
    let missing = LocalTabId::new("missing".into()).unwrap();
    let (_, answer) = host.answer(host.mark(&missing, 6_000));
    assert_eq!(
        answer_of(answer),
        RowSeen::Refused(marked, Rejection::NotFound)
    );
    let other = host
        .runtime
        .submit(
            host.handle,
            Work::MarkRowSeen {
                store: StoreId::from_bytes([7; 16]),
                row: host.pin.clone(),
                seen_ms: 6_000,
            },
        )
        .unwrap();
    assert!(matches!(
        host.answer(other).1,
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
    // What it costs a host: a command prepared against the revision before a
    // mark is stale.
    host.next += 1;
    let stale = host
        .runtime
        .submit(
            host.handle,
            Work::Execute(Box::new(Request {
                operation: operation(host.next),
                store: host.store,
                expected_revision: Some(StoreRevision::new(before).unwrap()),
                command: Command::EditPin(pins::Edit {
                    id: host.pin.clone(),
                    owner: Owner::Profile(default_profile()),
                    scope_generation: Generation::new(0).unwrap(),
                    title: Some("B".into()),
                    url: None,
                }),
            })),
        )
        .unwrap();
    match host.answer(stale).1 {
        Completion::Outcome(Outcome::Rejected { reason, .. }) => {
            assert_eq!(reason, Rejection::StaleRevision)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_host_that_does_not_poll_gets_one_change_for_many_marks() {
    let host = Seen::new();
    let (before, _) = host.pin_seen();
    let tickets: Vec<_> = (1..=30).map(|n| host.mark(&host.pin, 1_000 * n)).collect();
    let read = host.settled();
    let (changes, answers) = host.drained(read);
    // Each work has its answer; only the last change stays.
    assert_eq!(answers.len(), tickets.len());
    for (n, (ticket, answer)) in answers.iter().enumerate() {
        assert_eq!(*ticket, tickets[n]);
        assert_eq!(
            *answer,
            RowSeen::Marked(StoreRevision::new(before + 1 + n as i64).unwrap())
        );
    }
    assert_eq!(changes, [(before + 30, vec![Family::Pins])]);
    assert_eq!(host.pin_seen(), (before + 30, Some(30_000)));
}

#[test]
fn a_change_taken_back_keeps_the_family_of_the_earlier_mark() {
    let mut host = Seen::new();
    // A bookmark of the first rows' root.
    host.next += 1;
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::Execute(Box::new(Request {
                operation: operation(host.next),
                store: host.store,
                expected_revision: None,
                command: Command::CreateBookmark(phi_core::bookmarks::creation::CreateBookmark {
                    extra_panes: Vec::new(),
                    url: UrlInput::UserText("b.test".into()),
                    title: Some("B".into()),
                    empty_title: phi_core::commands::EmptyTitle::UseUrl,
                    secondary: None,
                    assets: [None, None],
                    destination: phi_core::bookmarks::movement::Destination {
                        owner: phi_core::bookmarks::movement::Owner {
                            profile: default_profile(),
                            space: SpaceRef::Default,
                        },
                        parent: phi_core::bookmarks::movement::Parent::UseRoot,
                    },
                    index: None,
                }),
            })),
        )
        .unwrap();
    let bookmark = match host.answer(ticket).1 {
        Completion::Outcome(Outcome::Created { ids, .. }) => ids[0].clone(),
        other => panic!("{other:?}"),
    };
    let (before, _) = host.pin_seen();
    // A bookmark and then a Pin marked, and nothing polled between them.
    let first = host.mark(&bookmark, 1_000);
    let second = host.mark(&host.pin, 2_000);
    let read = host.settled();
    let (changes, answers) = host.drained(read);
    assert_eq!(
        answers.iter().map(|a| a.0).collect::<Vec<_>>(),
        [first, second]
    );
    // One change, and it still names the Bookmarks.
    assert_eq!(
        changes,
        [(before + 2, vec![Family::Bookmarks, Family::Pins])]
    );
}

fn answer_of(completion: Completion) -> RowSeen {
    match completion {
        Completion::RowSeen(seen) => seen,
        other => panic!("{other:?}"),
    }
}

/// ABI 1.37: a Pin's custom icon through the work path. A change is told as a
/// change of the Pins before its answer and shows in the read model; the same
/// icon again tells nothing; a command prepared before the change is stale.
#[test]
fn a_pin_icon_answers_names_the_pins_and_makes_an_earlier_command_stale() {
    let mut host = Seen::new();
    let (before, _) = host.pin_seen();
    let icon = |host: &Seen, value: Option<&str>| {
        host.runtime
            .submit(
                host.handle,
                Work::SetPinIcon {
                    store: host.store,
                    pin: host.pin.clone(),
                    icon: value.map(str::to_owned),
                },
            )
            .unwrap()
    };
    let shown = |host: &Seen| {
        let ticket = host
            .runtime
            .submit(host.handle, Work::Read(Family::Pins))
            .unwrap();
        match host.answer(ticket).1 {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins { pins, .. } => {
                    pins.into_iter().find(|p| p.id == host.pin).unwrap().icon
                }
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(shown(&host), None);
    let (changes, answer) = host.answer(icon(&host, Some("emoji:1F680")));
    let set = StoreRevision::new(before + 1).unwrap();
    assert!(
        matches!(answer, Completion::PinIconSet(crate::PinIconSet::Set(r)) if r == set),
        "{answer:?}"
    );
    assert_eq!(changes, [(before + 1, vec![Family::Pins])]);
    assert_eq!(shown(&host).as_deref(), Some("emoji:1F680"));
    let (changes, answer) = host.answer(icon(&host, Some("emoji:1F680")));
    assert!(
        matches!(answer, Completion::PinIconSet(crate::PinIconSet::Unchanged(r)) if r == set),
        "{answer:?}"
    );
    assert!(changes.is_empty(), "{changes:?}");
    // A command prepared against the revision before the icon is stale.
    host.next += 1;
    let stale = host
        .runtime
        .submit(
            host.handle,
            Work::Execute(Box::new(Request {
                operation: operation(host.next),
                store: host.store,
                expected_revision: Some(StoreRevision::new(before).unwrap()),
                command: Command::EditPin(pins::Edit {
                    id: host.pin.clone(),
                    owner: Owner::Profile(default_profile()),
                    scope_generation: Generation::new(0).unwrap(),
                    title: Some("B".into()),
                    url: None,
                }),
            })),
        )
        .unwrap();
    match host.answer(stale).1 {
        Completion::Outcome(Outcome::Rejected { reason, .. }) => {
            assert_eq!(reason, Rejection::StaleRevision)
        }
        other => panic!("{other:?}"),
    }
    // The reset, and another store's work.
    let (changes, answer) = host.answer(icon(&host, None));
    assert!(matches!(
        answer,
        Completion::PinIconSet(crate::PinIconSet::Set(_))
    ));
    assert_eq!(changes.len(), 1);
    assert_eq!(shown(&host), None);
    let other = host
        .runtime
        .submit(
            host.handle,
            Work::SetPinIcon {
                store: StoreId::from_bytes([7; 16]),
                pin: host.pin.clone(),
                icon: None,
            },
        )
        .unwrap();
    assert!(matches!(
        host.answer(other).1,
        Completion::Failed(phi_store::data::Error::StaleSession)
    ));
}
